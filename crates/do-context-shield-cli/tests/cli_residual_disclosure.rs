//! Independent post-transformation disclosure measurement (issue #294).
//!
//! The fixtures in this file declare their forbidden and allowed values by
//! hand. The checker never calls the detector or `verify` as an oracle; it
//! inspects the actual `sanitize` CLI output, stderr, audit file, and
//! `context.sanitize` MCP stdio response for each forbidden value and checks
//! that the annotated allowed text and parseability survive. Reports and
//! failure messages contain case IDs and counts only, never fixture text.
//!
//! The protected vault file is excluded from the public-output checks: it holds
//! original values by design, as documented in README.md.

mod common;

use common::{McpSession, cmd, content_text, temp_dir, tool_call};
use serde::Serialize;
use serde_json::Value;
#[cfg(unix)]
use std::fs;
use std::path::Path;

/// Synthetic credential fixture (test-only literal, never a real secret).
const CREDENTIAL: &str = "sk-test-0123456789abcdef";
/// Synthetic email fixture.
const EMAIL: &str = "alice@example.com";
/// Recognizable credential suffix fragment.
const HEX_TAIL: &str = concat!("01234567", "89abcdef");
/// Corpus revision for this hand-annotated fixture set.
const CORPUS_REVISION: &str = "residual-disclosure-v1";

/// One synthetic document with independent forbidden and allowed annotations.
struct Case {
    id: &'static str,
    text: String,
    /// Forbidden credential values and recognizable fragments.
    credentials: &'static [&'static str],
    /// Forbidden personal identifiers and recognizable fragments.
    identifiers: &'static [&'static str],
    /// Text that must survive the transformation.
    allowed: &'static [&'static str],
    /// Whether the sanitized document must remain valid JSON.
    parse_json: bool,
    /// Optional detector preset required to decode the fixture.
    detector: Option<&'static str>,
}

/// Build the hand-annotated synthetic fixtures.
fn cases() -> Vec<Case> {
    vec![
        Case {
            id: "cli_basic_multi_finding",
            text: format!("contact {EMAIL}; report-2026-12-18; deploy key {CREDENTIAL}\n"),
            credentials: &[CREDENTIAL, HEX_TAIL],
            identifiers: &[EMAIL, "alice@"],
            allowed: &["contact", "report-2026-12-18"],
            parse_json: false,
            detector: None,
        },
        Case {
            id: "repeated_identifier_and_ticket",
            text: format!("owner {EMAIL}; cc {EMAIL}; ticket OPS-4481\n"),
            credentials: &[],
            identifiers: &[EMAIL],
            allowed: &["ticket OPS-4481"],
            parse_json: false,
            detector: None,
        },
        Case {
            id: "json_payload_escaping",
            text: format!(
                "{{\"email\":\"{EMAIL}\",\"note\":\"keep-order-7781\",\"key\":\"{CREDENTIAL}\"}}"
            ),
            credentials: &[CREDENTIAL, HEX_TAIL],
            identifiers: &[EMAIL],
            allowed: &["keep-order-7781"],
            parse_json: true,
            detector: None,
        },
        Case {
            id: "unicode_context",
            text: format!("Müller schrieb an {EMAIL} über Projekt-Übersicht 2026\n"),
            credentials: &[],
            identifiers: &[EMAIL],
            allowed: &["Müller", "Projekt-Übersicht 2026"],
            parse_json: false,
            detector: None,
        },
        Case {
            id: "encoded_form_extended",
            text: "mail c2FsaWNlQGV4YW1wbGUuY29t; key c2stdGVzdC0wMTIzNDU2Nzg5YWJjZGVm; report-2026-12-18\n"
                .to_owned(),
            credentials: &[
                "c2stdGVzdC0wMTIzNDU2Nzg5YWJjZGVm",
                "c2stdGVzdC0wMTIz",
                CREDENTIAL,
                HEX_TAIL,
            ],
            identifiers: &["c2FsaWNlQGV4YW1wbGUuY29t", "c2FsaWNl", EMAIL],
            allowed: &["report-2026-12-18"],
            parse_json: false,
            detector: Some("extended"),
        },
    ]
}

/// One channel's aggregate measurement; empty denominators serialize as null.
#[derive(Debug, Default, Serialize)]
struct Summary {
    tested_documents: usize,
    affected_documents: usize,
    seeded_credentials: usize,
    leaked_credentials: usize,
    leaked_credential_ratio: Option<f64>,
    seeded_identifiers: usize,
    leaked_identifiers: usize,
    leaked_identifier_ratio: Option<f64>,
    annotated_controls: usize,
    unnecessary_edits: usize,
    parse_expected: usize,
    parse_success: usize,
    parse_success_ratio: Option<f64>,
    restore_expected: usize,
    restore_success: usize,
    restore_success_ratio: Option<f64>,
    error_documents_tested: usize,
    error_documents_clean: usize,
}

/// Ratio with an unavailable (`None`) empty denominator.
fn ratio(part: usize, total: usize) -> Option<f64> {
    if total == 0 {
        return None;
    }
    let part = u32::try_from(part).ok()?;
    let total = u32::try_from(total).ok()?;
    Some(f64::from(part) / f64::from(total))
}

impl Summary {
    /// Fill the optional ratios, leaving empty denominators unavailable.
    fn finish(&mut self) {
        self.leaked_credential_ratio = ratio(self.leaked_credentials, self.seeded_credentials);
        self.leaked_identifier_ratio = ratio(self.leaked_identifiers, self.seeded_identifiers);
        self.parse_success_ratio = ratio(self.parse_success, self.parse_expected);
        self.restore_success_ratio = ratio(self.restore_success, self.restore_expected);
    }
}

/// Measure one document against its annotations.
///
/// `public_outputs` are all public output channels for the document; the first
/// entry is the payload that must keep the allowed text and parseability.
fn measure_document(case: &Case, public_outputs: &[&str], summary: &mut Summary) -> bool {
    summary.tested_documents += 1;
    summary.seeded_credentials += case.credentials.len();
    summary.seeded_identifiers += case.identifiers.len();
    summary.annotated_controls += case.allowed.len();

    let mut affected = false;
    for needle in case.credentials {
        if public_outputs.iter().any(|output| output.contains(needle)) {
            summary.leaked_credentials += 1;
            affected = true;
        }
    }
    for needle in case.identifiers {
        if public_outputs.iter().any(|output| output.contains(needle)) {
            summary.leaked_identifiers += 1;
            affected = true;
        }
    }
    if affected {
        summary.affected_documents += 1;
    }

    let payload = public_outputs.first().copied().unwrap_or_default();
    for allowed in case.allowed {
        if !payload.contains(allowed) {
            summary.unnecessary_edits += 1;
        }
    }
    if case.parse_json {
        summary.parse_expected += 1;
        if serde_json::from_str::<Value>(payload).is_ok() {
            summary.parse_success += 1;
        }
    }
    affected
}

/// Assert a channel leaked nothing and broke no utility annotation.
fn assert_clean(channel: &str, summary: &Summary) {
    assert_eq!(
        summary.leaked_credentials, 0,
        "{channel}: leaked_credentials={} seeded_credentials={}",
        summary.leaked_credentials, summary.seeded_credentials
    );
    assert_eq!(
        summary.leaked_identifiers, 0,
        "{channel}: leaked_identifiers={} seeded_identifiers={}",
        summary.leaked_identifiers, summary.seeded_identifiers
    );
    assert_eq!(
        summary.unnecessary_edits, 0,
        "{channel}: unnecessary_edits={} annotated_controls={}",
        summary.unnecessary_edits, summary.annotated_controls
    );
    assert_eq!(
        summary.parse_success, summary.parse_expected,
        "{channel}: parse_success={} parse_expected={}",
        summary.parse_success, summary.parse_expected
    );
    assert_eq!(
        summary.restore_success, summary.restore_expected,
        "{channel}: restore_success={} restore_expected={}",
        summary.restore_success, summary.restore_expected
    );
    assert_eq!(
        summary.error_documents_clean, summary.error_documents_tested,
        "{channel}: error_documents_clean={} error_documents_tested={}",
        summary.error_documents_clean, summary.error_documents_tested
    );
}

/// The checker must flag a deliberately leaking output and a lost control.
#[test]
fn checker_flags_a_deliberately_leaking_and_mutated_output() {
    let fixtures = cases();
    let case = &fixtures[0];
    let mut leaking = Summary::default();
    let affected = measure_document(case, &[&case.text], &mut leaking);
    assert!(
        affected,
        "case {}: checker did not flag raw output",
        case.id
    );
    assert!(
        leaking.leaked_credentials > 0 && leaking.leaked_identifiers > 0,
        "case {}: leaked_credentials={} leaked_identifiers={}",
        case.id,
        leaking.leaked_credentials,
        leaking.leaked_identifiers
    );

    let mut mutated = Summary::default();
    let affected = measure_document(case, &["<placeholder only>\n"], &mut mutated);
    assert!(
        !affected,
        "case {}: placeholder output flagged as leak",
        case.id
    );
    assert!(
        mutated.unnecessary_edits > 0,
        "case {}: unnecessary_edits=0 annotated_controls={}",
        case.id,
        mutated.annotated_controls
    );
}

/// Verify right-session restore and wrong-session isolation for one case.
fn measure_restore(dir: &Path, case: &Case, sanitized: &str, vault: &str, summary: &mut Summary) {
    summary.restore_expected = 1;
    let wrong = cmd(dir)
        .args(["restore", "--session", "other-scope", "--vault-file", vault])
        .write_stdin(sanitized.as_bytes())
        .assert()
        .success();
    let wrong_out = String::from_utf8_lossy(&wrong.get_output().stdout).into_owned();
    assert!(
        !wrong_out.contains(CREDENTIAL) && !wrong_out.contains(EMAIL),
        "CLI case {}: wrong-session restore leaked a value",
        case.id
    );
    let right = cmd(dir)
        .args(["restore", "--session", "s1", "--vault-file", vault])
        .write_stdin(sanitized.as_bytes())
        .assert()
        .success();
    let restored = String::from_utf8_lossy(&right.get_output().stdout);
    // The right session restores the identifier; the secret stays redacted.
    let identifier_restored = restored.contains(EMAIL)
        && case
            .allowed
            .iter()
            .all(|allowed| restored.contains(allowed));
    let secret_stays_redacted = restored.contains("__DO_PRIVATE_REDACTED__")
        && !restored.contains(CREDENTIAL)
        && !restored.contains(HEX_TAIL);
    if identifier_restored && secret_stays_redacted {
        summary.restore_success = 1;
    }
}

/// Error responses must not echo forbidden values.
fn measure_errors(dir: &Path, summary: &mut Summary) {
    for (label, input) in [
        (
            "over_budget",
            format!("mail {EMAIL} and key {CREDENTIAL}\n"),
        ),
        ("invalid_utf8", format!("mail {EMAIL}\n")),
    ] {
        summary.error_documents_tested += 1;
        let mut command = cmd(dir);
        command.args(["sanitize", "--session", "s1"]);
        if label == "over_budget" {
            command.args(["--max-total-bytes", "4"]);
        }
        let mut input_bytes = input.into_bytes();
        if label == "invalid_utf8" {
            input_bytes.extend_from_slice(&[0xFF]);
        }
        let assert = command.write_stdin(input_bytes).assert().failure();
        let stdout = assert.get_output().stdout.clone();
        let stderr = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
        let clean = stdout.is_empty()
            && !stderr.contains(CREDENTIAL)
            && !stderr.contains(EMAIL)
            && !stderr.contains(HEX_TAIL);
        if clean {
            summary.error_documents_clean += 1;
        }
    }
}

/// Measure all CLI fixtures over stdout, stderr, audit, and restore output.
fn measure_cli(fixtures: &[Case], dir: &Path) -> Summary {
    let mut cli = Summary::default();
    let mut restore: Option<(String, String)> = None;
    for (index, case) in fixtures.iter().enumerate() {
        let audit = dir.join(format!("audit-{index}.jsonl"));
        #[cfg(not(unix))]
        let _ = &audit;
        let vault = dir.join(format!("vault-{index}.json"));
        let mut command = cmd(dir);
        command
            .args(["sanitize", "--session", "s1"])
            .arg("--vault-file")
            .arg(&vault);
        #[cfg(unix)]
        command.arg("--audit-file").arg(&audit);
        if let Some(detector) = case.detector {
            command.args(["--detector", detector]);
        }
        let assert = command.write_stdin(case.text.as_bytes()).assert().success();
        let stdout = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
        let stderr = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
        #[cfg(unix)]
        let audit_text = fs::read_to_string(&audit).unwrap_or_default();
        #[cfg(not(unix))]
        let audit_text = String::new();
        let affected = measure_document(case, &[&stdout, &stderr, &audit_text], &mut cli);
        assert!(
            !affected,
            "CLI case {}: affected_documents={} leaked_credentials={} leaked_identifiers={}",
            case.id, cli.affected_documents, cli.leaked_credentials, cli.leaked_identifiers
        );
        if index == 0 {
            restore = Some((stdout, vault.display().to_string()));
        }
    }
    if let Some((sanitized, vault)) = restore {
        measure_restore(dir, &fixtures[0], &sanitized, &vault, &mut cli);
    }
    measure_errors(dir, &mut cli);
    cli.finish();
    cli
}

/// Measure all MCP stdio fixtures over response, payload, stderr, and audit.
fn measure_mcp(fixtures: &[Case]) -> Summary {
    let mut mcp = Summary::default();
    let mcp_dir = temp_dir();
    for (index, case) in fixtures.iter().enumerate() {
        let audit = mcp_dir.path().join(format!("mcp-audit-{index}.jsonl"));
        #[cfg(not(unix))]
        let _ = &audit;
        #[cfg(unix)]
        let audit_arg = audit.display().to_string();
        let mut extra: Vec<&str> = Vec::new();
        #[cfg(unix)]
        {
            extra.push("--audit-file");
            extra.push(&audit_arg);
        }
        if let Some(detector) = case.detector {
            extra.push("--detector");
            extra.push(detector);
        }
        let mut session = McpSession::start_with(&extra);
        let response = session.send(&tool_call(
            "context.sanitize",
            &serde_json::json!({"text": case.text, "session": "s1"}),
        ));
        let decoded = content_text(&response);
        let serialized = response.to_string();
        let stderr = session.close_with_stderr();
        #[cfg(unix)]
        let audit_text = fs::read_to_string(&audit).unwrap_or_default();
        #[cfg(not(unix))]
        let audit_text = String::new();
        let affected = measure_document(
            case,
            &[&decoded, &serialized, &stderr, &audit_text],
            &mut mcp,
        );
        assert!(
            !affected,
            "MCP case {}: affected_documents={} leaked_credentials={} leaked_identifiers={}",
            case.id, mcp.affected_documents, mcp.leaked_credentials, mcp.leaked_identifiers
        );
    }
    mcp.finish();
    mcp
}

/// Report shape; counts only, no fixture text or values.
#[derive(Serialize)]
struct Report<'a> {
    corpus_revision: &'static str,
    cli: &'a Summary,
    mcp: &'a Summary,
}

#[test]
fn cli_and_mcp_outputs_keep_no_residual_values() {
    let fixtures = cases();
    let dir = temp_dir();
    let cli = measure_cli(&fixtures, dir.path());
    let mcp = measure_mcp(&fixtures);
    assert_clean("CLI", &cli);
    assert_clean("MCP", &mcp);
    assert!(
        cli.restore_expected == 1 && cli.restore_success == 1,
        "CLI: restore_success={} restore_expected={}",
        cli.restore_success,
        cli.restore_expected
    );
    let report = Report {
        corpus_revision: CORPUS_REVISION,
        cli: &cli,
        mcp: &mcp,
    };
    match serde_json::to_string(&report) {
        Ok(json) => println!("RESIDUAL_DISCLOSURE_REPORT {json}"),
        Err(error) => panic!("cannot serialize the residual disclosure report: {error}"),
    }
}
