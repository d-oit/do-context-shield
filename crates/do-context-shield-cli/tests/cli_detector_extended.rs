//! Black-box tests for `--detector extended`.
//!
//! The preset runs decode-with-regex once and entropy once, then merges both
//! lists by precedence. These tests pin the user-visible result: a mixed
//! document is reported consistently by `inspect` and `verify`, credentials are
//! redacted irreversibly, the email pseudonym is stable, and re-sanitizing the
//! output changes nothing.

mod common;

use common::{cmd, temp_dir};
use serde_json::Value;
use std::path::Path;

/// Synthetic high-entropy credential: 42 mixed letters and digits, and no
/// credential keyword, so only the standalone entropy path admits it.
const TOKEN: &str = "Zx9Qm2Lp7Rt4Vb8Nc3Hd6Kf1Ws5Yj0GaQeR7Tu2Io";

/// Captured stdout as text.
fn stdout_of(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

/// Parse captured stdout as JSON, naming the raw output on failure.
fn parse_json(stdout: &str) -> Value {
    match serde_json::from_str(stdout) {
        Ok(value) => value,
        Err(error) => panic!("stdout is not valid JSON: {error} (stdout: {stdout:?})"),
    }
}

/// Kinds reported by an `inspect` report.
fn kinds(report: &Value) -> Vec<String> {
    let Some(entities) = report["entities"].as_array() else {
        panic!("missing entities: {report}");
    };
    entities
        .iter()
        .filter_map(|entity| entity["kind"].as_str().map(str::to_owned))
        .collect()
}

/// `sanitize --session <session> --detector extended`, `input` on stdin.
fn sanitize(dir: &Path, session: &str, input: &str) -> String {
    let assert = cmd(dir)
        .args(["sanitize", "--session", session, "--detector", "extended"])
        .write_stdin(input)
        .assert()
        .success();
    stdout_of(&assert)
}

#[test]
fn inspect_reports_every_half_without_values() {
    let dir = temp_dir();
    let input =
        "from jane@example.test, SSN 123-45-6789, token Zx9Qm2Lp7Rt4Vb8Nc3Hd6Kf1Ws5Yj0GaQeR7Tu2Io";
    let assert = cmd(dir.path())
        .args(["inspect", "--detector", "extended"])
        .write_stdin(input)
        .assert()
        .success();
    let stdout = stdout_of(&assert);
    let report = parse_json(&stdout);
    let kinds = kinds(&report);
    assert!(kinds.iter().any(|kind| kind == "email"), "{kinds:?}");
    assert!(kinds.iter().any(|kind| kind == "ssn"), "{kinds:?}");
    assert!(
        kinds.iter().any(|kind| kind == "generic_secret"),
        "{kinds:?}"
    );
    // The privacy invariant: no matched text travels back.
    for raw in ["jane@example.test", "123-45-6789", TOKEN] {
        assert!(!stdout.contains(raw), "{raw} leaked: {stdout}");
    }
}

#[test]
fn sanitize_redacts_secrets_and_repeats_one_email_pseudonym() {
    let dir = temp_dir();
    let input = "a jane@example.test b jane@example.test c 123-45-6789 d Zx9Qm2Lp7Rt4Vb8Nc3Hd6Kf1Ws5Yj0GaQeR7Tu2Io";
    let output = sanitize(dir.path(), "s1", input);
    for raw in ["jane@example.test", "123-45-6789", TOKEN] {
        assert!(!output.contains(raw), "{raw} leaked: {output}");
    }
    let pseudonyms: Vec<&str> = output
        .split_whitespace()
        .filter(|word| word.starts_with("__DO_PRIVATE_EMAIL_"))
        .collect();
    assert_eq!(pseudonyms.len(), 2, "{output}");
    assert_eq!(pseudonyms[0], pseudonyms[1], "{output}");
    // Re-sanitizing leaves the output unchanged: placeholders are not
    // re-detected, so the mappings stay restorable.
    let second = sanitize(dir.path(), "s1", &output);
    assert_eq!(second, output);
}

#[test]
fn verify_treats_the_extended_secret_as_a_secret() {
    let dir = temp_dir();
    let failing = cmd(dir.path())
        .args(["verify", "--detector", "extended"])
        .write_stdin(format!("token {TOKEN}\n"))
        .assert()
        .code(1);
    let report = parse_json(&stdout_of(&failing));
    assert_eq!(report["secrets_present"], Value::Bool(true));
    assert_eq!(report["failed"], Value::Bool(true));

    // Report-only mode: the finding is still reported, the gate does not fire.
    let reporting = cmd(dir.path())
        .args(["verify", "--detector", "extended", "--fail-on", "none"])
        .write_stdin(format!("token {TOKEN}\n"))
        .assert()
        .code(0);
    let report = parse_json(&stdout_of(&reporting));
    assert_eq!(report["secrets_present"], Value::Bool(true));
    assert_eq!(report["failed"], Value::Bool(false));
}

#[test]
fn plain_text_reports_nothing() {
    let dir = temp_dir();
    let assert = cmd(dir.path())
        .args(["inspect", "--detector", "extended"])
        .write_stdin("hello world, nothing to see here\n")
        .assert()
        .success();
    let report = parse_json(&stdout_of(&assert));
    assert_eq!(report, serde_json::json!({ "entities": [] }));
}

#[test]
fn unicode_prefix_keeps_spans_on_character_boundaries() {
    let dir = temp_dir();
    // Four-byte emoji plus a space: the email starts at byte 5.
    let assert = cmd(dir.path())
        .args(["inspect", "--detector", "extended"])
        .write_stdin("😀 jane@example.test")
        .assert()
        .success();
    let report = parse_json(&stdout_of(&assert));
    let Some(entities) = report["entities"].as_array() else {
        panic!("missing entities: {report}");
    };
    assert_eq!(entities.len(), 1, "{report}");
    assert_eq!(entities[0]["kind"], "email");
    assert_eq!(entities[0]["start"], 5);

    let output = sanitize(dir.path(), "s1", "😀 jane@example.test");
    assert!(output.starts_with("😀 "), "{output}");
    assert!(!output.contains("jane@example.test"), "{output}");
}

#[test]
fn the_configuration_file_selects_the_preset() {
    let dir = temp_dir();
    common::write_config(
        &dir.path().join("do-context-shield.toml"),
        "[plugins]\ndetector = \"extended\"\n",
    );
    let assert = cmd(dir.path())
        .arg("inspect")
        .write_stdin("token Zx9Qm2Lp7Rt4Vb8Nc3Hd6Kf1Ws5Yj0GaQeR7Tu2Io")
        .assert()
        .success();
    let report = parse_json(&stdout_of(&assert));
    assert!(
        kinds(&report).iter().any(|kind| kind == "generic_secret"),
        "{report}"
    );
}

#[test]
fn mcp_startup_accepts_the_preset() {
    let mut session = common::McpSession::start_with(&["--detector", "extended"]);
    let sanitized = common::content_text(&session.send(&common::tool_call(
        "context.sanitize",
        &serde_json::json!({
            "text": "mail jane@example.test token Zx9Qm2Lp7Rt4Vb8Nc3Hd6Kf1Ws5Yj0GaQeR7Tu2Io",
            "session": "s1"
        }),
    )));
    assert!(!sanitized.contains("jane@example.test"), "{sanitized}");
    assert!(!sanitized.contains(TOKEN), "{sanitized}");
    session.close();
}

#[test]
fn doctor_reports_the_preset_ready() {
    let dir = temp_dir();
    let assert = cmd(dir.path())
        .args(["doctor", "--detector", "extended", "--format", "json"])
        .assert()
        .success();
    let report = parse_json(&stdout_of(&assert));
    assert_eq!(report["detector"], "extended");
    assert_eq!(report["available"], Value::Bool(true));
    assert_eq!(report["reason_code"], "ready");
}
