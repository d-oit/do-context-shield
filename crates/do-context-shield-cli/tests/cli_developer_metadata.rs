//! Developer-metadata channel audit regression fixtures (issue #296).
//!
//! Fixtures use synthetic markers in Git author/remote metadata, stack-trace
//! paths on POSIX and Windows, an internal host, a cloud account ID, and a CI
//! variable. Tests check expected visibility per channel: sensitive values are
//! redacted, useful source locations keep separators and line numbers, and
//! tool-added file names stay out of redacted `--path` reports and warnings.
//! The encrypted vault and audit file must not contain raw markers.

mod common;

use common::{McpSession, cmd, content_text, temp_dir, tool_call};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

const EMAIL: &str = "ada.synthetic@example.com";
const TOKEN: &str = "TEST_ONLY_NOT_A_REAL_SECRET_0099";
const UNISSUED_KEY: &str = "sk-test-0123456789abcdef";
const POSIX_PATH: &str = "/home/ada.synthetic/private-repo/src/lib.rs:42";
const WINDOWS_PATH: &str = r"C:\Users\ada.synthetic\private-repo\src\lib.rs:42";
const INTERNAL_HOST: &str = "git.internal.example.test";
const PRIVATE_REMOTE: &str = "git@git.internal.example.test:acme-private/secret-repo.git";
const CLOUD_ACCOUNT: &str = "123456789012";
const ROOT_NAME: &str = "private-root-dir";
const NOTES_NAME: &str = "ada.synthetic-notes.txt";
const SECOND_NAME: &str = "second-private-file.txt";
const BINARY_NAME: &str = "secret-binary-name.bin";
const OVERSIZED_NAME: &str = "secret-oversized-name.txt";

/// Synthetic pasted trace with developer metadata in user content.
fn trace_fixture() -> String {
    format!(
        "Author: Ada Synthetic <{EMAIL}>\nRemote: {PRIVATE_REMOTE}\nStacktrace:\n  at posix ({POSIX_PATH})\n  at windows ({WINDOWS_PATH})\nHost: {INTERNAL_HOST}\nAccount: {CLOUD_ACCOUNT}\nCI_JOB_TOKEN=\"{TOKEN}\"\nKey: {UNISSUED_KEY}\n"
    )
}

fn write_file(path: &Path, content: &str) {
    if let Err(error) = fs::write(path, content) {
        panic!("cannot write fixture file: {error}");
    }
}

/// Build a tree with two text files, one binary file, and one oversized file.
fn tree_with_skips(dir: &Path) -> PathBuf {
    let root = dir.join(ROOT_NAME);
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create fixture tree: {error}");
    }
    write_file(&root.join(NOTES_NAME), &format!("mail {EMAIL}\n"));
    write_file(&root.join(SECOND_NAME), &format!("trace {WINDOWS_PATH}\n"));
    if let Err(error) = fs::write(root.join(BINARY_NAME), [0_u8, 1, 2]) {
        panic!("cannot write binary fixture: {error}");
    }
    let oversized = "a".repeat(2000);
    write_file(&root.join(OVERSIZED_NAME), &oversized);
    root
}

fn parse_json(stdout: &str) -> Value {
    match serde_json::from_str(stdout) {
        Ok(value) => value,
        Err(error) => panic!("report is not valid JSON: {error}"),
    }
}

fn stderr_of(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stderr).into_owned()
}

fn stdout_of(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

#[test]
fn user_content_keeps_source_locations_and_redacts_secrets() {
    let dir = temp_dir();
    let audit = dir.path().join("audit.jsonl");
    #[cfg(not(unix))]
    let _ = &audit;
    let mut command = cmd(dir.path());
    command.args(["sanitize", "--session", "meta"]);
    #[cfg(unix)]
    command.arg("--audit-file").arg(&audit);
    let out = command.write_stdin(trace_fixture()).assert().success();
    let stdout = stdout_of(&out);
    let stderr = stderr_of(&out);
    assert!(!stdout.contains(EMAIL), "email marker leaked");
    assert!(!stdout.contains(TOKEN), "ci token marker leaked");
    assert!(!stdout.contains(UNISSUED_KEY), "unissued key marker leaked");
    assert!(!stderr.contains(EMAIL) && !stderr.contains(TOKEN));
    // Useful source locations, separators, and line numbers are preserved.
    assert!(stdout.contains(POSIX_PATH), "posix source location changed");
    assert!(
        stdout.contains(WINDOWS_PATH),
        "windows source location changed"
    );
    assert!(stdout.contains("src/lib.rs:42"), "relative source lost");
    // Free-form metadata inside pasted content is not a default detection rule.
    assert!(stdout.contains(INTERNAL_HOST), "internal host changed");
    assert!(
        stdout.contains("acme-private/secret-repo"),
        "remote changed"
    );
    assert!(stdout.contains(CLOUD_ACCOUNT), "account number changed");
    #[cfg(unix)]
    {
        let audit_text = fs::read_to_string(&audit).unwrap_or_default();
        assert!(!audit_text.is_empty(), "audit file is missing");
        for marker in [EMAIL, TOKEN, UNISSUED_KEY, INTERNAL_HOST, CLOUD_ACCOUNT] {
            assert!(!audit_text.contains(marker), "audit leaked a marker");
        }
    }
}

#[test]
fn redact_paths_hides_file_names_from_reports_and_skip_warnings() {
    let dir = temp_dir();
    let root = tree_with_skips(dir.path());

    // Default inspect keeps downloadable local paths and warns with names.
    let default_out = cmd(dir.path())
        .args(["inspect", "--path"])
        .arg(&root)
        .assert()
        .success();
    let default_json = parse_json(&stdout_of(&default_out));
    let default_path = default_json["files"][0]["path"]
        .as_str()
        .unwrap_or_default();
    assert!(
        default_path.ends_with(NOTES_NAME),
        "default report lost path"
    );
    assert!(!stderr_of(&default_out).contains(NOTES_NAME));
    assert!(stderr_of(&default_out).contains(BINARY_NAME));

    for args in [
        vec!["inspect", "--path"],
        vec!["sanitize", "--session", "meta", "--check", "--path"],
    ] {
        let out = cmd(dir.path())
            .args(&args)
            .arg(&root)
            .args(["--max-file-bytes", "1000", "--redact-paths"])
            .assert()
            .success();
        let stdout = stdout_of(&out);
        let stderr = stderr_of(&out);
        let report = parse_json(&stdout);
        assert_eq!(report["coverage"]["selected"], 4, "coverage counts changed");
        assert_eq!(report["coverage"]["scanned"], 2, "coverage counts changed");
        assert_eq!(report["coverage"]["complete"], false);
        assert!(report["files"][0].get("path").is_none());
        assert!(report["files"][1].get("path").is_none());
        assert_eq!(report["files"][0]["id"], 1);
        assert_eq!(report["files"][1]["id"], 2);
        assert_eq!(report["skipped"].as_array().map(Vec::len), Some(2));
        for skipped in report["skipped"].as_array().into_iter().flatten() {
            assert!(skipped.get("path").is_none(), "skipped path remained");
        }
        assert!(stderr.contains("id 3"), "skip warning lost report id");
        assert!(stderr.contains("id 4"), "skip warning lost report id");
        for name in [
            ROOT_NAME,
            NOTES_NAME,
            SECOND_NAME,
            BINARY_NAME,
            OVERSIZED_NAME,
        ] {
            assert!(!stdout.contains(name), "redacted report leaked a name");
            assert!(!stderr.contains(name), "redacted warning leaked a name");
        }
        assert!(!stdout.contains(EMAIL), "report leaked user content");
    }
}

#[test]
fn redacted_path_failures_omit_names_and_keep_exit_codes() {
    let dir = temp_dir();
    let root = dir.path().join(ROOT_NAME);
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create fixture tree: {error}");
    }
    if let Err(error) = fs::write(root.join("bad-secret-name.log"), [0xFF, 0xFE, b'a']) {
        panic!("cannot write invalid fixture: {error}");
    }
    for args in [
        vec!["sanitize", "--session", "meta", "--path"],
        vec!["inspect", "--path"],
    ] {
        let out = cmd(dir.path())
            .args(&args)
            .arg(&root)
            .arg("--redact-paths")
            .assert()
            .code(1);
        let stderr = stderr_of(&out);
        assert!(stderr.contains("invalid UTF-8"), "wrong failure reason");
        assert!(!stderr.contains("bad-secret-name"), "failure leaked a name");
        assert!(out.get_output().stdout.is_empty());
    }
    let missing = root.join("missing-secret-name.log");
    let out = cmd(dir.path())
        .args(["inspect", "--path"])
        .arg(&missing)
        .arg("--redact-paths")
        .assert()
        .failure();
    let stderr = stderr_of(&out);
    assert!(
        !stderr.contains(ROOT_NAME),
        "missing-path error leaked root"
    );
    assert!(!stderr.contains("missing-secret-name"), "error leaked name");
}

#[test]
fn sanitize_path_redacts_headers_warnings_and_encrypted_vault() {
    let dir = temp_dir();
    let root = tree_with_skips(dir.path());
    let vault = dir.path().join("vault.json");
    let audit = dir.path().join("audit.jsonl");
    #[cfg(not(unix))]
    let _ = &audit;
    let key = dir.path().join("vault.key");
    let hex = "ab".repeat(32);
    write_file(&key, &format!("{hex}\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = fs::set_permissions(&key, fs::Permissions::from_mode(0o600)) {
            panic!("cannot restrict key fixture: {error}");
        }
    }
    let mut command = cmd(dir.path());
    command
        .args(["sanitize", "--session", "meta", "--path"])
        .arg(&root)
        .args(["--max-file-bytes", "1000", "--redact-paths", "--vault-file"])
        .arg(&vault)
        .arg("--vault-key-file")
        .arg(&key);
    #[cfg(unix)]
    command.arg("--audit-file").arg(&audit);
    let out = command.assert().success();
    let stdout = stdout_of(&out);
    let stderr = stderr_of(&out);
    assert!(stdout.contains("### do-context-shield: document 1"));
    assert!(stdout.contains("### do-context-shield: document 2"));
    assert!(!stdout.contains(EMAIL), "output leaked email");
    assert!(!stdout.contains(NOTES_NAME), "header leaked a name");
    assert!(!stderr.contains(NOTES_NAME) && !stderr.contains(BINARY_NAME));
    assert!(!stderr.contains(ROOT_NAME), "warning leaked root name");
    assert!(stderr.contains("id 3") && stderr.contains("id 4"));
    #[cfg(unix)]
    {
        let audit_text = fs::read_to_string(&audit).unwrap_or_default();
        assert!(!audit_text.is_empty());
        for marker in [EMAIL, ROOT_NAME, NOTES_NAME, BINARY_NAME] {
            assert!(!audit_text.contains(marker), "audit leaked a marker");
        }
    }
    let vault_text = fs::read_to_string(&vault).unwrap_or_default();
    assert!(!vault_text.is_empty(), "encrypted vault is missing");
    assert!(!vault_text.contains(EMAIL), "encrypted vault leaked email");
    assert!(
        !vault_text.contains(ROOT_NAME),
        "vault leaked a path marker"
    );
    assert!(
        !stdout.contains(&key.display().to_string()),
        "key path leaked"
    );
}

#[test]
fn mcp_responses_and_audit_stay_value_free() {
    let dir = temp_dir();
    let audit = dir.path().join("mcp-audit.jsonl");
    #[cfg(not(unix))]
    let _ = &audit;
    let audit_arg = audit.display().to_string();
    #[cfg(not(unix))]
    let _ = &audit_arg;
    #[cfg(unix)]
    let mut session = McpSession::start_with(&["--audit-file", &audit_arg]);
    #[cfg(not(unix))]
    let mut session = McpSession::start_with(&[]);
    let response = session.send(&tool_call(
        "context.sanitize",
        &serde_json::json!({"text": trace_fixture(), "session": "meta"}),
    ));
    let decoded = content_text(&response);
    let serialized = response.to_string();
    assert!(!serialized.contains(EMAIL) && !decoded.contains(EMAIL));
    assert!(!serialized.contains(TOKEN) && !decoded.contains(TOKEN));
    assert!(!serialized.contains(UNISSUED_KEY));
    assert!(decoded.contains(POSIX_PATH) && decoded.contains(WINDOWS_PATH));
    assert!(decoded.contains("src/lib.rs:42"));
    let bad = session.send(&tool_call(
        "context.sanitize",
        &serde_json::json!({
            "text": format!("mail {EMAIL}"),
            "session": "meta",
            "recipient": "not-a-recipient",
        }),
    ));
    let bad_serialized = bad.to_string();
    assert!(!bad_serialized.contains(EMAIL), "MCP error echoed input");
    assert!(
        !bad_serialized.contains(UNISSUED_KEY),
        "MCP error echoed key"
    );
    let stderr = session.close_with_stderr();
    for marker in [EMAIL, TOKEN, UNISSUED_KEY, INTERNAL_HOST, CLOUD_ACCOUNT] {
        assert!(!stderr.contains(marker), "MCP stderr leaked a marker");
    }
    #[cfg(unix)]
    {
        let audit_text = fs::read_to_string(&audit).unwrap_or_default();
        assert!(!audit_text.is_empty(), "MCP audit file is missing");
        for marker in [EMAIL, TOKEN, UNISSUED_KEY, POSIX_PATH, WINDOWS_PATH] {
            assert!(!audit_text.contains(marker), "MCP audit leaked a marker");
        }
    }
}

#[test]
fn process_plugin_failure_does_not_echo_metadata() {
    let dir = temp_dir();
    let program = dir.path().join("ada.synthetic-secret-plugin");
    let Some(program) = program.to_str() else {
        panic!("temp executable path is not valid UTF-8");
    };
    let out = cmd(dir.path())
        .args([
            "sanitize",
            "--session",
            "meta",
            "--detector",
            "process",
            "--detector-program",
            program,
        ])
        .write_stdin(format!("mail {EMAIL} key {UNISSUED_KEY}"))
        .assert()
        .code(1);
    let stderr = stderr_of(&out);
    assert!(stderr.contains("process detector failed to start"));
    assert!(!stderr.contains(program), "plugin path leaked");
    assert!(!stderr.contains(EMAIL) && !stderr.contains(UNISSUED_KEY));
    assert!(out.get_output().stdout.is_empty());
}
