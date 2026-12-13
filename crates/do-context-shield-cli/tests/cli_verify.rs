//! Black-box tests for the `verify` exit-status contract (issue #260).
//!
//! Status: 0 scan completed below the threshold (including `--fail-on none`),
//! 1 scan completed and met the threshold, 2 invalid invocation or
//! configuration, 3 scan or report could not complete. Decisions mirror the
//! `context.verify` MCP fixtures: an email passes `secrets` and fails `any`, a
//! credential fails `secrets`, and `none` is report only.

mod common;

use common::{cmd, temp_dir};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

/// Synthetic credential fixture (same literal shape as the MCP verify tests).
const CREDENTIAL: &str = "sk-test-0123456789abcdef";

fn write_file(path: &Path, contents: &str) {
    if let Err(error) = fs::write(path, contents) {
        panic!("cannot write {}: {error}", path.display());
    }
}

fn stdout_of(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

fn stderr_of(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stderr).into_owned()
}

fn parse_json(text: &str) -> Value {
    match serde_json::from_str(text) {
        Ok(value) => value,
        Err(error) => panic!("stdout is not JSON ({error}): {text}"),
    }
}

#[test]
fn clean_input_exits_0_with_an_empty_report() {
    let dir = temp_dir();
    let out = cmd(dir.path())
        .arg("verify")
        .write_stdin("nothing unusual in this reply\n")
        .assert()
        .code(0);
    let report = parse_json(&stdout_of(&out));
    assert_eq!(report["failed"], json!(false));
    assert_eq!(report["secrets_present"], json!(false));
    assert_eq!(report["fail_on"], json!("secrets"));
    assert_eq!(report["entities"].as_array().map(Vec::len), Some(0));
}

#[test]
fn email_passes_the_secrets_threshold_and_reports_no_value() {
    let dir = temp_dir();
    let out = cmd(dir.path())
        .arg("verify")
        .write_stdin("contact alice@example.com\n")
        .assert()
        .code(0);
    let stdout = stdout_of(&out);
    assert!(!stdout.contains("alice@example.com"), "{stdout}");
    assert!(!stderr_of(&out).contains("alice@example.com"));
    let report = parse_json(&stdout);
    assert_eq!(report["failed"], json!(false));
    assert_eq!(report["secrets_present"], json!(false));
    let Some(entities) = report["entities"].as_array() else {
        panic!("missing entities: {report}");
    };
    assert_eq!(entities.len(), 1, "{report}");
    assert_eq!(entities[0]["kind"], json!("email"));
}

#[test]
fn credential_meets_the_secrets_threshold_and_exits_1() {
    let dir = temp_dir();
    let out = cmd(dir.path())
        .arg("verify")
        .write_stdin(format!("key = {CREDENTIAL}\n"))
        .assert()
        .code(1);
    let stdout = stdout_of(&out);
    let stderr = stderr_of(&out);
    assert!(!stdout.contains(CREDENTIAL), "{stdout}");
    assert!(!stderr.contains(CREDENTIAL), "{stderr}");
    let report = parse_json(&stdout);
    assert_eq!(report["failed"], json!(true));
    assert_eq!(report["secrets_present"], json!(true));
}

#[test]
fn any_threshold_fails_on_an_email_and_exits_1() {
    let dir = temp_dir();
    let out = cmd(dir.path())
        .args(["verify", "--fail-on", "any"])
        .write_stdin("contact alice@example.com\n")
        .assert()
        .code(1);
    assert!(!stdout_of(&out).contains("alice@example.com"));
    let report = parse_json(&stdout_of(&out));
    assert_eq!(report["failed"], json!(true));
    assert_eq!(report["secrets_present"], json!(false));
}

#[test]
fn none_threshold_is_report_only_and_exits_0() {
    let dir = temp_dir();
    let out = cmd(dir.path())
        .args(["verify", "--fail-on", "none"])
        .write_stdin(format!("key = {CREDENTIAL}\n"))
        .assert()
        .code(0);
    assert!(!stdout_of(&out).contains(CREDENTIAL));
    let report = parse_json(&stdout_of(&out));
    assert_eq!(report["failed"], json!(false));
    // The finding is still reported, so a caller can see what it chose to pass.
    assert_eq!(report["secrets_present"], json!(true));
}

#[test]
fn unknown_fail_on_is_an_invocation_error_and_exits_2() {
    let dir = temp_dir();
    cmd(dir.path())
        .args(["verify", "--fail-on", "sometimes"])
        .write_stdin("plain\n")
        .assert()
        .code(2);
}

#[test]
fn invalid_configuration_exits_2() {
    let dir = temp_dir();
    write_file(
        &dir.path().join("do-context-shield.toml"),
        "nonsense = true\n",
    );
    let out = cmd(dir.path())
        .arg("verify")
        .write_stdin("plain\n")
        .assert()
        .code(2);
    assert!(
        !stderr_of(&out).is_empty(),
        "the configuration error is reported"
    );
}

#[test]
fn invalid_utf8_exits_3_even_with_fail_on_none() {
    let dir = temp_dir();
    let out = cmd(dir.path())
        .args(["verify", "--fail-on", "none"])
        .write_stdin(vec![0xFF, 0xFE, b'a'])
        .assert()
        .code(3);
    // A failed scan never produces a report to mistake for a clean verdict.
    assert!(stdout_of(&out).is_empty(), "{}", stdout_of(&out));
}

#[test]
fn unavailable_detector_exits_3() {
    let dir = temp_dir();
    // A process detector without an executable cannot be built.
    let out = cmd(dir.path())
        .args(["verify", "--detector", "process"])
        .write_stdin("plain\n")
        .assert()
        .code(3);
    assert!(stdout_of(&out).is_empty(), "{}", stdout_of(&out));
}

#[test]
fn verify_creates_no_vault_or_audit_state() {
    let dir = temp_dir();
    cmd(dir.path())
        .arg("verify")
        .write_stdin(format!("key = {CREDENTIAL}\n"))
        .assert()
        .code(1);
    let mut entries: Vec<String> = Vec::new();
    match fs::read_dir(dir.path()) {
        Ok(read) => {
            for entry in read {
                match entry {
                    Ok(entry) => entries.push(entry.file_name().to_string_lossy().into_owned()),
                    Err(error) => panic!("cannot read a directory entry: {error}"),
                }
            }
        }
        Err(error) => panic!("cannot list {}: {error}", dir.path().display()),
    }
    assert!(entries.is_empty(), "verify wrote state: {entries:?}");
}

#[cfg(target_os = "linux")]
#[test]
fn unwritable_report_exits_3_and_never_zero() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = temp_dir();
    let full = match fs::OpenOptions::new().write(true).open("/dev/full") {
        Ok(file) => file,
        Err(error) => panic!("cannot open /dev/full: {error}"),
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_do-context-shield"));
    command
        .arg("verify")
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::from(full))
        .stderr(Stdio::null());
    for name in common::CONFIG_ENV_VARS {
        command.env_remove(name);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => panic!("cannot spawn `do-context-shield verify`: {error}"),
    };
    match child.stdin.as_mut() {
        Some(stdin) => {
            if let Err(error) = stdin.write_all(b"nothing unusual\n") {
                panic!("cannot write stdin: {error}");
            }
        }
        None => panic!("piped stdin missing"),
    }
    drop(child.stdin.take());
    let status = match child.wait() {
        Ok(status) => status,
        Err(error) => panic!("cannot wait for the child: {error}"),
    };
    assert_eq!(status.code(), Some(3), "an unwritable report is incomplete");
}
