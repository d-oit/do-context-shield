//! Black-box tests for coverage reporting in `inspect --path` and
//! `sanitize --check` (issue #284).
//!
//! Both informational reports must state which selected candidates were
//! skipped. The coverage shape matches `verify --path` on the same fixture, so
//! a caller can require complete coverage from a report. These commands keep
//! their warning-only exit behavior and never create vault or audit state.

mod common;

use common::{cmd, temp_dir};
use serde_json::Value;
use std::fs;
use std::path::Path;

const CREDENTIAL: &str = "sk-test-0123456789abcdef";

fn create_dir(path: &Path) {
    if let Err(error) = fs::create_dir_all(path) {
        panic!("cannot create {}: {error}", path.display());
    }
}

fn write_file(path: &Path, contents: &str) {
    if let Err(error) = fs::write(path, contents) {
        panic!("cannot write {}: {error}", path.display());
    }
}

fn write_bytes(path: &Path, contents: &[u8]) {
    if let Err(error) = fs::write(path, contents) {
        panic!("cannot write {}: {error}", path.display());
    }
}

fn stdout_of(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

fn parse_json(text: &str) -> Value {
    match serde_json::from_str(text) {
        Ok(value) => value,
        Err(error) => panic!("stdout is not JSON ({error}): {text}"),
    }
}

/// Sorted entry names below `path`, recursively.
fn listing(path: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) => panic!("cannot list {}: {error}", dir.display()),
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => panic!("cannot read an entry in {}: {error}", dir.display()),
            };
            let path = entry.path();
            names.push(path.to_string_lossy().into_owned());
            if path.is_dir() {
                stack.push(path);
            }
        }
    }
    names.sort();
    names
}

/// Run `inspect --path`, `sanitize --check`, and `verify --path` on one root
/// with the same walk bounds; return their parsed reports in that order.
fn three_reports(dir: &Path, root: &Path, extra: &[&str]) -> (Value, Value, Value) {
    let inspect = cmd(dir)
        .args(["inspect", "--path"])
        .arg(root)
        .args(extra)
        .assert()
        .success();
    let check = cmd(dir)
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(root)
        .arg("--check")
        .args(extra)
        .assert()
        .success();
    let inspect_stdout = stdout_of(&inspect);
    let check_stdout = stdout_of(&check);
    let verify = cmd(dir)
        .args(["verify", "--path"])
        .arg(root)
        .args(extra)
        .args(["--fail-on", "none"])
        .assert();
    let verify_stdout = stdout_of(&verify);
    for stdout in [&inspect_stdout, &check_stdout, &verify_stdout] {
        assert!(!stdout.contains("alice@example.com"), "{stdout}");
        assert!(!stdout.contains(CREDENTIAL), "{stdout}");
    }
    (
        parse_json(&inspect_stdout),
        parse_json(&check_stdout),
        parse_json(&verify_stdout),
    )
}

/// Assert one report has the same coverage counts as the verify report.
fn assert_coverage(report: &Value, expected_selected: usize, expected_scanned: usize) {
    let skipped = report["skipped"]
        .as_array()
        .map(Vec::len)
        .unwrap_or_default();
    assert_eq!(
        report["coverage"]["selected"],
        serde_json::json!(expected_selected),
        "{report}"
    );
    assert_eq!(
        report["coverage"]["scanned"],
        serde_json::json!(expected_scanned),
        "{report}"
    );
    assert_eq!(
        report["coverage"]["complete"],
        serde_json::json!(skipped == 0),
        "{report}"
    );
}

#[test]
fn clean_tree_reports_complete_coverage_in_all_three_commands() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    create_dir(&root);
    write_file(&root.join("a.txt"), "plain text\n");
    write_file(&root.join("b.txt"), "mail alice@example.com\n");
    let (inspect, check, verify) = three_reports(dir.path(), &root, &[]);
    for report in [&inspect, &check, &verify] {
        assert_eq!(report["coverage"]["complete"], serde_json::json!(true));
        assert_eq!(report["files"].as_array().map(Vec::len), Some(2));
        assert_eq!(report["skipped"], serde_json::json!([]));
    }
    assert_coverage(&inspect, 2, 2);
    assert_coverage(&check, 2, 2);
    assert_eq!(inspect["coverage"], verify["coverage"]);
    assert_eq!(check["coverage"], verify["coverage"]);
}

#[test]
fn mixed_binary_and_oversized_tree_reports_skips_in_all_three() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    create_dir(&root);
    write_file(&root.join("a.txt"), "plain text\n");
    write_file(
        &root.join("b.txt"),
        &format!("key = {CREDENTIAL}\n{}", "a".repeat(4097)),
    );
    write_bytes(&root.join("blob.bin"), &[0, 1, 2, 3]);
    let extra = ["--max-file-bytes", "4096"];
    let (inspect, check, verify) = three_reports(dir.path(), &root, &extra);
    for report in [&inspect, &check, &verify] {
        assert_coverage(report, 3, 1);
        let skipped = report["skipped"].as_array().cloned().unwrap_or_default();
        assert_eq!(skipped.len(), 2, "{report}");
        assert_eq!(skipped[0]["id"], serde_json::json!(2));
        assert_eq!(skipped[0]["path"], serde_json::json!("b.txt"));
        assert_eq!(skipped[0]["reason"], serde_json::json!("oversized"));
        assert_eq!(skipped[1]["id"], serde_json::json!(3));
        assert_eq!(skipped[1]["path"], serde_json::json!("blob.bin"));
        assert_eq!(skipped[1]["reason"], serde_json::json!("binary"));
    }
    assert_eq!(inspect["coverage"], verify["coverage"]);
    assert_eq!(check["coverage"], verify["coverage"]);
}

#[test]
fn filtered_tree_keeps_ext_exclusions_outside_the_selection() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    create_dir(&root);
    write_file(&root.join("a.md"), "plain documentation\n");
    write_file(&root.join("b.log"), &format!("key = {CREDENTIAL}\n"));
    let extra = ["--ext", "md"];
    let inspect = cmd(dir.path())
        .args(["inspect", "--path"])
        .arg(&root)
        .args(extra)
        .assert()
        .success();
    let check = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .arg("--check")
        .args(extra)
        .assert()
        .success();
    let verify = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .args(extra)
        .assert()
        .success();
    let reports = [
        parse_json(&stdout_of(&inspect)),
        parse_json(&stdout_of(&check)),
        parse_json(&stdout_of(&verify)),
    ];
    for report in &reports {
        assert_coverage(report, 1, 1);
        assert_eq!(report["files"].as_array().map(Vec::len), Some(1));
        assert_eq!(report["skipped"], serde_json::json!([]));
        let text = report.to_string();
        assert!(!text.contains("b.log"), "{text}");
    }
}

#[test]
fn informational_reports_do_not_create_vault_or_audit_state() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    create_dir(&root);
    write_file(&root.join("a.txt"), "mail alice@example.com\n");
    write_bytes(&root.join("blob.bin"), &[0, 1, 2, 3]);
    let vault = dir.path().join("vault.json");
    let audit = dir.path().join("audit.jsonl");
    let before = listing(dir.path());
    let inspect = cmd(dir.path())
        .args(["inspect", "--path"])
        .arg(&root)
        .assert()
        .success();
    // Skipped candidates stay a warning-only condition for inspect.
    assert!(inspect.get_output().status.success());
    let check = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .arg("--check")
        .arg("--vault-file")
        .arg(&vault)
        .arg("--audit-file")
        .arg(&audit)
        .assert()
        .success();
    assert!(check.get_output().status.success());
    assert_eq!(listing(dir.path()), before, "reports wrote state");
    assert!(!vault.exists(), "vault file must not be created");
    assert!(!audit.exists(), "audit file must not be created");
    let clean = parse_json(&stdout_of(&check));
    assert_eq!(clean["coverage"]["complete"], serde_json::json!(false));
    assert_eq!(clean["coverage"]["scanned"], serde_json::json!(1));
    assert_eq!(clean["coverage"]["selected"], serde_json::json!(2));
}

#[test]
fn stdin_reports_keep_their_existing_shape() {
    let dir = temp_dir();
    let inspect = cmd(dir.path())
        .arg("inspect")
        .write_stdin("mail alice@example.com\n")
        .assert()
        .success();
    let report = parse_json(&stdout_of(&inspect));
    let Some(entities) = report["entities"].as_array() else {
        panic!("missing entities array: {report}");
    };
    assert_eq!(entities.len(), 1);
    assert!(report.get("files").is_none(), "{report}");
    assert!(report.get("coverage").is_none(), "{report}");
}
