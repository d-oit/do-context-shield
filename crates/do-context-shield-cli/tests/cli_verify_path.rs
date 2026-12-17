//! Black-box tests for `verify --path` (issue #261).
//!
//! A tree scan shares the stdin threshold and the #260 status contract. Every
//! scanned document is reported once in sorted order with its counts, secret
//! flag and gate decision; a skipped binary or oversized candidate makes the
//! coverage incomplete and exits 3 even under `--fail-on none`. Reports never
//! contain a matched value, and no source or vault/audit state is written.

mod common;

use common::{cmd, temp_dir};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

/// Synthetic credential fixture (same literal shape as the MCP verify tests).
const CREDENTIAL: &str = "sk-test-0123456789abcdef";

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

fn create_dir(path: &Path) {
    if let Err(error) = fs::create_dir_all(path) {
        panic!("cannot create {}: {error}", path.display());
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

/// A tree fixture at `<temp>/ctx` with one clean markdown file.
fn clean_tree(dir: &tempfile::TempDir) -> PathBuf {
    let root = dir.path().join("ctx");
    create_dir(&root);
    write_file(&root.join("a.md"), "plain documentation\n");
    root
}

#[test]
fn clean_tree_exits_0_with_sorted_files_and_totals() {
    let dir = temp_dir();
    let root = clean_tree(&dir);
    create_dir(&root.join("sub"));
    write_file(&root.join("sub").join("b.md"), "more documentation\n");
    let out = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .assert()
        .code(0);
    let report = parse_json(&stdout_of(&out));
    assert_eq!(report["files"].as_array().map(Vec::len), Some(2));
    assert_eq!(report["files"][0]["id"], json!(1));
    assert_eq!(report["files"][0]["path"], json!("a.md"));
    assert_eq!(report["files"][1]["id"], json!(2));
    assert_eq!(report["files"][1]["path"], json!("sub/b.md"));
    assert_eq!(report["files"][0]["total"], json!(0));
    assert_eq!(report["files"][0]["failed"], json!(false));
    assert_eq!(report["coverage"]["complete"], json!(true));
    assert_eq!(report["coverage"]["selected"], json!(2));
    assert_eq!(report["coverage"]["scanned"], json!(2));
    assert_eq!(report["totals"]["files"], json!(2));
    assert_eq!(report["totals"]["findings"], json!(0));
    assert_eq!(report["totals"]["skipped"], json!(0));
    assert_eq!(report["failed"], json!(false));
}

#[test]
fn mixed_tree_fails_once_for_a_credential() {
    let dir = temp_dir();
    let root = clean_tree(&dir);
    write_file(&root.join("b.md"), &format!("key = {CREDENTIAL}\n"));
    write_file(&root.join("c.txt"), "plain log line\n");
    let out = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .assert()
        .code(1);
    let stdout = stdout_of(&out);
    assert!(!stdout.contains(CREDENTIAL), "{stdout}");
    let report = parse_json(&stdout);
    assert_eq!(report["files"].as_array().map(Vec::len), Some(3));
    assert_eq!(report["files"][1]["path"], json!("b.md"));
    assert_eq!(report["files"][1]["failed"], json!(true));
    assert_eq!(report["files"][0]["failed"], json!(false));
    assert_eq!(report["files"][2]["failed"], json!(false));
    assert_eq!(report["totals"]["secrets_present"], json!(true));
    assert_eq!(report["totals"]["failed"], json!(true));
    let findings = report["totals"]["findings"].as_u64().unwrap_or_default();
    assert!(findings >= 1, "{report}");
    assert_eq!(report["failed"], json!(true));
}

#[test]
fn email_only_fails_under_any() {
    let dir = temp_dir();
    let root = clean_tree(&dir);
    write_file(&root.join("contact.md"), "mail alice@example.com\n");
    // The secrets default lets a personal finding through.
    cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .assert()
        .code(0);
    let out = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .args(["--fail-on", "any"])
        .assert()
        .code(1);
    let stdout = stdout_of(&out);
    assert!(!stdout.contains("alice@example.com"), "{stdout}");
    let report = parse_json(&stdout);
    assert_eq!(report["files"][1]["path"], json!("contact.md"));
    assert_eq!(report["files"][1]["findings"]["email"], json!(1));
    assert_eq!(report["files"][1]["secrets_present"], json!(false));
    assert_eq!(report["files"][1]["failed"], json!(true));
}

#[test]
fn oversized_candidate_is_incomplete_coverage_even_under_none() {
    let dir = temp_dir();
    let root = clean_tree(&dir);
    write_file(&root.join("big.txt"), &"a".repeat(4097));
    for extra in [Vec::new(), vec!["--fail-on".to_owned(), "none".to_owned()]] {
        let out = cmd(dir.path())
            .args(["verify", "--path"])
            .arg(&root)
            .args(["--max-file-bytes", "4096"])
            .args(&extra)
            .assert()
            .code(3);
        let report = parse_json(&stdout_of(&out));
        assert_eq!(report["coverage"]["complete"], json!(false));
        assert_eq!(report["coverage"]["scanned"], json!(1));
        assert_eq!(report["coverage"]["selected"], json!(2));
        assert_eq!(report["skipped"][0]["id"], json!(2));
        assert_eq!(report["skipped"][0]["path"], json!("big.txt"));
        assert_eq!(report["skipped"][0]["reason"], json!("oversized"));
        assert_eq!(report["totals"]["skipped"], json!(1));
    }
}

#[test]
fn binary_candidate_is_incomplete_coverage() {
    let dir = temp_dir();
    let root = clean_tree(&dir);
    write_bytes(&root.join("blob.bin"), &[0, 1, 2, 3]);
    let out = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .assert()
        .code(3);
    let report = parse_json(&stdout_of(&out));
    assert_eq!(report["coverage"]["complete"], json!(false));
    assert_eq!(report["skipped"][0]["path"], json!("blob.bin"));
    assert_eq!(report["skipped"][0]["reason"], json!("binary"));
    assert_eq!(report["files"].as_array().map(Vec::len), Some(1));
}

#[test]
fn invalid_utf8_never_reports_a_verdict() {
    let dir = temp_dir();
    let root = clean_tree(&dir);
    write_bytes(&root.join("bad.log"), &[0xFF, 0xFE, b'a']);
    let out = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .assert()
        .code(3);
    assert!(stdout_of(&out).is_empty(), "{}", stdout_of(&out));
}

#[test]
fn extension_filter_is_outside_the_selection() {
    let dir = temp_dir();
    let root = clean_tree(&dir);
    write_file(&root.join("b.log"), &format!("key = {CREDENTIAL}\n"));
    let out = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .args(["--ext", "md"])
        .assert()
        .code(0);
    let report = parse_json(&stdout_of(&out));
    assert_eq!(report["coverage"]["complete"], json!(true));
    assert_eq!(report["coverage"]["selected"], json!(1));
    assert_eq!(report["totals"]["skipped"], json!(0));
    assert_eq!(report["files"].as_array().map(Vec::len), Some(1));
    assert!(!stdout_of(&out).contains("b.log"));
}

#[test]
fn depth_and_file_count_bounds_exit_3() {
    let dir = temp_dir();
    let root = clean_tree(&dir);
    let deep = root.join("a/b/c");
    create_dir(&deep);
    write_file(&deep.join("deep.md"), "plain\n");
    cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .args(["--max-depth", "2"])
        .assert()
        .code(3);
    let many = dir.path().join("many");
    create_dir(&many);
    for name in ["a.md", "b.md", "c.md"] {
        write_file(&many.join(name), "plain\n");
    }
    cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&many)
        .args(["--max-files", "2"])
        .assert()
        .code(3);
}

#[test]
fn single_file_matches_the_stdin_decision() {
    let dir = temp_dir();
    let root = clean_tree(&dir);
    let file = root.join("a.md");
    write_file(&file, &format!("key = {CREDENTIAL}\n"));
    let from_stdin = cmd(dir.path())
        .arg("verify")
        .write_stdin(format!("key = {CREDENTIAL}\n"))
        .assert()
        .code(1);
    let from_path = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&file)
        .assert()
        .code(1);
    let stdin_report = parse_json(&stdout_of(&from_stdin));
    let path_report = parse_json(&stdout_of(&from_path));
    assert_eq!(
        stdin_report["secrets_present"],
        path_report["files"][0]["secrets_present"]
    );
    assert_eq!(stdin_report["failed"], path_report["files"][0]["failed"]);
    assert_eq!(path_report["coverage"]["complete"], json!(true));
}

#[test]
fn redact_paths_keeps_only_numeric_ids() {
    let dir = temp_dir();
    let root = clean_tree(&dir);
    write_file(&root.join("b.md"), &format!("key = {CREDENTIAL}\n"));
    let out = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .arg("--redact-paths")
        .assert()
        .code(1);
    let stdout = stdout_of(&out);
    assert!(!stdout.contains("\"path\""), "{stdout}");
    assert!(!stdout.contains("a.md"), "{stdout}");
    assert!(!stdout.contains("b.md"), "{stdout}");
    let report = parse_json(&stdout);
    assert_eq!(report["files"][0]["id"], json!(1));
    assert_eq!(report["files"][1]["id"], json!(2));
}

#[test]
fn redacted_skip_diagnostics_use_report_ids_only() {
    let dir = temp_dir();
    let root = dir.path().join("private-root");
    create_dir(&root);
    write_file(&root.join("private-a.md"), "plain documentation\n");
    write_bytes(&root.join("private-blob.bin"), &[0, 1, 2, 3]);
    write_file(&root.join("private-big.txt"), &"a".repeat(4097));
    let out = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .args([
            "--max-file-bytes",
            "4096",
            "--redact-paths",
            "--fail-on",
            "none",
        ])
        .assert()
        .code(3);
    let stdout = stdout_of(&out);
    let stderr = String::from_utf8_lossy(&out.get_output().stderr).into_owned();
    assert!(!stdout.contains("private"), "{stdout}");
    assert!(!stderr.contains("private"), "{stderr}");
    assert!(
        stderr.contains("id 2") && stderr.contains("id 3"),
        "{stderr}"
    );
    let report = parse_json(&stdout);
    assert_eq!(report["files"][0]["id"], json!(1));
    assert_eq!(report["skipped"][0]["id"], json!(2));
    assert_eq!(report["skipped"][0]["reason"], json!("oversized"));
    assert_eq!(report["skipped"][1]["id"], json!(3));
    assert_eq!(report["skipped"][1]["reason"], json!("binary"));
    assert_eq!(report["coverage"]["complete"], json!(false));
}

#[test]
fn redacted_invalid_utf8_and_unredacted_diagnostics() {
    let dir = temp_dir();
    let root = dir.path().join("private-root");
    create_dir(&root);
    write_file(&root.join("good.md"), "plain\n");
    write_bytes(&root.join("private-bad.log"), &[0xFF, 0xFE, b'a']);
    let redacted = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .arg("--redact-paths")
        .assert()
        .code(3);
    assert!(stdout_of(&redacted).is_empty());
    let stderr = String::from_utf8_lossy(&redacted.get_output().stderr).into_owned();
    assert!(stderr.contains("invalid UTF-8"), "{stderr}");
    assert!(!stderr.contains("private"), "{stderr}");
    let local = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .assert()
        .code(3);
    let stderr = String::from_utf8_lossy(&local.get_output().stderr).into_owned();
    assert!(stderr.contains("private-bad.log"), "{stderr}");
}

#[test]
fn redacted_missing_root_and_budget_errors_omit_paths() {
    let dir = temp_dir();
    let missing = dir.path().join("private-missing");
    let redacted = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&missing)
        .arg("--redact-paths")
        .assert()
        .code(3);
    let stderr = String::from_utf8_lossy(&redacted.get_output().stderr).into_owned();
    assert!(!stderr.contains("private-missing"), "{stderr}");
    let local = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&missing)
        .assert()
        .code(3);
    let stderr = String::from_utf8_lossy(&local.get_output().stderr).into_owned();
    assert!(stderr.contains("private-missing"), "{stderr}");
    let root = dir.path().join("private-root");
    create_dir(&root);
    write_file(&root.join("private-a.txt"), "abcd");
    let overflow = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .args(["--max-total-bytes", "3", "--redact-paths"])
        .assert()
        .code(3);
    let stderr = String::from_utf8_lossy(&overflow.get_output().stderr).into_owned();
    assert!(stderr.contains("--max-total-bytes 3"), "{stderr}");
    assert!(!stderr.contains("private"), "{stderr}");
    assert!(stdout_of(&overflow).is_empty());
    let overflow = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .args(["--max-total-bytes", "3"])
        .assert()
        .code(3);
    let stderr = String::from_utf8_lossy(&overflow.get_output().stderr).into_owned();
    assert!(stderr.contains("private-a.txt"), "{stderr}");
}

#[test]
fn redacted_traversal_errors_omit_paths() {
    let dir = temp_dir();
    let root = dir.path().join("private-root");
    create_dir(&root.join("private-sub/deep"));
    write_file(&root.join("private-sub/deep/a.txt"), "plain\n");
    let redacted = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .args(["--max-depth", "1", "--redact-paths"])
        .assert()
        .code(3);
    let stderr = String::from_utf8_lossy(&redacted.get_output().stderr).into_owned();
    assert!(stderr.contains("--max-depth 1"), "{stderr}");
    assert!(!stderr.contains("private"), "{stderr}");
    let local = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .args(["--max-depth", "1"])
        .assert()
        .code(3);
    let stderr = String::from_utf8_lossy(&local.get_output().stderr).into_owned();
    assert!(stderr.contains("private-sub"), "{stderr}");
}

#[test]
fn path_verify_writes_nothing() {
    let dir = temp_dir();
    let root = clean_tree(&dir);
    write_file(&root.join("b.md"), &format!("key = {CREDENTIAL}\n"));
    let before = listing(dir.path());
    cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .assert()
        .code(1);
    assert_eq!(listing(dir.path()), before, "verify wrote state");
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
