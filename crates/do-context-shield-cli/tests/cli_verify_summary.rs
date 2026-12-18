//! Black-box tests for the aggregate-only `verify --path --summary` report
//! (issue #287).
//!
//! The summary keeps the threshold, aggregate totals, coverage, and verdict,
//! omits per-file records and skip entries, and stays small as the tree grows.
//! Statuses 0, 1, 2, and 3 and the default report schema stay unchanged.

mod common;

use common::{cmd, temp_dir};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

/// Synthetic credential fixture (same literal shape as the other verify tests).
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

fn stdout_of(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

fn parse_json(text: &str) -> Value {
    match serde_json::from_str(text) {
        Ok(value) => value,
        Err(error) => panic!("stdout is not JSON ({error}): {text}"),
    }
}

/// A tree fixture at `<temp>/ctx` with one clean document and one email-only
/// document (which passes the default `secrets` threshold).
fn clean_tree(dir: &tempfile::TempDir) -> PathBuf {
    let root = dir.path().join("ctx");
    create_dir(&root);
    write_file(&root.join("a.txt"), "plain documentation\n");
    write_file(&root.join("b.txt"), "mail alice@example.com\n");
    root
}

/// Run one `verify --path` form, assert its status, and return its report.
fn report(dir: &Path, root: &Path, extra: &[&str], code: i32) -> Value {
    let assert = cmd(dir)
        .args(["verify", "--path"])
        .arg(root)
        .args(extra)
        .assert()
        .code(code);
    parse_json(&stdout_of(&assert))
}

/// Assert the summary has no per-file or skip records and no leaked content.
fn assert_aggregate_only(report: &Value, text: &str, paths: &[&str], values: &[&str]) {
    assert!(report.get("files").is_none(), "{report}");
    assert!(report.get("skipped").is_none(), "{report}");
    assert!(report.get("id").is_none(), "{report}");
    for needle in paths.iter().chain(values.iter()) {
        assert!(!text.contains(needle), "summary leaked {needle:?}: {text}");
    }
}

#[test]
fn summary_matches_full_totals_on_a_clean_tree_and_exits_0() {
    let dir = temp_dir();
    let root = clean_tree(&dir);
    let full = report(dir.path(), &root, &["--fail-on", "secrets"], 0);
    let summary_assert = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .args(["--fail-on", "secrets", "--summary"])
        .assert()
        .code(0);
    let summary_text = stdout_of(&summary_assert);
    let summary = parse_json(&summary_text);

    assert_eq!(summary["totals"], full["totals"]);
    assert_eq!(summary["coverage"], full["coverage"]);
    assert_eq!(summary["fail_on"], full["fail_on"]);
    assert_eq!(summary["failed"], full["failed"]);
    assert_eq!(summary["coverage"]["complete"], json!(true));
    assert_eq!(summary["totals"]["files"], json!(2));
    assert_aggregate_only(
        &summary,
        &summary_text,
        &["a.txt", "b.txt"],
        &["alice@example.com"],
    );
}

#[test]
fn summary_matches_full_on_a_flagged_tree_and_exits_1() {
    let dir = temp_dir();
    let root = clean_tree(&dir);
    write_file(&root.join("leak.txt"), &format!("key = {CREDENTIAL}\n"));
    let full = report(dir.path(), &root, &[], 1);
    let summary_assert = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .arg("--summary")
        .assert()
        .code(1);
    let summary_text = stdout_of(&summary_assert);
    let summary = parse_json(&summary_text);

    assert_eq!(summary["totals"], full["totals"]);
    assert_eq!(summary["coverage"], full["coverage"]);
    assert_eq!(summary["failed"], json!(true));
    assert_eq!(summary["totals"]["secrets_present"], json!(true));
    assert_eq!(summary["totals"]["findings"], full["totals"]["findings"]);
    assert_aggregate_only(
        &summary,
        &summary_text,
        &["a.txt", "b.txt", "leak.txt"],
        &[CREDENTIAL, "alice@example.com"],
    );
}

#[test]
fn summary_reports_incomplete_coverage_and_exits_3_under_none() {
    let dir = temp_dir();
    let root = clean_tree(&dir);
    write_file(&root.join("huge.txt"), &"a".repeat(4097));
    let extra = ["--max-file-bytes", "4096", "--fail-on", "none"];
    let full = report(dir.path(), &root, &extra, 3);
    let summary_assert = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .args(["--max-file-bytes", "4096", "--fail-on", "none", "--summary"])
        .assert()
        .code(3);
    let summary_text = stdout_of(&summary_assert);
    let summary = parse_json(&summary_text);

    assert_eq!(summary["totals"], full["totals"]);
    assert_eq!(summary["coverage"], full["coverage"]);
    assert_eq!(summary["coverage"]["complete"], json!(false));
    assert_eq!(summary["totals"]["skipped"], json!(1));
    assert_eq!(
        summary["coverage"]["selected"],
        json!(summary["coverage"]["scanned"].as_u64().unwrap_or_default() + 1)
    );
    assert_eq!(summary["failed"], json!(false));
    assert_aggregate_only(&summary, &summary_text, &["huge.txt", "a.txt"], &[]);
}

#[test]
fn summary_without_path_is_an_invocation_error() {
    let dir = temp_dir();
    cmd(dir.path())
        .arg("verify")
        .arg("--summary")
        .write_stdin("plain text\n")
        .assert()
        .code(2);
}

#[test]
fn summary_output_growth_is_bounded_by_counter_widths() {
    let small = temp_dir();
    let small_root = small.path().join("ctx");
    create_dir(&small_root);
    for index in 0..10 {
        write_file(
            &small_root.join(format!("f-{index:04}.txt")),
            "plain text\n",
        );
    }
    let large = temp_dir();
    let large_root = large.path().join("ctx");
    create_dir(&large_root);
    for index in 0..1000 {
        write_file(
            &large_root.join(format!("f-{index:04}.txt")),
            "plain text\n",
        );
    }
    let extra = ["--summary", "--max-files", "1200"];

    let small_text = stdout_of(
        &cmd(small.path())
            .args(["verify", "--path"])
            .arg(&small_root)
            .args(extra)
            .assert()
            .code(0),
    );
    let large_text = stdout_of(
        &cmd(large.path())
            .args(["verify", "--path"])
            .arg(&large_root)
            .args(extra)
            .assert()
            .code(0),
    );
    let small_report = parse_json(&small_text);
    let large_report = parse_json(&large_text);
    assert_eq!(small_report["totals"]["files"], json!(10));
    assert_eq!(large_report["totals"]["files"], json!(1000));
    assert!(
        large_text.len() <= small_text.len() + 32,
        "summary grew from {} to {} bytes",
        small_text.len(),
        large_text.len()
    );
    assert!(
        large_text.len() < 1024,
        "summary is {} bytes",
        large_text.len()
    );
    let full_small = report(small.path(), &small_root, &["--max-files", "1200"], 0);
    assert_eq!(full_small["files"].as_array().map(Vec::len), Some(10));
}

#[cfg(target_os = "linux")]
#[test]
fn summary_report_write_failure_exits_3() {
    use std::process::{Command, Stdio};

    let dir = temp_dir();
    let root = clean_tree(&dir);
    let full = match fs::OpenOptions::new().write(true).open("/dev/full") {
        Ok(file) => file,
        Err(error) => panic!("cannot open /dev/full: {error}"),
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_do-context-shield"));
    command
        .arg("verify")
        .arg("--path")
        .arg(&root)
        .arg("--summary")
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .stdout(Stdio::from(full))
        .stderr(Stdio::null());
    for name in common::CONFIG_ENV_VARS {
        command.env_remove(name);
    }
    let status = match command.status() {
        Ok(status) => status,
        Err(error) => panic!("cannot spawn `do-context-shield verify`: {error}"),
    };
    assert_eq!(status.code(), Some(3), "an unwritable report is incomplete");
}
