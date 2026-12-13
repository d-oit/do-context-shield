//! Black-box tests for `--max-total-bytes` (issue #265).
//!
//! One budget covers the decoded text of a call, for stdin and for every
//! `--path` document. Exceeding it aborts the whole call before any write and
//! before a detector sees a truncated prefix. Skipped binary and oversized
//! candidates do not count. Exactly at the limit passes; one byte over fails.

mod common;

use common::{cmd, temp_dir};
use std::fs;
use std::path::{Path, PathBuf};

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

fn read_file(path: &Path) -> String {
    match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) => panic!("cannot read {}: {error}", path.display()),
    }
}

fn stderr_of(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stderr).into_owned()
}

/// `<temp>/ctx` with two documents of four bytes each.
fn tree(dir: &tempfile::TempDir) -> PathBuf {
    let root = dir.path().join("ctx");
    create_dir(&root);
    write_file(&root.join("a.txt"), "abcd");
    write_file(&root.join("b.txt"), "efgh");
    root
}

#[test]
fn stdin_exactly_at_the_budget_passes() {
    let dir = temp_dir();
    cmd(dir.path())
        .args(["verify", "--max-total-bytes", "4"])
        .write_stdin("abcd")
        .assert()
        .code(0);
    cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--max-total-bytes", "4"])
        .write_stdin("abcd")
        .assert()
        .code(0);
}

#[test]
fn stdin_one_byte_over_the_budget_fails_without_a_verdict() {
    let dir = temp_dir();
    let out = cmd(dir.path())
        .args(["verify", "--max-total-bytes", "4"])
        .write_stdin("abcde")
        .assert()
        .code(3);
    let stderr = stderr_of(&out);
    assert!(stderr.contains("--max-total-bytes 4"), "{stderr}");
    assert!(
        out.get_output().stdout.is_empty(),
        "an over-budget scan writes no report"
    );
}

#[test]
fn tree_exactly_at_the_budget_passes_and_one_byte_under_fails() {
    let dir = temp_dir();
    let root = tree(&dir);
    cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .args(["--max-total-bytes", "8"])
        .assert()
        .code(0);
    let out = cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .args(["--max-total-bytes", "7"])
        .assert()
        .code(3);
    assert!(
        stderr_of(&out).contains("--max-total-bytes 7"),
        "{}",
        stderr_of(&out)
    );
}

#[test]
fn multibyte_text_counts_in_bytes() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    create_dir(&root);
    // Two bytes, one character.
    write_file(&root.join("a.txt"), "é");
    cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .args(["--max-total-bytes", "2"])
        .assert()
        .code(0);
    cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .args(["--max-total-bytes", "1"])
        .assert()
        .code(1);
}

#[test]
fn over_budget_sanitize_leaves_every_source_and_the_vault_untouched() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    create_dir(&root);
    let first = root.join("a.txt");
    write_file(&first, "mail alice@example.com\n");
    write_file(&root.join("b.txt"), "mail bob@example.com\n");
    let vault = dir.path().join("vault.json");
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--vault-file"])
        .arg(&vault)
        .args(["--path"])
        .arg(&root)
        .arg("--in-place")
        .args(["--max-total-bytes", "10"])
        .assert()
        .failure();
    assert!(
        stderr_of(&out).contains("--max-total-bytes 10"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(read_file(&first), "mail alice@example.com\n");
    assert_eq!(read_file(&root.join("b.txt")), "mail bob@example.com\n");
    assert!(!vault.exists(), "no vault file was written");
}

#[test]
fn over_budget_inspect_fails() {
    let dir = temp_dir();
    let root = tree(&dir);
    cmd(dir.path())
        .args(["inspect", "--path"])
        .arg(&root)
        .args(["--max-total-bytes", "7"])
        .assert()
        .failure();
}

#[test]
fn skipped_candidates_do_not_consume_the_budget() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    create_dir(&root);
    write_file(&root.join("a.txt"), "abcd");
    write_bytes(&root.join("blob.bin"), &[0, 1, 2, 3, 4, 5, 6, 7]);
    // Only the four text bytes count; the binary candidate is skipped.
    cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .args(["--max-total-bytes", "4"])
        .assert()
        .code(0);
    // The same walk through verify reports the skip as incomplete coverage.
    cmd(dir.path())
        .args(["verify", "--path"])
        .arg(&root)
        .args(["--max-total-bytes", "4"])
        .assert()
        .code(3);
}

#[test]
fn zero_budget_is_an_invocation_error() {
    let dir = temp_dir();
    cmd(dir.path())
        .args(["verify", "--max-total-bytes", "0"])
        .write_stdin("text")
        .assert()
        .code(2);
}

#[test]
fn empty_payload_at_the_budget_passes() {
    let dir = temp_dir();
    cmd(dir.path())
        .args(["verify", "--max-total-bytes", "1"])
        .write_stdin("")
        .assert()
        .code(0);
}

#[test]
fn unbounded_default_is_unchanged() {
    let dir = temp_dir();
    let big = "a".repeat(64 * 1024);
    cmd(dir.path())
        .args(["verify", "--fail-on", "none"])
        .write_stdin(big)
        .assert()
        .code(0);
}
