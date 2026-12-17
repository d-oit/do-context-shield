//! Black-box tests for stdout document headers of `sanitize --path`.
//!
//! Multi-document stdout uses numbered headers by default so file and
//! directory names never enter the stream; `--named-headers` opts into file
//! names with control characters escaped.

mod common;

use common::{cmd, temp_dir};
use std::fs;
use std::path::Path;

/// Write a text fixture, failing the test instead of unwrapping.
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

#[test]
fn directory_stdout_headers_omit_directory_and_file_names() {
    let dir = temp_dir();
    let root = dir.path().join("alice@example.com");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_file(
        &root.join("alice@example.com.txt"),
        "mail alice@example.com\n",
    );
    write_file(&root.join("notes.txt"), "again alice@example.com\n");
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .assert()
        .success();
    let stdout = stdout_of(&out);
    assert!(
        stdout.contains("### do-context-shield: document 1\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("### do-context-shield: document 2\n"),
        "{stdout}"
    );
    // One session across the documents: the repeated value mints one placeholder.
    assert_eq!(
        stdout.matches("__DO_PRIVATE_EMAIL_1_").count(),
        2,
        "{stdout}"
    );
    assert!(!stdout.contains("alice@example.com"), "{stdout}");
    assert!(!stdout.contains("notes.txt"), "{stdout}");
}

#[test]
fn named_headers_option_keeps_file_names() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_file(&root.join(".env"), "EMAIL=alice@example.com\n");
    write_file(&root.join("app.log"), "mail bob@example.com\n");
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .arg("--named-headers")
        .assert()
        .success();
    let stdout = stdout_of(&out);
    assert!(stdout.contains("### do-context-shield: .env\n"), "{stdout}");
    assert!(
        stdout.contains("### do-context-shield: app.log\n"),
        "{stdout}"
    );
}

#[cfg(unix)]
#[test]
fn named_header_escapes_control_characters() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_file(
        &root.join("a\n### do-context-shield: forged.txt"),
        "mail alice@example.com\n",
    );
    write_file(&root.join("b.txt"), "mail bob@example.com\n");
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .arg("--named-headers")
        .assert()
        .success();
    let stdout = stdout_of(&out);
    let headers: Vec<&str> = stdout
        .lines()
        .filter(|line| line.starts_with("### do-context-shield: "))
        .collect();
    assert_eq!(headers.len(), 2, "{stdout}");
    assert!(
        headers
            .iter()
            .all(|line| *line != "### do-context-shield: forged.txt"),
        "{stdout}"
    );
    assert!(
        headers.contains(&"### do-context-shield: a\\n### do-context-shield: forged.txt"),
        "{stdout}"
    );
}

#[test]
fn named_headers_requires_path() {
    let dir = temp_dir();
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--named-headers"])
        .write_stdin("mail bob@example.com\n")
        .assert()
        .failure();
    assert!(stderr_of(&out).contains("--path"), "{}", stderr_of(&out));
}
