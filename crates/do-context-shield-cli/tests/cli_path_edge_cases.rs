//! Edge-case regression tests for path-based CLI input.
//!
//! These tests cover dotfile extension matching, detection-only checks, and
//! skipping non-regular filesystem entries.

mod common;

use common::{cmd, temp_dir};
use std::fs;
use std::path::Path;

fn write_file(path: &Path, contents: &str) {
    if let Err(error) = fs::write(path, contents) {
        panic!("cannot write {}: {error}", path.display());
    }
}

fn stdout_of(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

fn parse_json(text: &str) -> serde_json::Value {
    match serde_json::from_str(text) {
        Ok(value) => value,
        Err(error) => panic!("stdout is not JSON ({error}): {text}"),
    }
}

#[test]
fn ext_filter_includes_dotenv_files() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_file(&root.join(".env"), "EMAIL=alice@example.com\n");
    write_file(&root.join("notes.txt"), "EMAIL=bob@example.com\n");

    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .args(["--ext", "env"])
        .assert()
        .success();
    let stdout = stdout_of(&out);
    assert!(stdout.contains("__DO_PRIVATE_EMAIL_1_"), "{stdout}");
    assert!(!stdout.contains("alice@example.com"), "{stdout}");
    assert!(!stdout.contains("bob@example.com"), "{stdout}");
    assert!(!stdout.contains("### do-context-shield:"), "{stdout}");
}

#[test]
fn check_does_not_initialize_unused_pipeline_stages() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_file(&root.join("notes.txt"), "EMAIL=alice@example.com\n");

    // Every selected stage below is irrelevant to --check. Deliberately point
    // storage and audit at a missing parent and request a process policy with
    // no executable: initializing the sanitize pipeline would fail or write.
    let unavailable = dir.path().join("not-created");
    let vault = unavailable.join("vault.json");
    let audit = unavailable.join("audit.json");
    let out = cmd(dir.path())
        .args([
            "sanitize",
            "--session",
            "s1",
            "--policy",
            "process",
            "--transformer",
            "process",
            "--vault",
            "json",
            "--audit-file",
        ])
        .arg(&audit)
        .args(["--vault-file"])
        .arg(&vault)
        .args(["--path"])
        .arg(&root)
        .arg("--check")
        .assert()
        .success();

    assert!(
        !unavailable.exists(),
        "check must not initialize vault/audit files"
    );
    let stdout = stdout_of(&out);
    assert!(!stdout.contains("alice@example.com"), "{stdout}");
    let report = parse_json(&stdout);
    assert_eq!(report["files"][0]["findings"]["email"], 1);
}

#[cfg(unix)]
#[test]
fn directory_walk_skips_non_regular_files() {
    use std::os::unix::net::UnixListener;

    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_file(&root.join("notes.txt"), "EMAIL=alice@example.com\n");
    let _socket = match UnixListener::bind(root.join("socket.txt")) {
        Ok(listener) => listener,
        Err(error) => panic!("cannot create socket fixture: {error}"),
    };

    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .assert()
        .success();
    let stdout = stdout_of(&out);
    assert!(stdout.contains("__DO_PRIVATE_EMAIL_1_"), "{stdout}");
    assert!(!stdout.contains("alice@example.com"), "{stdout}");
}
