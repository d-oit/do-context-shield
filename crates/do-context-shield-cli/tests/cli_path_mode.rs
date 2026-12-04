//! Black-box tests for `sanitize`/`inspect` file and directory input (`--path`).
//!
//! Every test spawns the compiled binary; no library function is called
//! directly. The contract under test (issue #228): `--path` replaces stdin,
//! directory walks are deterministic and bounded, binary and oversized files
//! are skipped with a warning, undecodable content fails closed, one session
//! shares placeholders across files, and no in-place rewrite happens without
//! an explicit `--in-place`.

mod common;

use common::{cmd, temp_dir};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

/// Write a text fixture, failing the test instead of unwrapping.
fn write_file(path: &Path, contents: &str) {
    if let Err(error) = fs::write(path, contents) {
        panic!("cannot write {}: {error}", path.display());
    }
}

/// Write a binary fixture, failing the test instead of unwrapping.
fn write_bytes(path: &Path, contents: &[u8]) {
    if let Err(error) = fs::write(path, contents) {
        panic!("cannot write {}: {error}", path.display());
    }
}

/// Read a text fixture back, failing the test instead of unwrapping.
fn read_file(path: &Path) -> String {
    match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) => panic!("cannot read {}: {error}", path.display()),
    }
}

fn vault_path(dir: &Path) -> PathBuf {
    dir.join("vault.json")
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
fn single_file_sanitizes_to_stdout_and_restores() {
    let dir = temp_dir();
    let file = dir.path().join("notes.txt");
    write_file(&file, "contact alice@example.com\n");
    let vault = vault_path(dir.path());
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--vault-file"])
        .arg(&vault)
        .arg("--path")
        .arg(&file)
        .assert()
        .success();
    let stdout = stdout_of(&out);
    let trimmed = stdout.trim_end_matches('\n');
    common::assert_contains_placeholder(trimmed, "EMAIL", 1);
    assert!(!trimmed.contains("alice@example.com"), "{stdout}");
    // The sanitized content restores through stdin in a second process.
    let restored = cmd(dir.path())
        .args(["restore", "--session", "s1", "--vault-file"])
        .arg(&vault)
        .write_stdin(stdout.as_bytes())
        .assert()
        .success();
    assert_eq!(stdout_of(&restored), "contact alice@example.com\n");
}

#[test]
fn directory_walk_redacts_shared_values_with_one_placeholder() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_file(&root.join(".env"), "EMAIL=alice@example.com\n");
    write_file(&root.join("app.log"), "login alice@example.com ok\n");
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--vault-file"])
        .arg(vault_path(dir.path()))
        .arg("--path")
        .arg(&root)
        .assert()
        .success();
    let stdout = stdout_of(&out);
    // One session across both files: the repeated value mints one placeholder.
    assert_eq!(
        stdout.matches("__DO_PRIVATE_EMAIL_1_").count(),
        2,
        "{stdout}"
    );
    assert!(!stdout.contains("alice@example.com"), "{stdout}");
    assert!(stdout.contains("### do-context-shield: .env"), "{stdout}");
    assert!(
        stdout.contains("### do-context-shield: app.log"),
        "{stdout}"
    );
}

#[test]
fn binary_files_are_skipped_with_warning() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_file(&root.join("a.txt"), "mail bob@example.com\n");
    write_bytes(&root.join("blob.bin"), &[0, 1, 2, 3]);
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .assert()
        .success();
    assert!(
        stderr_of(&out).contains("binary file: blob.bin"),
        "{}",
        stderr_of(&out)
    );
    assert!(stdout_of(&out).contains("__DO_PRIVATE_EMAIL_1_"));
}

#[test]
fn oversized_files_are_skipped_with_warning() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_file(&root.join("big.txt"), &"a".repeat(4097));
    write_file(&root.join("small.txt"), "mail bob@example.com\n");
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .args(["--max-file-bytes", "4096"])
        .assert()
        .success();
    let stderr = stderr_of(&out);
    assert!(stderr.contains("oversized"), "{stderr}");
    assert!(stdout_of(&out).contains("__DO_PRIVATE_EMAIL_1_"));
}

#[test]
fn invalid_utf8_fails_closed() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_bytes(&root.join("bad.log"), &[0xFF, 0xFE, b'a']);
    write_file(&root.join("good.txt"), "mail bob@example.com\n");
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .assert()
        .failure();
    let stderr = stderr_of(&out);
    assert!(stderr.contains("invalid UTF-8"), "{stderr}");
    assert!(stderr.contains("bad.log"), "{stderr}");
}

#[test]
fn in_place_rewrites_source_and_restores() {
    let dir = temp_dir();
    let file = dir.path().join("notes.txt");
    write_file(&file, "contact alice@example.com\n");
    let vault = vault_path(dir.path());
    cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--vault-file"])
        .arg(&vault)
        .arg("--path")
        .arg(&file)
        .arg("--in-place")
        .assert()
        .success();
    let rewritten = read_file(&file);
    assert!(rewritten.contains("__DO_PRIVATE_EMAIL_1_"), "{rewritten}");
    assert!(!rewritten.contains("alice@example.com"), "{rewritten}");
    let restored = cmd(dir.path())
        .args(["restore", "--session", "s1", "--vault-file"])
        .arg(&vault)
        .write_stdin(rewritten)
        .assert()
        .success();
    assert_eq!(stdout_of(&restored), "contact alice@example.com\n");
}

#[test]
fn output_directory_mirrors_tree_and_keeps_source() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    let sub = root.join("sub");
    if let Err(error) = fs::create_dir_all(&sub) {
        panic!("cannot create {}: {error}", sub.display());
    }
    write_file(&sub.join("deep.txt"), "mail alice@example.com\n");
    write_file(&root.join("top.txt"), "mail bob@example.com\n");
    let out_dir = dir.path().join("out");
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .arg("--output")
        .arg(&out_dir)
        .assert()
        .success();
    assert!(stdout_of(&out).is_empty(), "no stdout with --output");
    let deep = read_file(&out_dir.join("sub").join("deep.txt"));
    assert!(deep.contains("__DO_PRIVATE_EMAIL_1_"), "{deep}");
    let top = read_file(&out_dir.join("top.txt"));
    assert!(top.contains("__DO_PRIVATE_EMAIL_2_"), "{top}");
    // Sources are untouched without --in-place.
    assert_eq!(read_file(&sub.join("deep.txt")), "mail alice@example.com\n");
    assert_eq!(read_file(&root.join("top.txt")), "mail bob@example.com\n");
}

#[test]
fn check_reports_counts_without_values_or_writes() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_file(&root.join(".env"), "EMAIL=alice@example.com\n");
    write_file(
        &root.join("app.log"),
        "alice@example.com then bob@example.com\n",
    );
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .arg("--check")
        .assert()
        .success();
    let stdout = stdout_of(&out);
    assert!(!stdout.contains("alice@example.com"), "{stdout}");
    assert!(!stdout.contains("bob@example.com"), "{stdout}");
    let report = parse_json(&stdout);
    let Some(files) = report["files"].as_array() else {
        panic!("missing files array in report: {stdout}");
    };
    assert_eq!(files.len(), 2, "{stdout}");
    assert_eq!(files[0]["path"], ".env");
    assert_eq!(files[0]["findings"]["email"], 1);
    assert_eq!(files[0]["total"], 1);
    assert_eq!(files[1]["path"], "app.log");
    assert_eq!(files[1]["findings"]["email"], 2);
    assert_eq!(files[1]["total"], 2);
    // The sources are byte-identical after a check run.
    assert_eq!(read_file(&root.join(".env")), "EMAIL=alice@example.com\n");
}

#[test]
fn file_bound_fails_closed() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    for name in ["a.txt", "b.txt", "c.txt"] {
        write_file(&root.join(name), "mail bob@example.com\n");
    }
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .args(["--max-files", "2"])
        .assert()
        .failure();
    assert!(
        stderr_of(&out).contains("--max-files"),
        "{}",
        stderr_of(&out)
    );
}

#[test]
fn depth_bound_fails_closed() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    let deep = root.join("a/b/c/d");
    if let Err(error) = fs::create_dir_all(&deep) {
        panic!("cannot create {}: {error}", deep.display());
    }
    write_file(&deep.join("deep.txt"), "mail bob@example.com\n");
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .args(["--max-depth", "3"])
        .assert()
        .failure();
    assert!(
        stderr_of(&out).contains("--max-depth"),
        "{}",
        stderr_of(&out)
    );
}

#[test]
fn ext_filter_scopes_walk() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_file(&root.join("a.txt"), "mail alice@example.com\n");
    write_file(&root.join("b.log"), "mail bob@example.com\n");
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .args(["--ext", "log"])
        .assert()
        .success();
    let stdout = stdout_of(&out);
    // One matching file: no header, the file's sanitized content alone.
    assert!(!stdout.contains("alice@example.com"), "{stdout}");
    assert!(!stdout.contains("### do-context-shield:"), "{stdout}");
    assert!(stdout.contains("__DO_PRIVATE_EMAIL_1_"), "{stdout}");
}

#[test]
fn inspect_path_reports_per_file_without_values() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_file(&root.join(".env"), "EMAIL=alice@example.com\n");
    write_file(&root.join("x.txt"), "mail bob@example.com\n");
    let out = cmd(dir.path())
        .args(["inspect", "--path"])
        .arg(&root)
        .assert()
        .success();
    let stdout = stdout_of(&out);
    assert!(!stdout.contains("alice@example.com"), "{stdout}");
    assert!(!stdout.contains("bob@example.com"), "{stdout}");
    let report = parse_json(&stdout);
    let Some(files) = report["files"].as_array() else {
        panic!("missing files array in report: {stdout}");
    };
    assert_eq!(files.len(), 2, "{stdout}");
    assert_eq!(files[0]["path"], ".env");
    assert_eq!(files[0]["entities"][0]["kind"], "email");
    assert_eq!(files[1]["path"], "x.txt");
    assert_eq!(files[1]["entities"][0]["kind"], "email");
}

#[test]
fn path_only_flags_require_path() {
    let dir = temp_dir();
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--max-files", "3"])
        .write_stdin("mail bob@example.com\n")
        .assert()
        .failure();
    assert!(stderr_of(&out).contains("--path"), "{}", stderr_of(&out));
}

#[test]
fn empty_directory_fails_closed() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .assert()
        .failure();
    assert!(
        stderr_of(&out).contains("no text files"),
        "{}",
        stderr_of(&out)
    );
}

#[test]
fn explicit_binary_file_fails() {
    let dir = temp_dir();
    let file = dir.path().join("blob.bin");
    write_bytes(&file, &[0, 1, 2, 3]);
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&file)
        .assert()
        .failure();
    assert!(stderr_of(&out).contains("binary"), "{}", stderr_of(&out));
}

#[cfg(unix)]
#[test]
fn symlinked_directories_are_not_followed() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    let real = dir.path().join("real");
    if let Err(error) = fs::create_dir_all(&real) {
        panic!("cannot create {}: {error}", real.display());
    }
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_file(&real.join("secret.txt"), "mail alice@example.com\n");
    if let Err(error) = std::os::unix::fs::symlink(&real, root.join("link")) {
        panic!("cannot symlink: {error}");
    }
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .assert()
        .failure();
    assert!(
        stderr_of(&out).contains("no text files"),
        "{}",
        stderr_of(&out)
    );
}

#[test]
fn ext_filter_includes_dotenv_files() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_file(&root.join(".env"), "EMAIL=alice@example.com\\n");
    write_file(&root.join("notes.txt"), "EMAIL=bob@example.com\\n");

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
    write_file(&root.join("notes.txt"), "EMAIL=alice@example.com\\n");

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

    assert!(!unavailable.exists(), "check must not initialize vault/audit files");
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
    write_file(&root.join("notes.txt"), "EMAIL=alice@example.com\\n");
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

