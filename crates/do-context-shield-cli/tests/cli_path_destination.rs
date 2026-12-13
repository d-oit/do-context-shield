//! Black-box tests for the `sanitize --path ... --output` destination contract.
//!
//! The complete destination plan is resolved before any document is
//! transformed (issue #259): a destination that aliases a source file (same
//! path, equivalent relative spelling, or hard link), overlaps the input tree,
//! or maps two documents to one file fails while every file is still intact.
//! Committed content is staged beside its target and renamed into place, so a
//! failed write leaves the previous target intact with no staged file left
//! behind, and an `--in-place` rewrite keeps a restrictive mode.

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

/// Read a text fixture back, failing the test instead of unwrapping.
fn read_file(path: &Path) -> String {
    match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) => panic!("cannot read {}: {error}", path.display()),
    }
}

fn stderr_of(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stderr).into_owned()
}

#[test]
fn output_alias_of_the_source_is_rejected() {
    let dir = temp_dir();
    let file = dir.path().join("notes.txt");
    write_file(&file, "contact alice@example.com\n");
    // An equivalent relative spelling names the same file as the input.
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path", "notes.txt"])
        .args(["--output", "./notes.txt"])
        .assert()
        .failure();
    let stderr = stderr_of(&out);
    assert!(stderr.contains("--in-place"), "{stderr}");
    assert_eq!(read_file(&file), "contact alice@example.com\n");
}

#[test]
fn output_directory_overlapping_the_input_tree_is_rejected() {
    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    write_file(&root.join("notes.txt"), "contact alice@example.com\n");
    for destination in [root.clone(), root.join("out")] {
        let out = cmd(dir.path())
            .args(["sanitize", "--session", "s1", "--path"])
            .arg(&root)
            .arg("--output")
            .arg(&destination)
            .assert()
            .failure();
        assert!(stderr_of(&out).contains("overlaps"), "{}", stderr_of(&out));
        assert_eq!(
            read_file(&root.join("notes.txt")),
            "contact alice@example.com\n"
        );
    }
    assert!(!root.join("out").exists(), "no output tree was created");
}

#[cfg(unix)]
#[test]
fn hard_link_destination_is_rejected() {
    let dir = temp_dir();
    let file = dir.path().join("notes.txt");
    write_file(&file, "contact alice@example.com\n");
    let alias = dir.path().join("alias.txt");
    if let Err(error) = fs::hard_link(&file, &alias) {
        panic!("cannot hard link: {error}");
    }
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&file)
        .arg("--output")
        .arg(&alias)
        .assert()
        .failure();
    assert!(
        stderr_of(&out).contains("--in-place"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(read_file(&file), "contact alice@example.com\n");
}

// APFS rejects a filename that is not valid UTF-8 (EILSEQ), so the fixture
// cannot exist on macOS.
#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn distinct_native_names_mirror_separately() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let dir = temp_dir();
    let root = dir.path().join("ctx");
    if let Err(error) = fs::create_dir_all(&root) {
        panic!("cannot create {}: {error}", root.display());
    }
    // Distinct names that a lossy display string collapses to one name.
    let names = [
        OsStr::from_bytes(b"report-\xff.txt"),
        OsStr::from_bytes(b"report-\xfe.txt"),
    ];
    for name in names {
        write_file(&root.join(name), "mail alice@example.com\n");
    }
    let out_dir = dir.path().join("out");
    cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&root)
        .arg("--output")
        .arg(&out_dir)
        .assert()
        .success();
    let mut mirrored: Vec<Vec<u8>> = Vec::new();
    match fs::read_dir(&out_dir) {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(entry) => mirrored.push(entry.file_name().as_bytes().to_vec()),
                    Err(error) => panic!("cannot read an output entry: {error}"),
                }
            }
        }
        Err(error) => panic!("cannot list {}: {error}", out_dir.display()),
    }
    mirrored.sort();
    let mut expected: Vec<Vec<u8>> = names.iter().map(|name| name.as_bytes().to_vec()).collect();
    expected.sort();
    assert_eq!(mirrored, expected);
    for name in names {
        let content = read_file(&out_dir.join(name));
        assert!(!content.contains("alice@example.com"), "{content}");
        assert!(content.contains("__DO_PRIVATE_EMAIL_"), "{content}");
    }
}

#[test]
fn failed_write_keeps_the_previous_target_and_no_staged_file() {
    let dir = temp_dir();
    let source = dir.path().join("notes.txt");
    write_file(&source, "contact alice@example.com\n");
    let out_dir = dir.path().join("out");
    // A directory at the target path makes the final rename fail after the
    // sanitized content was staged.
    let blocked = out_dir.join("notes.txt");
    if let Err(error) = fs::create_dir_all(&blocked) {
        panic!("cannot create {}: {error}", blocked.display());
    }
    write_file(&blocked.join("keep.txt"), "untouched\n");
    let out = cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&source)
        .arg("--output")
        .arg(&blocked)
        .assert()
        .failure();
    assert!(
        stderr_of(&out).contains("cannot write"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(read_file(&blocked.join("keep.txt")), "untouched\n");
    let mut leftovers: Vec<String> = Vec::new();
    match fs::read_dir(&out_dir) {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(entry) => {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if name.starts_with(".do-context-shield-stage-") {
                            leftovers.push(name);
                        }
                    }
                    Err(error) => panic!("cannot read an output entry: {error}"),
                }
            }
        }
        Err(error) => panic!("cannot list {}: {error}", out_dir.display()),
    }
    assert!(
        leftovers.is_empty(),
        "staged files left behind: {leftovers:?}"
    );
    assert_eq!(read_file(&source), "contact alice@example.com\n");
}

#[cfg(unix)]
#[test]
fn in_place_rewrite_preserves_restrictive_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir();
    let file = dir.path().join("notes.txt");
    write_file(&file, "contact alice@example.com\n");
    if let Err(error) = fs::set_permissions(&file, fs::Permissions::from_mode(0o600)) {
        panic!("cannot set permissions: {error}");
    }
    cmd(dir.path())
        .args(["sanitize", "--session", "s1", "--path"])
        .arg(&file)
        .arg("--in-place")
        .assert()
        .success();
    let rewritten = read_file(&file);
    assert!(rewritten.contains("__DO_PRIVATE_EMAIL_1_"), "{rewritten}");
    let metadata = match fs::metadata(&file) {
        Ok(metadata) => metadata,
        Err(error) => panic!("cannot stat {}: {error}", file.display()),
    };
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
}
