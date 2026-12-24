//! Black-box tests for `sanitize --canary-key-file` and `verify-canary`.
//!
//! Every test spawns the compiled binary, like a shell pipeline would.

mod common;

use common::{cmd, temp_dir};
use std::path::{Path, PathBuf};

/// A 64-hex-character canary key file inside `dir`, owner-only on Unix.
fn key_file(dir: &Path, name: &str, hex: &str) -> PathBuf {
    let path = dir.join(name);
    if let Err(error) = std::fs::write(&path, format!("{hex}\n")) {
        panic!("cannot write {}: {error}", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        {
            panic!("cannot restrict {}: {error}", path.display());
        }
    }
    path
}

/// Canary key: 32 bytes as hex, built without a literal secret in source.
fn canary_hex() -> String {
    "ab".repeat(32)
}

/// Run `sanitize` with a canary key and return stdout.
fn sanitize_with_canary(dir: &Path, key: &Path, session: &str, input: &str) -> String {
    let vault = dir.join("vault.json");
    let assert = cmd(dir)
        .args(["sanitize", "--session", session, "--vault-file"])
        .arg(&vault)
        .arg("--canary-key-file")
        .arg(key)
        .write_stdin(input)
        .assert()
        .success();
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

/// `verify-canary` over `input`; returns whether the command succeeded.
fn verify(dir: &Path, key: &Path, session: &str, input: &str) -> bool {
    cmd(dir)
        .args(["verify-canary", "--session", session, "--canary-key-file"])
        .arg(key)
        .write_stdin(input)
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

#[test]
fn sanitize_appends_a_marker_that_verifies_for_its_session() {
    let tmp = temp_dir();
    let dir = tmp.path();
    let key = key_file(dir, "canary.key", &canary_hex());
    let out = sanitize_with_canary(dir, &key, "s1", "Email alice@example.com today");
    assert!(out.contains("<!-- do-context-shield-canary: "), "{out}");
    assert!(
        verify(dir, &key, "s1", &out),
        "same-session marker must verify: {out}"
    );
}

/// Run `sanitize` with an invalid canary key and assert it fails before any
/// output or state is written.
fn assert_invalid_key_fails_before_output(
    dir: &Path,
    key: &Path,
    expected: &str,
    input_tree: Option<&Path>,
) {
    let vault = dir.join("vault.json");
    let audit = dir.join("audit.jsonl");
    let sentinel = "canary-keydir-do-not-print";
    let mut command = cmd(dir);
    command
        .args(["sanitize", "--session", "s", "--vault-file"])
        .arg(&vault)
        .arg("--audit-file")
        .arg(&audit)
        .arg("--canary-key-file")
        .arg(key);
    if let Some(tree) = input_tree {
        command.arg("--path").arg(tree);
    }
    let output = command
        .write_stdin("Email alice@example.com today")
        .output();
    let Ok(output) = output else {
        panic!("cannot run sanitize");
    };
    assert!(!output.status.success(), "an invalid key must fail");
    assert!(
        output.stdout.is_empty(),
        "no sanitized text or marker may be emitted: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(expected), "unexpected diagnostic: {stderr}");
    assert!(!stderr.contains(sentinel), "key path leaked: {stderr}");
    assert!(!vault.exists(), "vault state must not be created");
    assert!(!audit.exists(), "audit state must not be created");
}

#[test]
fn invalid_canary_keys_fail_before_output_or_state_for_stdin_and_path_input() {
    let tmp = temp_dir();
    let root = tmp.path();
    let sentinel = "canary-keydir-do-not-print";
    let key_dir = root.join(sentinel);
    if let Err(error) = std::fs::create_dir(&key_dir) {
        panic!("cannot create the canary directory: {error}");
    }
    let tree = root.join("input-tree");
    if let Err(error) = std::fs::create_dir(&tree) {
        panic!("cannot create the input tree: {error}");
    }
    for name in ["a.txt", "b.txt"] {
        if let Err(error) = std::fs::write(tree.join(name), "Email bob@example.com") {
            panic!("cannot create the input file: {error}");
        }
    }
    let missing = key_dir.join("missing.key");
    let malformed = key_file(&key_dir, "malformed.key", &"zz".repeat(32));

    #[allow(unused_mut)] // Expanded by the Unix-only key-permission case.
    let mut cases: Vec<(&str, &Path, &str)> = vec![
        ("missing", &missing, "does not exist"),
        ("malformed", &malformed, "non-hex characters"),
    ];
    #[cfg(unix)]
    let loose = {
        use std::os::unix::fs::PermissionsExt;
        let loose = key_file(&key_dir, "loose.key", &canary_hex());
        if let Err(error) = std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644))
        {
            panic!("cannot widen the key file: {error}");
        }
        loose
    };
    #[cfg(unix)]
    cases.push(("loose", &loose, "chmod 600"));

    for (index, (name, key, expected)) in cases.iter().enumerate() {
        for (mode, input_tree) in [("stdin", None), ("path", Some(tree.as_path()))] {
            let case_dir = root.join(format!("{name}-{mode}-{index}"));
            if let Err(error) = std::fs::create_dir(&case_dir) {
                panic!("cannot create the case directory: {error}");
            }
            assert_invalid_key_fails_before_output(&case_dir, key, expected, input_tree);
        }
    }
}

#[test]
fn multi_file_sanitize_appends_exactly_one_trailing_marker() {
    let tmp = temp_dir();
    let dir = tmp.path();
    let key = key_file(dir, "canary.key", &canary_hex());
    let tree = dir.join("input-tree");
    if let Err(error) = std::fs::create_dir(&tree) {
        panic!("cannot create the input tree: {error}");
    }
    for (name, body) in [
        ("a.txt", "Email alice@example.com"),
        ("b.txt", "Plain text"),
    ] {
        if let Err(error) = std::fs::write(tree.join(name), body) {
            panic!("cannot create the input file: {error}");
        }
    }
    let assert = cmd(dir)
        .args(["sanitize", "--session", "s1", "--vault-file"])
        .arg(dir.join("vault.json"))
        .arg("--path")
        .arg(&tree)
        .arg("--canary-key-file")
        .arg(&key)
        .assert()
        .success();
    let out = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    assert_eq!(
        out.matches("<!-- do-context-shield-canary: ").count(),
        1,
        "exactly one marker expected: {out}"
    );
    assert!(
        out.trim_end().ends_with("-->"),
        "marker must be trailing: {out}"
    );
    assert!(
        verify(dir, &key, "s1", &out),
        "same-session marker must verify: {out}"
    );
}

#[test]
fn marker_is_not_valid_for_another_session() {
    let tmp = temp_dir();
    let dir = tmp.path();
    let key = key_file(dir, "canary.key", &canary_hex());
    let out = sanitize_with_canary(dir, &key, "s1", "plain text");
    assert!(
        !verify(dir, &key, "s2", &out),
        "wrong session must fail closed"
    );
}

#[test]
fn unmarked_text_fails_verification() {
    let tmp = temp_dir();
    let dir = tmp.path();
    let key = key_file(dir, "canary.key", &canary_hex());
    assert!(!verify(dir, &key, "s1", "no marker here"));
}

#[test]
fn marker_is_not_valid_under_a_different_key() {
    let tmp = temp_dir();
    let dir = tmp.path();
    let key = key_file(dir, "canary.key", &canary_hex());
    let other = key_file(dir, "other.key", &"cd".repeat(32));
    let out = sanitize_with_canary(dir, &key, "s1", "plain text");
    assert!(!verify(dir, &other, "s1", &out), "wrong key must fail");
}

#[cfg(unix)]
#[test]
fn group_or_world_readable_key_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = temp_dir();
    let dir = tmp.path();
    let key = key_file(dir, "canary.key", &canary_hex());
    if let Err(error) = std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)) {
        panic!("cannot widen {}: {error}", key.display());
    }
    let output = cmd(dir)
        .args(["verify-canary", "--session", "s1", "--canary-key-file"])
        .arg(&key)
        .write_stdin("anything")
        .output();
    let Ok(output) = output else {
        panic!("cannot run verify-canary");
    };
    assert!(!output.status.success(), "a loose key file must be refused");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("chmod 600"), "{stderr}");
}

/// Key-file diagnostics name the failure class and remediation only: the
/// resolved path can disclose a username, project name, or mounted-secret
/// location.
#[test]
fn key_file_diagnostics_never_echo_the_path() {
    let tmp = temp_dir();
    let canary = "canary-keydir-do-not-print";
    let dir = tmp.path().join(canary);
    if let Err(error) = std::fs::create_dir(&dir) {
        panic!("cannot create the canary directory: {error}");
    }

    let missing = dir.join("missing.key");
    let output = cmd(tmp.path())
        .args(["verify-canary", "--session", "s", "--canary-key-file"])
        .arg(&missing)
        .write_stdin("x")
        .output();
    let Ok(output) = output else {
        panic!("cannot run verify-canary");
    };
    assert!(!output.status.success(), "a missing key file must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("does not exist"), "{stderr}");
    assert!(!stderr.contains(canary), "key path leaked: {stderr}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose = key_file(&dir, "loose.key", &canary_hex());
        if let Err(error) = std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644))
        {
            panic!("cannot widen the key file: {error}");
        }
        let output = cmd(tmp.path())
            .args(["verify-canary", "--session", "s", "--canary-key-file"])
            .arg(&loose)
            .write_stdin("x")
            .output();
        let Ok(output) = output else {
            panic!("cannot run verify-canary");
        };
        assert!(!output.status.success(), "a loose key file must fail");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("chmod 600"), "{stderr}");
        assert!(!stderr.contains(canary), "key path leaked: {stderr}");
    }
}

#[cfg(windows)]
#[test]
fn windows_canary_key_file_acl_validation() {
    let tmp = temp_dir();
    let canary = "canary-keydir-do-not-print";
    let dir = tmp.path().join(canary);
    if let Err(error) = std::fs::create_dir_all(&dir) {
        panic!("cannot create a temp directory: {error}");
    }
    let null_dacl = key_file(&dir, "null_dacl.key", &canary_hex());
    let ps_null_dacl = format!(
        "$ErrorActionPreference = 'Stop'; \
         try {{ \
             $sec = New-Object System.Security.AccessControl.FileSecurity; \
             $sec.SetSecurityDescriptorBinaryForm([byte[]]@(1,0,4,128,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0), \
             [System.Security.AccessControl.AccessControlSections]::Access); \
             [System.IO.File]::SetAccessControl('{}', $sec) \
         }} catch {{ [Console]::Error.WriteLine($_.Exception.ToString()); exit 1 }}",
        null_dacl.display()
    );
    let status = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps_null_dacl])
        .status();
    match status {
        Ok(s) => assert!(s.success(), "powershell failed to configure NULL-DACL: {s}"),
        Err(e) => panic!("cannot execute powershell for NULL-DACL test: {e}"),
    }
    let output = cmd(tmp.path())
        .args(["verify-canary", "--session", "s", "--canary-key-file"])
        .arg(&null_dacl)
        .write_stdin("x")
        .output();
    let Ok(output) = output else {
        panic!("cannot run verify-canary");
    };
    assert!(!output.status.success(), "a NULL DACL key file must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("restrict it to the current user"),
        "expected owner restriction error on NULL DACL, got: {stderr}"
    );
    assert!(!stderr.contains(canary), "key path leaked: {stderr}");

    // Regression: owner allow + Everyone callback allow must fail closed.
    let callback_dacl = key_file(&dir, "callback_dacl.key", &canary_hex());
    let ps_callback = format!(
        "$ErrorActionPreference = 'Stop'; \
         try {{ \
             $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value; \
             $sddl = \"D:P(A;;FA;;;$sid)(XA;;FR;;;WD;(Member_of {{SID(S-1-1-0)}}))\"; \
             $sec = New-Object System.Security.AccessControl.FileSecurity; \
             $sec.SetSecurityDescriptorSddlForm($sddl, [System.Security.AccessControl.AccessControlSections]::Access); \
             [System.IO.File]::SetAccessControl('{}', $sec); \
             $acl = [System.IO.File]::GetAccessControl('{}'); \
             $actual_sddl = $acl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access); \
             if ($actual_sddl -notmatch 'XA') {{ throw 'callback ACE missing after ACL write' }} \
         }} catch {{ [Console]::Error.WriteLine($_.Exception.ToString()); exit 1 }}",
        callback_dacl.display(),
        callback_dacl.display()
    );
    let status = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps_callback])
        .status();
    match status {
        Ok(s) => assert!(
            s.success(),
            "powershell failed to configure callback allow: {s}"
        ),
        Err(e) => panic!("cannot execute powershell for callback allow test: {e}"),
    }
    let output = cmd(tmp.path())
        .args(["verify-canary", "--session", "s", "--canary-key-file"])
        .arg(&callback_dacl)
        .write_stdin("x")
        .output();
    let Ok(output) = output else {
        panic!("cannot run verify-canary");
    };
    assert!(
        !output.status.success(),
        "callback grant key file must fail"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("restrict it to the current user"),
        "expected owner restriction error on callback allow, got: {stderr}"
    );
    assert!(!stderr.contains(canary), "key path leaked: {stderr}");
}
