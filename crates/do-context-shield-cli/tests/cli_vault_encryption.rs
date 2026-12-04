//! Black-box tests for the encrypted JSON vault and its migration.

mod common;

use common::{cmd, temp_dir};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Write a key file holding `hex` (owner-only on Unix) and return its path.
fn write_key(dir: &Path, name: &str, hex: &str) -> PathBuf {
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

/// `sanitize|restore --session s --vault-file <vault> [--vault-key-file <key>]`.
fn vault_command(
    dir: &Path,
    subcommand: &str,
    vault: &Path,
    key: Option<&Path>,
) -> assert_cmd::Command {
    let mut command = cmd(dir);
    command
        .args([OsString::from(subcommand), OsString::from("--session")])
        .arg("s")
        .arg("--vault-file")
        .arg(vault);
    if let Some(key) = key {
        command.arg("--vault-key-file").arg(key);
    }
    command
}

/// `sanitize` with the given vault and key (when set), asserting success.
fn sanitize(dir: &Path, vault: &Path, key: Option<&Path>, input: &str) -> String {
    let assert = vault_command(dir, "sanitize", vault, key)
        .write_stdin(input)
        .assert()
        .success();
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

/// `restore` with the given vault and key (when set), asserting success.
fn restore(dir: &Path, vault: &Path, key: Option<&Path>, input: &str) -> String {
    let assert = vault_command(dir, "restore", vault, key)
        .write_stdin(input)
        .assert()
        .success();
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

/// Vault file contents, or an empty string when nothing was written.
fn vault_contents(vault: &Path) -> String {
    std::fs::read_to_string(vault).unwrap_or_default()
}

/// `path` as a TOML basic-string literal: backslashes are escape characters,
/// so Windows paths must be doubled or TOML fails with a unicode-escape error.
fn toml_literal(path: &Path) -> String {
    format!("\"{}\"", path.display().to_string().replace('\\', "\\\\"))
}

#[test]
fn encrypted_round_trip_keeps_values_out_of_the_file() {
    let dir = temp_dir();
    let vault = dir.path().join("vault.json");
    let key = write_key(dir.path(), "vault.key", &"ab".repeat(32));

    let sanitized = sanitize(dir.path(), &vault, Some(&key), "mail alice@example.com");
    common::assert_contains_placeholder(&sanitized, "EMAIL", 1);
    let contents = vault_contents(&vault);
    assert!(!contents.contains("alice@example.com"), "{contents}");
    assert!(contents.contains("\"cipher\""), "{contents}");

    assert_eq!(
        restore(dir.path(), &vault, Some(&key), &sanitized),
        "mail alice@example.com"
    );
}

#[test]
fn a_missing_or_wrong_key_fails_closed() {
    let dir = temp_dir();
    let vault = dir.path().join("vault.json");
    let key = write_key(dir.path(), "vault.key", &"ab".repeat(32));
    let other = write_key(dir.path(), "other.key", &"cd".repeat(32));
    let sanitized = sanitize(dir.path(), &vault, Some(&key), "alice@example.com");

    // Without a key the encrypted file is rejected, not misread as state.
    vault_command(dir.path(), "restore", &vault, None)
        .write_stdin(sanitized.clone())
        .assert()
        .code(1)
        .stderr(predicates::str::contains("is encrypted"));

    // A different key cannot decrypt it.
    vault_command(dir.path(), "restore", &vault, Some(&other))
        .write_stdin(sanitized.clone())
        .assert()
        .code(1)
        .stderr(predicates::str::contains("wrong key"));
}

#[test]
fn encrypt_vault_migrates_a_plaintext_file() {
    let dir = temp_dir();
    let vault = dir.path().join("vault.json");
    let key = write_key(dir.path(), "vault.key", &"ef".repeat(32));

    // Baseline: without a key the vault is plaintext on disk.
    let sanitized = sanitize(dir.path(), &vault, None, "alice@example.com");
    assert!(vault_contents(&vault).contains("alice@example.com"));

    cmd(dir.path())
        .arg("encrypt-vault")
        .arg("--vault-file")
        .arg(&vault)
        .arg("--vault-key-file")
        .arg(&key)
        .assert()
        .success();

    let contents = vault_contents(&vault);
    assert!(!contents.contains("alice@example.com"), "{contents}");
    // The mapping survived and now needs the key.
    assert_eq!(
        restore(dir.path(), &vault, Some(&key), &sanitized),
        "alice@example.com"
    );
    vault_command(dir.path(), "restore", &vault, None)
        .write_stdin(sanitized.clone())
        .assert()
        .code(1)
        .stderr(predicates::str::contains("is encrypted"));

    // A second migration of the already-encrypted file is rejected.
    cmd(dir.path())
        .arg("encrypt-vault")
        .arg("--vault-file")
        .arg(&vault)
        .arg("--vault-key-file")
        .arg(&key)
        .assert()
        .code(1)
        .stderr(predicates::str::contains("already encrypted"));
}

#[test]
fn the_key_file_can_come_from_the_environment() {
    let dir = temp_dir();
    let vault = dir.path().join("env.json");
    let key = write_key(dir.path(), "env.key", &"11".repeat(32));

    let assert = cmd(dir.path())
        .env("DO_CONTEXT_SHIELD_VAULT_FILE", &vault)
        .env("DO_CONTEXT_SHIELD_VAULT_KEY_FILE", &key)
        .args(["sanitize", "--session", "s"])
        .write_stdin("alice@example.com")
        .assert()
        .success();
    let sanitized = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    common::assert_contains_placeholder(&sanitized, "EMAIL", 1);
    assert!(vault_contents(&vault).contains("\"cipher\""));
}

#[test]
fn the_key_file_can_come_from_the_config_file() {
    let dir = temp_dir();
    let vault = dir.path().join("configured.json");
    let key = write_key(dir.path(), "configured.key", &"22".repeat(32));
    let config = dir.path().join("do-context-shield.toml");
    let toml = format!(
        "[vault]\nvault_file = {}\nvault_key_file = {}\n",
        toml_literal(&vault),
        toml_literal(&key)
    );
    if let Err(error) = std::fs::write(&config, toml) {
        panic!("cannot write {}: {error}", config.display());
    }

    // The working-directory config supplies both the vault and its key.
    let assert = cmd(dir.path())
        .args(["sanitize", "--session", "s"])
        .write_stdin("alice@example.com")
        .assert()
        .success();
    let sanitized = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    common::assert_contains_placeholder(&sanitized, "EMAIL", 1);
    assert!(vault_contents(&vault).contains("\"cipher\""));
}

#[cfg(unix)]
#[test]
fn a_key_readable_by_others_is_rejected() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir();
    let vault = dir.path().join("loose.json");
    let key = write_key(dir.path(), "loose.key", &"33".repeat(32));
    if let Err(error) = std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)) {
        panic!("cannot open {}: {error}", key.display());
    }

    vault_command(dir.path(), "sanitize", &vault, Some(&key))
        .write_stdin("alice@example.com")
        .assert()
        .code(1)
        .stderr(predicates::str::contains("chmod 600"));
}
#[test]
fn create_key_command_creates_a_private_usable_key_without_loading_config() {
    let dir = temp_dir();
    let key = dir.path().join("generated.key");
    let config = dir.path().join("do-context-shield.toml");
    if let Err(error) = std::fs::write(&config, "not = [valid toml") {
        panic!("cannot write {}: {error}", config.display());
    }

    let output = cmd(dir.path())
        .args(["create-key", "--output"])
        .arg(&key)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let stdout = String::from_utf8_lossy(&output);
    assert!(stdout.contains("restrictive permissions"), "{stdout}");
    assert!(!stdout.contains(&key.display().to_string()), "{stdout}");

    let contents = match std::fs::read_to_string(&key) {
        Ok(contents) => contents,
        Err(error) => panic!("cannot read generated key: {error}"),
    };
    let Some(hex) = contents.strip_suffix('\n') else {
        panic!("generated key must end with a newline");
    };
    assert_eq!(hex.len(), 64);
    assert!(hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(
        !stdout.contains(hex),
        "key material must not appear in output"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = match std::fs::metadata(&key) {
            Ok(metadata) => metadata.permissions().mode() & 0o777,
            Err(error) => panic!("cannot inspect generated key: {error}"),
        };
        assert_eq!(mode, 0o600);
    }

    let original = match std::fs::read(&key) {
        Ok(bytes) => bytes,
        Err(error) => panic!("cannot read generated key: {error}"),
    };
    cmd(dir.path())
        .args(["create-key", "--output"])
        .arg(&key)
        .assert()
        .code(1);
    let after = match std::fs::read(&key) {
        Ok(bytes) => bytes,
        Err(error) => panic!("cannot re-read generated key: {error}"),
    };
    assert_eq!(after, original, "existing key must not be overwritten");

    if let Err(error) = std::fs::remove_file(config) {
        panic!("cannot remove invalid config fixture: {error}");
    }
    let vault = dir.path().join("encrypted.json");
    let sanitized = vault_command(dir.path(), "sanitize", &vault, Some(&key))
        .write_stdin("alice@example.com")
        .assert()
        .success();
    common::assert_contains_placeholder(
        &String::from_utf8_lossy(&sanitized.get_output().stdout),
        "EMAIL",
        1,
    );
    assert!(vault_contents(&vault).contains("\"cipher\""));
}

/// The passphrase environment variable shared by create-time and use-time.
const PASSPHRASE_ENV: &str = "DO_CONTEXT_SHIELD_VAULT_PASSPHRASE";

#[test]
fn passphrase_kdf_key_file_round_trips_across_processes() {
    let dir = temp_dir();
    let key = dir.path().join("kdf.key");
    let vault = dir.path().join("vault.json");

    // Creation reads the passphrase from the environment.
    let created = cmd(dir.path())
        .args(["create-key", "--passphrase", "--output"])
        .arg(&key)
        .env(PASSPHRASE_ENV, "correct horse battery staple")
        .assert()
        .success();
    assert!(
        String::from_utf8_lossy(&created.get_output().stdout).contains("Created key file"),
        "{}",
        String::from_utf8_lossy(&created.get_output().stdout)
    );
    // The file holds parameters, never the derived key.
    let key_text = match std::fs::read_to_string(&key) {
        Ok(text) => text,
        Err(error) => panic!("cannot read KDF key file: {error}"),
    };
    assert!(
        key_text.starts_with("DO-CONTEXT-SHIELD KDF KEY FILE V1"),
        "{key_text}"
    );
    assert!(!key_text.lines().any(|line| line.len() == 64), "{key_text}");

    // Sanitize and restore in separate processes with the same passphrase.
    let sanitized = vault_command(dir.path(), "sanitize", &vault, Some(&key))
        .env(PASSPHRASE_ENV, "correct horse battery staple")
        .write_stdin("contact alice@example.com")
        .assert()
        .success();
    let ciphertext = String::from_utf8_lossy(&sanitized.get_output().stdout).into_owned();
    common::assert_contains_placeholder(&ciphertext, "EMAIL", 1);

    let restored = vault_command(dir.path(), "restore", &vault, Some(&key))
        .env(PASSPHRASE_ENV, "correct horse battery staple")
        .write_stdin(ciphertext.as_bytes())
        .assert()
        .success();
    assert_eq!(
        String::from_utf8_lossy(&restored.get_output().stdout),
        "contact alice@example.com"
    );

    // A wrong passphrase fails closed with a value-free error.
    let wrong = vault_command(dir.path(), "restore", &vault, Some(&key))
        .env(PASSPHRASE_ENV, "wrong passphrase entirely")
        .write_stdin(ciphertext.as_bytes())
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&wrong.get_output().stderr);
    assert!(!stderr.contains("alice@example.com"), "{stderr}");
    assert!(!stderr.contains("correct horse battery staple"), "{stderr}");

    // No passphrase at all fails with the named environment variable.
    let missing = vault_command(dir.path(), "sanitize", &vault, Some(&key))
        .env_remove(PASSPHRASE_ENV)
        .write_stdin("contact alice@example.com")
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&missing.get_output().stderr);
    assert!(
        stderr.contains("DO_CONTEXT_SHIELD_VAULT_PASSPHRASE"),
        "{stderr}"
    );
}

#[test]
fn create_key_passphrase_without_env_or_tty_fails_named() {
    let dir = temp_dir();
    let key = dir.path().join("kdf.key");
    let failed = cmd(dir.path())
        .args(["create-key", "--passphrase", "--output"])
        .arg(&key)
        .env_remove("DO_CONTEXT_SHIELD_VAULT_PASSPHRASE")
        .write_stdin("")
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&failed.get_output().stderr);
    assert!(
        stderr.contains("DO_CONTEXT_SHIELD_VAULT_PASSPHRASE"),
        "{stderr}"
    );
    // Nothing was written.
    assert!(
        std::fs::metadata(&key).is_err(),
        "a failed passphrase creation must not write a key file"
    );
}
