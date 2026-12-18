//! Loader for the canary HMAC key file.
//!
//! The canary key is deliberately separate from the vault key: a leaked canary
//! key must not expose vault ciphertext, and rotating one must not rotate the
//! other. The file format matches the vault key (64 hex characters) and the
//! shared owner-only permission validator in `plugin-api` applies the same
//! platform policy as the vault key reader.
//!
//! Diagnostics name the operation and a safe failure class only. The resolved
//! path can disclose a username, a project name, or a mounted-secret location,
//! and an OS error string can echo it again, so neither is ever formatted into
//! an error; remediation points at the flag instead.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use do_context_shield_core::canary::MIN_KEY_BYTES;
#[cfg(any(unix, windows))]
use do_context_shield_plugin_api::{KeyFilePermissionError, check_owner_only_key_file};

/// Read a canary key: 64 hex characters (32 bytes), optionally newline-terminated.
///
/// # Errors
///
/// Returns an error when the file is unreadable, violates its Unix mode or
/// Windows DACL policy, or does not hold exactly `MIN_KEY_BYTES * 2` hex
/// characters. The message names the failure class, never the path, key text,
/// or OS error text.
pub(crate) fn read_canary_key(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    #[cfg(any(unix, windows))]
    check_owner_only_key_file(path).map_err(permission_error)?;
    let text = fs::read_to_string(path).map_err(|error| key_file_read_error(&error))?;
    let hex = text.trim_end_matches(['\r', '\n']);
    if hex.len() != MIN_KEY_BYTES * 2 {
        return Err(format!(
            "canary key file must hold exactly {} hex characters; check `--canary-key-file`",
            MIN_KEY_BYTES * 2
        )
        .into());
    }
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("canary key file holds non-hex characters; check `--canary-key-file`".into());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| "canary key file holds an invalid hex encoding".into())
}

/// A path-free, OS-text-free read failure label: the two cases an operator can
/// act on differently are "nothing there" and "not a readable secret file".
fn key_file_read_error(error: &std::io::Error) -> Box<dyn std::error::Error> {
    if error.kind() == ErrorKind::NotFound {
        "canary key file does not exist; check the path given to `--canary-key-file`".into()
    } else {
        "cannot read the canary key file (inaccessible, a directory, or not valid UTF-8); check `--canary-key-file`".into()
    }
}

/// Map the shared permission category to the canary option's remediation.
#[cfg(any(unix, windows))]
fn permission_error(error: KeyFilePermissionError) -> Box<dyn std::error::Error> {
    let message = match error {
        KeyFilePermissionError::Missing => {
            "canary key file does not exist; check the path given to `--canary-key-file`"
        }
        KeyFilePermissionError::NotOwnerOnly => {
            if cfg!(windows) {
                "canary key file is accessible beyond its owner; restrict it to the current user in Windows"
            } else {
                "canary key file is accessible beyond its owner; restrict it with `chmod 600`"
            }
        }
        KeyFilePermissionError::UnsupportedPath => {
            "cannot read the canary key file (not valid UTF-8)"
        }
        KeyFilePermissionError::Inaccessible | KeyFilePermissionError::IdentityUnavailable => {
            "cannot inspect the canary key file (inaccessible); check `--canary-key-file`"
        }
    };
    message.into()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use do_context_shield_vault_json::VaultKey;
    use std::os::unix::fs::PermissionsExt;

    /// Write a valid key file with `mode` and return its path.
    fn key_with_mode(dir: &Path, name: &str, mode: u32) -> std::path::PathBuf {
        let path = dir.join(name);
        if let Err(error) = fs::write(&path, format!("{}\n", "ab".repeat(32))) {
            panic!("cannot write {}: {error}", path.display());
        }
        if let Err(error) = fs::set_permissions(&path, fs::Permissions::from_mode(mode)) {
            panic!("cannot set mode on {}: {error}", path.display());
        }
        path
    }

    #[test]
    fn both_key_readers_enforce_the_same_mode_table() {
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(error) => panic!("cannot create a temp directory: {error}"),
        };
        let cases = [
            (0o600, true),
            (0o400, true),
            (0o640, false),
            (0o604, false),
            (0o660, false),
            (0o644, false),
        ];
        for (mode, allowed) in cases {
            let path = key_with_mode(dir.path(), &format!("key-{mode:o}"), mode);
            let canary = read_canary_key(&path)
                .map(|_| ())
                .map_err(|e| e.to_string());
            let vault = VaultKey::from_file(&path)
                .map(|_| ())
                .map_err(|e| e.to_string());
            assert_eq!(canary.is_ok(), allowed, "canary mode {mode:o}: {canary:?}");
            assert_eq!(vault.is_ok(), allowed, "vault mode {mode:o}: {vault:?}");
            let path_text = path.display().to_string();
            if let Err(message) = &canary {
                assert!(!message.contains(&path_text), "path leaked: {message}");
                assert!(
                    message.contains("--canary-key-file")
                        || message.contains("chmod 600")
                        || message.contains("current user"),
                    "{message}"
                );
            }
            if let Err(message) = &vault {
                assert!(!message.contains(&path_text), "path leaked: {message}");
                assert!(
                    message.contains("--vault-key-file") || message.contains("owner-only"),
                    "{message}"
                );
            }
        }
    }

    #[test]
    fn both_key_readers_report_a_missing_file_without_the_path() {
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(error) => panic!("cannot create a temp directory: {error}"),
        };
        let path = dir.path().join("missing.key");
        let canary = read_canary_key(&path)
            .map(|_| ())
            .map_err(|e| e.to_string());
        let vault = VaultKey::from_file(&path)
            .map(|_| ())
            .map_err(|e| e.to_string());
        let path_text = path.display().to_string();
        for message in [canary, vault] {
            let Err(message) = message else {
                panic!("a missing key file must fail");
            };
            assert!(message.contains("does not exist"), "{message}");
            assert!(!message.contains(&path_text), "path leaked: {message}");
        }
    }
}
