//! Passphrase KDF key files: params-only format, derivation, fail-closed behavior.
//!
//! The environment variable (`DO_CONTEXT_SHIELD_VAULT_PASSPHRASE`) is never
//! mutated here: the workspace forbids `unsafe`, and `set_var` is unsafe in
//! edition 2024. The env-supplied path is covered by the CLI black-box tests,
//! which set the variable per child process.

use super::*;
use crate::{VaultKey, create_kdf_key_file, kdf};

const PASSPHRASE: &str = "correct horse battery staple";

fn kdf_key_path(name: &str) -> PathBuf {
    let path = temp_path().with_extension(name);
    if let Err(error) = create_kdf_key_file(&path, PASSPHRASE) {
        panic!("cannot create KDF key file: {error}");
    }
    path
}

fn key_from_file(path: &PathBuf, passphrase: &str) -> VaultKey {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) => panic!("cannot read KDF key file: {error}"),
    };
    let params = match kdf::parse(&text) {
        Ok(params) => params,
        Err(error) => panic!("parameter parse must succeed: {error}"),
    };
    match kdf::derive_parsed(&params, passphrase) {
        Ok(key) => key,
        Err(error) => panic!("derivation must succeed: {error}"),
    }
}

#[test]
fn kdf_key_file_holds_params_not_key_material() {
    let path = kdf_key_path("params");
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => panic!("cannot read KDF key file: {error}"),
    };
    assert!(
        text.starts_with("DO-CONTEXT-SHIELD KDF KEY FILE V1"),
        "{text}"
    );
    assert!(text.contains("algorithm=argon2id"), "{text}");
    assert!(text.contains("m_kib="), "{text}");
    // No key material: no 64-hex-character line (the salt is 32 hex chars).
    assert!(
        !text.lines().any(|line| line.len() == 64),
        "KDF key file must not hold raw key material: {text}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = match fs::metadata(&path) {
            Ok(metadata) => metadata.permissions().mode() & 0o777,
            Err(error) => panic!("cannot inspect KDF key file: {error}"),
        };
        assert_eq!(mode, 0o600, "KDF key file must be owner-only");
    }
    cleanup(&path);
}

#[test]
fn kdf_derived_key_round_trips_through_the_encrypted_vault() {
    let path = kdf_key_path("roundtrip");
    let key = key_from_file(&path, PASSPHRASE);

    let vault_path = temp_path();
    let scope = scope("s");
    let mapping = {
        let mut vault = match JsonVault::open_encrypted(&vault_path, key) {
            Ok(vault) => vault,
            Err(error) => panic!("cannot open encrypted vault: {error}"),
        };
        stored(&mut vault, &scope, "email", "alice@example.com")
    };
    let text = match fs::read_to_string(&vault_path) {
        Ok(text) => text,
        Err(error) => panic!("cannot read vault: {error}"),
    };
    assert!(!text.contains("alice@example.com"), "{text}");

    let key_again = key_from_file(&path, PASSPHRASE);
    let reopened = match JsonVault::open_encrypted(&vault_path, key_again) {
        Ok(vault) => vault,
        Err(error) => panic!("derived key must reopen the vault: {error}"),
    };
    assert_eq!(resolved(&reopened, &scope, &mapping.token), Some(mapping));
    cleanup(&path);
    cleanup(&vault_path);
}

#[test]
fn a_wrong_passphrase_is_rejected_value_free() {
    let path = kdf_key_path("wrong");
    let vault_path = temp_path();
    let scope = scope("s");
    let key = key_from_file(&path, PASSPHRASE);
    {
        let mut vault = match JsonVault::open_encrypted(&vault_path, key) {
            Ok(vault) => vault,
            Err(error) => panic!("cannot open encrypted vault: {error}"),
        };
        stored(&mut vault, &scope, "email", "alice@example.com");
    }
    let wrong_key = key_from_file(&path, "a different passphrase");
    let error = match JsonVault::open_encrypted(&vault_path, wrong_key) {
        Ok(_) => panic!("a wrong passphrase must not open the vault"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("wrong key"), "{error}");
    assert!(!error.contains("alice@example.com"), "{error}");
    assert!(!error.contains(PASSPHRASE), "{error}");
    cleanup(&path);
    cleanup(&vault_path);
}

#[test]
fn missing_passphrase_env_is_a_named_error() {
    // No in-process mutation: only assert when the outer environment does
    // not carry the variable (CI and dev shells do not set it).
    if std::env::var_os(crate::PASSPHRASE_ENV).is_some() {
        eprintln!(
            "skip: {} is set in the environment; the unset behavior is covered by the CLI tests",
            crate::PASSPHRASE_ENV
        );
        return;
    }
    let path = kdf_key_path("missing");
    let error = match VaultKey::from_file(&path) {
        Ok(_) => panic!("a KDF key file without a passphrase must fail"),
        Err(error) => error.to_string(),
    };
    assert!(
        error.contains("DO_CONTEXT_SHIELD_VAULT_PASSPHRASE"),
        "{error}"
    );
    cleanup(&path);
}

#[test]
fn tampered_kdf_files_fail_closed() {
    let path = kdf_key_path("tamper");
    let original = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => panic!("cannot read KDF key file: {error}"),
    };
    let reline = |replace: fn(&str) -> Option<String>| -> String {
        original
            .lines()
            .map(|line| replace(line).unwrap_or_else(|| line.to_owned()))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n"
    };
    let cases: Vec<(&str, String)> = vec![
        (
            "unknown field",
            original.replacen("algorithm=", "extra=1\nalgorithm=", 1),
        ),
        (
            "unknown algorithm",
            reline(|line| (line == "algorithm=argon2id").then(|| "algorithm=argon2d".to_owned())),
        ),
        (
            "oversized memory cost",
            reline(|line| (line == "m_kib=19456").then(|| "m_kib=4194304".to_owned())),
        ),
        (
            "missing salt",
            reline(|line| line.starts_with("salt=").then(String::new)),
        ),
        (
            "short salt",
            reline(|line| line.starts_with("salt=").then(|| "salt=abcd".to_owned())),
        ),
    ];
    for (case, text) in cases {
        let rewritten = temp_path().with_extension("tampered");
        if let Err(error) = fs::write(&rewritten, &text) {
            panic!("cannot write tampered fixture: {error}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(error) = fs::set_permissions(&rewritten, fs::Permissions::from_mode(0o600)) {
                panic!("cannot restrict tampered fixture: {error}");
            }
        }
        assert!(
            VaultKey::from_file(&rewritten).is_err(),
            "tampered KDF key file ({case}) must fail"
        );
        cleanup(&rewritten);
    }
    cleanup(&path);
}

#[test]
fn empty_passphrase_is_refused() {
    let path = temp_path().with_extension("empty");
    assert!(
        create_kdf_key_file(&path, "").is_err(),
        "an empty passphrase must be refused"
    );
    cleanup(&path);
}
