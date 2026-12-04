//! Passphrase-derived vault keys: Argon2id parameters stored in place of key
//! material.
//!
//! A KDF key file holds only public parameters (algorithm, salt, memory and
//! time cost); the AES key is derived from the operator's passphrase on every
//! use, so no raw key material is ever stored. The passphrase reaches the
//! library through [`PASSPHRASE_ENV`]; a KDF file without it fails closed
//! with a fixed, value-free error naming the variable.

use crate::encrypted::{KEY_BYTES, VaultKey};
use do_context_shield_plugin_api::VaultError;
use std::fmt::Write as _;
use std::path::Path;

/// Environment variable carrying the vault passphrase for KDF key files.
pub const PASSPHRASE_ENV: &str = "DO_CONTEXT_SHIELD_VAULT_PASSPHRASE";

/// Header line marking a KDF parameter file (format version 1).
const HEADER: &str = "DO-CONTEXT-SHIELD KDF KEY FILE V1";
/// KDF algorithm identifier; the only supported value.
const ALGORITHM: &str = "argon2id";
/// Random salt bytes, stored in the clear (salts are public).
const SALT_BYTES: usize = 16;
/// Argon2id memory cost in KiB: 19 MiB, the OWASP Password Storage Cheat
/// Sheet recommendation. Adequate for a local offline vault: one derivation
/// per command invocation.
const DEFAULT_M_KIB: u32 = 19_456;
/// Argon2id time cost (iterations): the OWASP recommendation.
const DEFAULT_T: u32 = 2;
/// Argon2id lane count: the OWASP recommendation.
const DEFAULT_P: u32 = 1;
/// Rejection bounds for parsed parameters: a tampered file must not be able
/// to trigger an unbounded memory allocation or a long-running derivation.
const MAX_M_KIB: u32 = 1_048_576;
const MAX_T: u32 = 16;
const MAX_P: u32 = 8;

/// Parsed KDF parameters from a key file.
pub(super) struct KdfParams {
    pub(super) salt: [u8; SALT_BYTES],
    pub(super) m_kib: u32,
    pub(super) t: u32,
    pub(super) p: u32,
}

/// Whether `text` is a KDF parameter file rather than a raw hex key.
pub(super) fn is_kdf_key_file(text: &str) -> bool {
    text.trim_start().starts_with(HEADER)
}

/// Create a KDF key file at `path`: public Argon2id parameters only.
///
/// The destination must not already exist. The file is written with the same
/// restrictive platform permissions as raw key files (owner-only on Unix, a
/// protected DACL on Windows); the passphrase itself is never written and the
/// derived key is discarded.
///
/// # Errors
///
/// Returns a fixed, non-sensitive [`VaultError`] for an empty passphrase, or
/// for any randomness, permission, write, cleanup, or atomic-publication
/// failure. The destination is never overwritten.
pub fn create_kdf_key_file(path: &Path, passphrase: &str) -> Result<(), VaultError> {
    if passphrase.is_empty() {
        return Err(VaultError::Message(
            "the vault passphrase must not be empty".to_owned(),
        ));
    }
    let mut salt = [0u8; SALT_BYTES];
    getrandom::fill(&mut salt)
        .map_err(|_| VaultError::Message("cannot obtain entropy for the KDF salt".to_owned()))?;
    crate::key_file::publish_restricted_file(path, &render(&salt))
}

/// Derive the vault key from a KDF parameter file's text and a passphrase.
///
/// # Errors
///
/// Returns a fixed [`VaultError`] for an empty passphrase or a derivation
/// failure. No key material or passphrase is echoed in the message.
pub(super) fn derive_parsed(params: &KdfParams, passphrase: &str) -> Result<VaultKey, VaultError> {
    if passphrase.is_empty() {
        return Err(VaultError::Message(
            "the vault passphrase must not be empty".to_owned(),
        ));
    }
    derive(params, passphrase)
}

/// Render the parameter file text for `salt`.
fn render(salt: &[u8; SALT_BYTES]) -> String {
    let mut text = String::new();
    text.push_str(HEADER);
    text.push('\n');
    text.push_str("algorithm=");
    text.push_str(ALGORITHM);
    text.push('\n');
    text.push_str("salt=");
    text.push_str(&crate::encrypted::encode_hex(salt));
    text.push('\n');
    let _ = write!(
        text,
        "m_kib={DEFAULT_M_KIB}\nt={DEFAULT_T}\np={DEFAULT_P}\n"
    );
    text
}

/// Read the next `name`-prefixed field value, failing closed otherwise.
fn expect_field<'a>(lines: &mut std::str::Lines<'a>, name: &str) -> Result<&'a str, VaultError> {
    let Some(line) = lines.next() else {
        return Err(message("this KDF key file is incomplete (missing fields)"));
    };
    let Some(value) = line.strip_prefix(name) else {
        return Err(message(
            "this KDF key file has unexpected content (unknown field or wrong order)",
        ));
    };
    Ok(value)
}

/// Parse a KDF parameter file: exact header, exact field names, exact order.
///
/// Unknown fields, duplicates, missing lines, an unsupported algorithm, or
/// costs outside the accepted bounds all fail closed.
pub(super) fn parse(text: &str) -> Result<KdfParams, VaultError> {
    let mut lines = text.lines();
    let header_ok = lines.next().is_some_and(|line| line.trim_end() == HEADER);
    if !header_ok {
        return Err(message(
            "this is not a recognized KDF key file (wrong or missing format header)",
        ));
    }
    let algorithm = expect_field(&mut lines, "algorithm=")?;
    if algorithm != ALGORITHM {
        return Err(message(
            "this KDF key file names an unsupported algorithm (expected argon2id)",
        ));
    }
    let salt = expect_field(&mut lines, "salt=")?;
    let m_kib = expect_field(&mut lines, "m_kib=")?;
    let t = expect_field(&mut lines, "t=")?;
    let p = expect_field(&mut lines, "p=")?;
    if lines.next().is_some() {
        return Err(message(
            "this KDF key file has unexpected content (unknown field or wrong order)",
        ));
    }
    let salt_bytes = crate::encrypted::decode_hex(salt)?;
    let salt: [u8; SALT_BYTES] = salt_bytes.try_into().map_err(|_| {
        message("this KDF key file's salt must be 16 bytes encoded as 32 hex characters")
    })?;
    let m_kib: u32 = m_kib.parse().map_err(|_| {
        message("this KDF key file has an invalid memory cost (expected a decimal number)")
    })?;
    let t: u32 = t.parse().map_err(|_| {
        message("this KDF key file has an invalid time cost (expected a decimal number)")
    })?;
    let p: u32 = p.parse().map_err(|_| {
        message("this KDF key file has an invalid lane count (expected a decimal number)")
    })?;
    if m_kib == 0 || m_kib > MAX_M_KIB || t == 0 || t > MAX_T || p == 0 || p > MAX_P {
        return Err(message(
            "this KDF key file's cost parameters are outside the accepted range",
        ));
    }
    Ok(KdfParams { salt, m_kib, t, p })
}

/// Run Argon2id over `passphrase` with `params`, yielding the 32-byte key.
fn derive(params: &KdfParams, passphrase: &str) -> Result<VaultKey, VaultError> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let argon_params = Params::new(params.m_kib, params.t, params.p, Some(KEY_BYTES))
        .map_err(|_| message("this KDF key file's cost parameters are invalid"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    // The Argon2 API requires caller-owned output storage. Seed this scratch
    // buffer from the public salt rather than a hard-coded zero-valued key;
    // hash_password_into writes the complete output before it is used.
    let mut key: [u8; KEY_BYTES] =
        std::array::from_fn(|index| params.salt[index % SALT_BYTES]);
    argon2
        .hash_password_into(passphrase.as_bytes(), &params.salt, &mut key)
        .map_err(|_| message("cannot derive the vault key from the passphrase"))?;
    Ok(VaultKey::new(key))
}

fn message(text: &str) -> VaultError {
    VaultError::Message(text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random_salt() -> [u8; SALT_BYTES] {
        let mut salt = [0u8; SALT_BYTES];
        getrandom::fill(&mut salt)
            .unwrap_or_else(|error| panic!("cannot generate test salt: {error}"));
        salt
    }

    #[test]
    fn parse_rejects_drift_from_the_exact_format() {
        let salt = random_salt();
        let good = render(&salt);
        assert!(parse(&good).is_ok());
        // Any inserted line shifts the field order and must fail.
        let shifted = format!("{HEADER}\nextra=1\n{}", &good[HEADER.len() + 1..]);
        assert!(parse(&shifted).is_err());
        // A wrong header version must fail.
        assert!(parse(&good.replacen("V1", "V2", 1)).is_err());
        // A wrong algorithm must fail.
        assert!(parse(&good.replace("algorithm=argon2id", "algorithm=argon2d")).is_err());
        // Truncated files must fail.
        assert!(parse(HEADER).is_err());
        assert!(parse("").is_err());
    }

    #[test]
    fn derived_keys_depend_on_the_passphrase() {
        let salt = random_salt();
        let params = KdfParams {
            salt,
            m_kib: 8_192,
            t: 1,
            p: 1,
        };
        let a = derive(&params, "passphrase-a").unwrap_or_else(|error| panic!("derive: {error}"));
        let b = derive(&params, "passphrase-b").unwrap_or_else(|error| panic!("derive: {error}"));
        // Different passphrases must derive different keys; VaultKey has no
        // Debug/exposure, so compare through encryption acceptance instead of
        // raw bytes: a vault opened with `a` must not open with `b`.
        let state = br#"{"mappings":[],"counters":[]}"#;
        let sealed =
            crate::encrypted::encrypt(state, &a).unwrap_or_else(|error| panic!("encrypt: {error}"));
        let value: serde_json::Value =
            serde_json::from_slice(&sealed).unwrap_or_else(|error| panic!("envelope: {error}"));
        assert!(crate::encrypted::decrypt(value, &b).is_err());
    }
}
