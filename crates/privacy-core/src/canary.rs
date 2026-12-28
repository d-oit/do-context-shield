//! Keyed canary boundary markers.
//!
//! A canary is an HMAC-SHA256 tag over the session scope, keyed by a per-install
//! secret. Sanitized output carries it as an HTML comment so an egress proxy
//! holding the same key can confirm the text passed through the local shield.
//! The tag is derived from the scope only: it never contains vault plaintext,
//! and it cannot be forged without the key.

use std::fmt::Write as _;

use do_context_shield_plugin_api::ScopeId;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// Domain separator, so the same key can never produce a tag for another purpose.
const DOMAIN: &[u8] = b"do-context-shield-canary-v1\0";
/// Marker prefix written before the token.
pub(crate) const MARKER_PREFIX: &str = "<!-- do-context-shield-canary: ";
/// Marker suffix written after the token.
const MARKER_SUFFIX: &str = " -->";
/// Minimum accepted key length in bytes.
pub const MIN_KEY_BYTES: usize = 32;
/// Maximum number of segments accepted in a v2 verification.
pub const MAX_SEGMENTS: usize = 512;
/// Maximum length of a v2 request identifier in bytes.
pub const MAX_REQUEST_ID_BYTES: usize = 64;

/// Canary failures.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CanaryError {
    /// The key is shorter than [`MIN_KEY_BYTES`].
    #[error("canary key must be at least {MIN_KEY_BYTES} bytes")]
    KeyTooShort,
    /// The request identifier is empty or exceeds [`MAX_REQUEST_ID_BYTES`].
    #[error("canary request id must be 1..={MAX_REQUEST_ID_BYTES} bytes")]
    InvalidRequestId,
    /// The segment count is zero or exceeds [`MAX_SEGMENTS`].
    #[error("canary segment count must be 1..={MAX_SEGMENTS}")]
    InvalidSegmentCount,
    /// The segment index is out of range for the declared total.
    #[error("canary segment index {index} is out of range for {total} segments")]
    SegmentIndexOutOfRange {
        /// The invalid index.
        index: usize,
        /// The declared total.
        total: usize,
    },
}

/// The canary token for `scope` under `key`, as lowercase hex.
///
/// # Errors
///
/// Returns [`CanaryError::KeyTooShort`] when `key` is under [`MIN_KEY_BYTES`].
pub fn canary_token(key: &[u8], scope: &ScopeId) -> Result<String, CanaryError> {
    let mac = mac_for(key, scope)?;
    Ok(hex(&mac.finalize().into_bytes()))
}

/// The full HTML-comment marker for `scope` under `key`.
///
/// # Errors
///
/// Returns [`CanaryError::KeyTooShort`] when `key` is under [`MIN_KEY_BYTES`].
pub fn canary_marker(key: &[u8], scope: &ScopeId) -> Result<String, CanaryError> {
    Ok(format!(
        "{MARKER_PREFIX}{}{MARKER_SUFFIX}",
        canary_token(key, scope)?
    ))
}

/// Whether `text` contains a canary marker valid for `scope` under `key`.
///
/// The presented tag is checked with `hmac`'s constant-time `verify_slice`, not
/// a string comparison.
///
/// # Errors
///
/// Returns [`CanaryError::KeyTooShort`] when `key` is under [`MIN_KEY_BYTES`].
pub fn verify_canary(key: &[u8], scope: &ScopeId, text: &str) -> Result<bool, CanaryError> {
    let mac = mac_for(key, scope)?;
    let Some(start) = text.find(MARKER_PREFIX) else {
        return Ok(false);
    };
    let rest = &text[start + MARKER_PREFIX.len()..];
    let Some(end) = rest.find(MARKER_SUFFIX) else {
        return Ok(false);
    };
    let Some(presented) = decode_hex(&rest[..end]) else {
        return Ok(false);
    };
    Ok(mac.verify_slice(&presented).is_ok())
}

fn mac_for(key: &[u8], scope: &ScopeId) -> Result<Hmac<Sha256>, CanaryError> {
    if key.len() < MIN_KEY_BYTES {
        return Err(CanaryError::KeyTooShort);
    }
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| CanaryError::KeyTooShort)?;
    mac.update(DOMAIN);
    mac.update(scope.0.as_bytes());
    Ok(mac)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a String cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn decode_hex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let start = index * 2;
        *byte = u8::from_str_radix(&text[start..start + 2], 16).ok()?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> [u8; MIN_KEY_BYTES] {
        let mut bytes = [0u8; MIN_KEY_BYTES];
        if let Err(error) = getrandom::fill(&mut bytes) {
            panic!("cannot generate test canary key: {error}");
        }
        bytes
    }

    fn scope(name: &str) -> ScopeId {
        ScopeId(name.to_owned())
    }

    fn token(key: &[u8], scope_name: &str) -> String {
        match canary_token(key, &scope(scope_name)) {
            Ok(value) => value,
            Err(error) => panic!("unexpected error: {error}"),
        }
    }

    fn marker(key: &[u8], scope_name: &str) -> String {
        match canary_marker(key, &scope(scope_name)) {
            Ok(value) => value,
            Err(error) => panic!("unexpected error: {error}"),
        }
    }

    #[test]
    fn token_is_stable_and_fixed_width() {
        let key = key();
        let first = token(&key, "s1");
        assert_eq!(first, token(&key, "s1"));
        assert_eq!(first.len(), 64);
    }

    #[test]
    fn token_differs_across_scopes_and_keys() {
        let base_key = key();
        let base = token(&base_key, "s1");
        assert_ne!(base, token(&base_key, "s2"));
        let mut other_key = base_key;
        other_key[0] ^= 0xff;
        assert_ne!(base, token(&other_key, "s1"));
    }

    #[test]
    fn short_key_is_rejected() {
        let key = key();
        assert_eq!(
            canary_token(&key[..8], &scope("s1")),
            Err(CanaryError::KeyTooShort)
        );
    }

    #[test]
    fn marker_verifies_only_for_its_scope_and_key() {
        let key = key();
        let text = format!("safe body\n{}\n", marker(&key, "s1"));
        assert_eq!(verify_canary(&key, &scope("s1"), &text), Ok(true));
        assert_eq!(verify_canary(&key, &scope("s2"), &text), Ok(false));
        let mut other = key;
        other[31] ^= 1;
        assert_eq!(verify_canary(&other, &scope("s1"), &text), Ok(false));
    }

    #[test]
    fn forged_or_missing_markers_fail_closed() {
        let key = key();
        let forged = format!("{MARKER_PREFIX}{}{MARKER_SUFFIX}", "00".repeat(32));
        assert_eq!(verify_canary(&key, &scope("s1"), &forged), Ok(false));
        assert_eq!(
            verify_canary(&key, &scope("s1"), "no marker here"),
            Ok(false)
        );
        let truncated = format!("{MARKER_PREFIX}abcd");
        assert_eq!(verify_canary(&key, &scope("s1"), &truncated), Ok(false));
    }

    #[test]
    fn decode_hex_requires_the_exact_tag_width() {
        // The width guard must reject every length but 64 before any slicing:
        // a wrong-width tag is a malformed marker, never a partial match.
        for text in [
            String::new(),
            "abcd".to_owned(),
            "ab".repeat(31),
            "ab".repeat(33),
        ] {
            assert_eq!(decode_hex(&text), None, "{text}");
        }
    }

    #[test]
    fn wrong_width_marker_payload_fails_closed() {
        // A marker whose payload is not the exact tag width must be rejected
        // cleanly, not sliced into a different tag.
        let key = key();
        for width in [31usize, 33] {
            let marker = format!("{MARKER_PREFIX}{}{MARKER_SUFFIX}", "ab".repeat(width));
            assert_eq!(verify_canary(&key, &scope("s1"), &marker), Ok(false));
        }
    }
}
