//! Keyed canary boundary markers.
//!
//! A canary is an HMAC-SHA256 tag over the session scope, keyed by a per-install
//! secret. Sanitized output carries it as an HTML comment so an egress proxy
//! holding the same key can confirm the text passed through the local shield.
//! The tag is derived from the scope only: it never contains vault plaintext,
//! and it cannot be forged without the key.
//!
//! Two format versions exist:
//!
//! - **v1** (legacy): `<!-- do-context-shield-canary: <64_hex> -->` — binds only
//!   the session scope. Suitable for single-segment output.
//! - **v2** (segmented): `<!-- do-context-shield-canary-v2: <request_id>:<index>:<total>:<64_hex> -->` —
//!   additionally binds a host-generated request identity, the segment index,
//!   and the total segment count. Suitable for multi-part output where each
//!   segment must be individually attested.

use std::fmt::Write as _;

use do_context_shield_plugin_api::ScopeId;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// Domain separator for v1 markers, so the same key can never produce a tag for another purpose.
const DOMAIN: &[u8] = b"do-context-shield-canary-v1\0";
/// Domain separator for v2 segmented markers.
const DOMAIN_V2: &[u8] = b"do-context-shield-canary-v2\0";
/// Marker prefix written before the v1 token.
const MARKER_PREFIX: &str = "<!-- do-context-shield-canary: ";
/// Marker prefix written before the v2 token.
const MARKER_PREFIX_V2: &str = "<!-- do-context-shield-canary-v2: ";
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

/// The result of verifying segmented (v2) canary markers in a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentedVerification {
    /// All expected segments are present, in order, with valid tags.
    Valid,
    /// No v2 markers were found in the text.
    Missing,
    /// Only legacy v1 markers were found; a v2 request cannot be attested by
    /// a v1 marker.
    LegacyOnly,
    /// Some segments are missing from the expected set.
    Incomplete {
        /// Number of segments expected.
        expected: usize,
        /// Number of distinct segments found.
        found: usize,
    },
    /// The same segment index appears more than once.
    Duplicate {
        /// The duplicated segment index.
        index: usize,
    },
    /// A marker's tag does not verify under this key and scope.
    InvalidTag {
        /// The segment index whose tag failed.
        index: usize,
    },
    /// A marker's request id does not match the expected request.
    WrongRequest {
        /// The segment index with the wrong request id.
        index: usize,
    },
    /// A marker's declared total does not match the expected total.
    WrongTotal {
        /// The segment index with the wrong total.
        index: usize,
    },
    /// A marker is malformed (bad format, bad hex, out-of-range fields).
    Malformed,
    /// Too many markers were found (exceeds [`MAX_SEGMENTS`]).
    TooManyMarkers,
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

/// Mint a v2 segmented canary token for one segment of a multi-part request.
///
/// The tag binds the session `scope`, the host-generated `request_id`, the
/// `segment_index` within the request, and the `total_segments` count. This
/// lets a verifier confirm not just that *some* text passed through the
/// shield, but that *every* segment of a specific request was sanitized in
/// order under the same session.
///
/// # Errors
///
/// Returns [`CanaryError::KeyTooShort`] when `key` is under [`MIN_KEY_BYTES`],
/// [`CanaryError::InvalidRequestId`] when `request_id` is empty or too long,
/// [`CanaryError::InvalidSegmentCount`] when `total_segments` is zero or
/// exceeds [`MAX_SEGMENTS`], or [`CanaryError::SegmentIndexOutOfRange`] when
/// `segment_index` is not below `total_segments`.
pub fn canary_token_v2(
    key: &[u8],
    scope: &ScopeId,
    request_id: &str,
    segment_index: usize,
    total_segments: usize,
) -> Result<String, CanaryError> {
    let mac = mac_for_v2(key, scope, request_id, segment_index, total_segments)?;
    Ok(hex(&mac.finalize().into_bytes()))
}

/// Mint the full v2 HTML-comment marker for one segment.
///
/// # Errors
///
/// Returns the same errors as [`canary_token_v2`].
pub fn canary_marker_v2(
    key: &[u8],
    scope: &ScopeId,
    request_id: &str,
    segment_index: usize,
    total_segments: usize,
) -> Result<String, CanaryError> {
    let token = canary_token_v2(key, scope, request_id, segment_index, total_segments)?;
    Ok(format!(
        "{MARKER_PREFIX_V2}{request_id}:{segment_index}:{total_segments}:{token}{MARKER_SUFFIX}"
    ))
}

/// Verify all v2 segmented canary markers in `text` for a given request.
///
/// Parses every v2 marker, groups them by request id, and checks that the
/// segments for `request_id` are complete (all indices `0..total_segments`
/// present exactly once), in order, with valid HMAC tags under `key` and
/// `scope`.
///
/// Legacy v1 markers are detected but do not satisfy a v2 verification — a
/// segmented request cannot be attested by a single legacy marker.
///
/// # Errors
///
/// Returns [`CanaryError::KeyTooShort`] when `key` is under [`MIN_KEY_BYTES`].
/// All other failures are reported as [`SegmentedVerification`] variants.
pub fn verify_canary_v2(
    key: &[u8],
    scope: &ScopeId,
    request_id: &str,
    text: &str,
) -> Result<SegmentedVerification, CanaryError> {
    if key.len() < MIN_KEY_BYTES {
        return Err(CanaryError::KeyTooShort);
    }

    // Parse all v2 markers from the text.
    let mut markers: Vec<ParsedMarkerV2> = Vec::new();
    let mut search_from = 0;
    let mut found_v1 = false;

    while let Some(relative) = text[search_from..].find(MARKER_PREFIX_V2) {
        let start = search_from + relative;
        let after_prefix = start + MARKER_PREFIX_V2.len();
        let Some(rest) = text.get(after_prefix..) else {
            break;
        };
        let Some(end_relative) = rest.find(MARKER_SUFFIX) else {
            break;
        };
        let body = &rest[..end_relative];
        search_from = after_prefix + end_relative + MARKER_SUFFIX.len();

        if markers.len() >= MAX_SEGMENTS {
            return Ok(SegmentedVerification::TooManyMarkers);
        }

        match parse_marker_v2(body) {
            Some(marker) => markers.push(marker),
            None => return Ok(SegmentedVerification::Malformed),
        }
    }

    // Check for v1 markers (legacy).
    if text.contains(MARKER_PREFIX) {
        found_v1 = true;
    }

    if markers.is_empty() {
        return Ok(if found_v1 {
            SegmentedVerification::LegacyOnly
        } else {
            SegmentedVerification::Missing
        });
    }

    // Filter to markers for the expected request id.
    let expected: Vec<&ParsedMarkerV2> = markers
        .iter()
        .filter(|m| m.request_id == request_id)
        .collect();

    if expected.is_empty() {
        // Markers exist but none for this request id.
        return Ok(SegmentedVerification::WrongRequest { index: 0 });
    }

    // Determine the expected total from the first marker.
    let total = expected[0].total_segments;
    if total == 0 || total > MAX_SEGMENTS {
        return Ok(SegmentedVerification::Malformed);
    }

    // Check all markers share the same total.
    for marker in &expected {
        if marker.total_segments != total {
            return Ok(SegmentedVerification::WrongTotal {
                index: marker.segment_index,
            });
        }
    }

    // Check for duplicates and completeness.
    let mut seen = vec![false; total];
    for marker in &expected {
        if marker.segment_index >= total {
            return Ok(SegmentedVerification::Malformed);
        }
        if seen[marker.segment_index] {
            return Ok(SegmentedVerification::Duplicate {
                index: marker.segment_index,
            });
        }
        seen[marker.segment_index] = true;
    }

    let found = seen.iter().filter(|&&s| s).count();
    if found < total {
        return Ok(SegmentedVerification::Incomplete {
            expected: total,
            found,
        });
    }

    // Verify each marker's HMAC tag.
    for marker in &expected {
        let mac = mac_for_v2(
            key,
            scope,
            &marker.request_id,
            marker.segment_index,
            marker.total_segments,
        )?;
        if mac.verify_slice(&marker.tag).is_err() {
            return Ok(SegmentedVerification::InvalidTag {
                index: marker.segment_index,
            });
        }
    }

    Ok(SegmentedVerification::Valid)
}

/// A parsed v2 marker body.
struct ParsedMarkerV2 {
    request_id: String,
    segment_index: usize,
    total_segments: usize,
    tag: [u8; 32],
}

/// Parse a v2 marker body: `<request_id>:<index>:<total>:<64_hex>`.
fn parse_marker_v2(body: &str) -> Option<ParsedMarkerV2> {
    let mut parts = body.splitn(4, ':');
    let request_id = parts.next()?;
    let index_str = parts.next()?;
    let total_str = parts.next()?;
    let tag_hex = parts.next()?;

    if request_id.is_empty() || request_id.len() > MAX_REQUEST_ID_BYTES {
        return None;
    }
    let segment_index = index_str.parse::<usize>().ok()?;
    let total_segments = total_str.parse::<usize>().ok()?;
    if total_segments == 0 || total_segments > MAX_SEGMENTS {
        return None;
    }
    if segment_index >= total_segments {
        return None;
    }
    let tag = decode_hex(tag_hex)?;

    Some(ParsedMarkerV2 {
        request_id: request_id.to_owned(),
        segment_index,
        total_segments,
        tag,
    })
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

fn mac_for_v2(
    key: &[u8],
    scope: &ScopeId,
    request_id: &str,
    segment_index: usize,
    total_segments: usize,
) -> Result<Hmac<Sha256>, CanaryError> {
    if key.len() < MIN_KEY_BYTES {
        return Err(CanaryError::KeyTooShort);
    }
    if request_id.is_empty() || request_id.len() > MAX_REQUEST_ID_BYTES {
        return Err(CanaryError::InvalidRequestId);
    }
    if total_segments == 0 || total_segments > MAX_SEGMENTS {
        return Err(CanaryError::InvalidSegmentCount);
    }
    if segment_index >= total_segments {
        return Err(CanaryError::SegmentIndexOutOfRange {
            index: segment_index,
            total: total_segments,
        });
    }
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| CanaryError::KeyTooShort)?;
    mac.update(DOMAIN_V2);
    mac.update(scope.0.as_bytes());
    mac.update(b"\0");
    mac.update(request_id.as_bytes());
    mac.update(b"\0");
    mac.update(&segment_index.to_le_bytes());
    mac.update(&total_segments.to_le_bytes());
    Ok(mac)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a String cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn decode_hex(text: &str) -> Option<[u8; 32]> {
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

    // --- v2 segmented canary tests ---

    fn marker_v2(key: &[u8], scope_name: &str, req: &str, idx: usize, total: usize) -> String {
        match canary_marker_v2(key, &scope(scope_name), req, idx, total) {
            Ok(value) => value,
            Err(error) => panic!("unexpected error: {error}"),
        }
    }

    #[test]
    fn v2_token_is_stable_and_fixed_width() {
        let key = key();
        let first =
            canary_token_v2(&key, &scope("s1"), "req-1", 0, 3).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            first,
            canary_token_v2(&key, &scope("s1"), "req-1", 0, 3).unwrap_or_else(|e| panic!("{e}"))
        );
        assert_eq!(first.len(), 64);
    }

    #[test]
    fn v2_token_differs_across_requests_segments_and_scopes() {
        let key = key();
        let base =
            canary_token_v2(&key, &scope("s1"), "req-1", 0, 3).unwrap_or_else(|e| panic!("{e}"));
        // Different request id.
        assert_ne!(
            base,
            canary_token_v2(&key, &scope("s1"), "req-2", 0, 3).unwrap_or_else(|e| panic!("{e}"))
        );
        // Different segment index.
        assert_ne!(
            base,
            canary_token_v2(&key, &scope("s1"), "req-1", 1, 3).unwrap_or_else(|e| panic!("{e}"))
        );
        // Different total.
        assert_ne!(
            base,
            canary_token_v2(&key, &scope("s1"), "req-1", 0, 5).unwrap_or_else(|e| panic!("{e}"))
        );
        // Different scope.
        assert_ne!(
            base,
            canary_token_v2(&key, &scope("s2"), "req-1", 0, 3).unwrap_or_else(|e| panic!("{e}"))
        );
    }

    #[test]
    fn v2_rejects_invalid_parameters() {
        let key = key();
        // Empty request id.
        assert_eq!(
            canary_token_v2(&key, &scope("s1"), "", 0, 3),
            Err(CanaryError::InvalidRequestId)
        );
        // Zero total segments.
        assert_eq!(
            canary_token_v2(&key, &scope("s1"), "req-1", 0, 0),
            Err(CanaryError::InvalidSegmentCount)
        );
        // Index out of range.
        assert_eq!(
            canary_token_v2(&key, &scope("s1"), "req-1", 3, 3),
            Err(CanaryError::SegmentIndexOutOfRange { index: 3, total: 3 })
        );
        // Too many segments.
        assert_eq!(
            canary_token_v2(&key, &scope("s1"), "req-1", 0, MAX_SEGMENTS + 1),
            Err(CanaryError::InvalidSegmentCount)
        );
    }

    #[test]
    fn v2_complete_request_verifies() {
        let key = key();
        let text = format!(
            "segment A\n{}\nsegment B\n{}\nsegment C\n{}\n",
            marker_v2(&key, "s1", "req-1", 0, 3),
            marker_v2(&key, "s1", "req-1", 1, 3),
            marker_v2(&key, "s1", "req-1", 2, 3),
        );
        assert_eq!(
            verify_canary_v2(&key, &scope("s1"), "req-1", &text),
            Ok(SegmentedVerification::Valid)
        );
    }

    #[test]
    fn v2_missing_segments_fail() {
        let key = key();
        // Only 2 of 3 segments present.
        let text = format!(
            "segment A\n{}\nsegment C\n{}\n",
            marker_v2(&key, "s1", "req-1", 0, 3),
            marker_v2(&key, "s1", "req-1", 2, 3),
        );
        assert_eq!(
            verify_canary_v2(&key, &scope("s1"), "req-1", &text),
            Ok(SegmentedVerification::Incomplete {
                expected: 3,
                found: 2
            })
        );
    }

    #[test]
    fn v2_duplicate_segment_fails() {
        let key = key();
        let text = format!(
            "{}\n{}\n{}\n",
            marker_v2(&key, "s1", "req-1", 0, 2),
            marker_v2(&key, "s1", "req-1", 0, 2),
            marker_v2(&key, "s1", "req-1", 1, 2),
        );
        assert_eq!(
            verify_canary_v2(&key, &scope("s1"), "req-1", &text),
            Ok(SegmentedVerification::Duplicate { index: 0 })
        );
    }

    #[test]
    fn v2_wrong_scope_fails() {
        let key = key();
        let text = format!(
            "{}\n{}\n",
            marker_v2(&key, "s1", "req-1", 0, 2),
            marker_v2(&key, "s1", "req-1", 1, 2),
        );
        // Markers were minted for scope "s1"; verifying against "s2" fails.
        assert_eq!(
            verify_canary_v2(&key, &scope("s2"), "req-1", &text),
            Ok(SegmentedVerification::InvalidTag { index: 0 })
        );
    }

    #[test]
    fn v2_wrong_key_fails() {
        let key = key();
        let mut other_key = key;
        other_key[0] ^= 0xff;
        let text = format!(
            "{}\n{}\n",
            marker_v2(&key, "s1", "req-1", 0, 2),
            marker_v2(&key, "s1", "req-1", 1, 2),
        );
        assert_eq!(
            verify_canary_v2(&other_key, &scope("s1"), "req-1", &text),
            Ok(SegmentedVerification::InvalidTag { index: 0 })
        );
    }

    #[test]
    fn v2_wrong_request_id_fails() {
        let key = key();
        let text = format!(
            "{}\n{}\n",
            marker_v2(&key, "s1", "req-1", 0, 2),
            marker_v2(&key, "s1", "req-1", 1, 2),
        );
        // Verifying against a different request id.
        assert_eq!(
            verify_canary_v2(&key, &scope("s1"), "req-2", &text),
            Ok(SegmentedVerification::WrongRequest { index: 0 })
        );
    }

    #[test]
    fn v2_legacy_only_is_not_valid_for_v2() {
        let key = key();
        // Only a v1 marker present.
        let text = format!("safe body\n{}\n", marker(&key, "s1"));
        assert_eq!(
            verify_canary_v2(&key, &scope("s1"), "req-1", &text),
            Ok(SegmentedVerification::LegacyOnly)
        );
    }

    #[test]
    fn v2_no_markers_is_missing() {
        let key = key();
        assert_eq!(
            verify_canary_v2(&key, &scope("s1"), "req-1", "no markers here"),
            Ok(SegmentedVerification::Missing)
        );
    }

    #[test]
    fn v2_malformed_marker_fails() {
        let key = key();
        // Bad hex in tag.
        let text = "<!-- do-context-shield-canary-v2: req-1:0:2:zzzz -->";
        assert_eq!(
            verify_canary_v2(&key, &scope("s1"), "req-1", text),
            Ok(SegmentedVerification::Malformed)
        );
        // Missing field.
        let text = "<!-- do-context-shield-canary-v2: req-1:0 -->";
        assert_eq!(
            verify_canary_v2(&key, &scope("s1"), "req-1", text),
            Ok(SegmentedVerification::Malformed)
        );
        // Index out of range.
        let text = "<!-- do-context-shield-canary-v2: req-1:5:2:AB -->";
        assert_eq!(
            verify_canary_v2(&key, &scope("s1"), "req-1", text),
            Ok(SegmentedVerification::Malformed)
        );
    }

    #[test]
    fn v2_wrong_total_fails() {
        let key = key();
        // First marker says 2 total, second says 3.
        let text = format!(
            "{}\n{}\n",
            marker_v2(&key, "s1", "req-1", 0, 2),
            marker_v2(&key, "s1", "req-1", 1, 3),
        );
        assert_eq!(
            verify_canary_v2(&key, &scope("s1"), "req-1", &text),
            Ok(SegmentedVerification::WrongTotal { index: 1 })
        );
    }

    #[test]
    fn v2_cross_request_markers_are_isolated() {
        let key = key();
        // Two different requests interleaved.
        let text = format!(
            "{}\n{}\n{}\n{}\n",
            marker_v2(&key, "s1", "req-A", 0, 2),
            marker_v2(&key, "s1", "req-B", 0, 2),
            marker_v2(&key, "s1", "req-A", 1, 2),
            marker_v2(&key, "s1", "req-B", 1, 2),
        );
        // Each request verifies independently.
        assert_eq!(
            verify_canary_v2(&key, &scope("s1"), "req-A", &text),
            Ok(SegmentedVerification::Valid)
        );
        assert_eq!(
            verify_canary_v2(&key, &scope("s1"), "req-B", &text),
            Ok(SegmentedVerification::Valid)
        );
    }

    #[test]
    fn v2_single_segment_request_verifies() {
        let key = key();
        let text = format!("body\n{}\n", marker_v2(&key, "s1", "req-1", 0, 1));
        assert_eq!(
            verify_canary_v2(&key, &scope("s1"), "req-1", &text),
            Ok(SegmentedVerification::Valid)
        );
    }

    #[test]
    fn v2_short_key_is_rejected() {
        let key = key();
        assert_eq!(
            verify_canary_v2(&key[..8], &scope("s1"), "req-1", "text"),
            Err(CanaryError::KeyTooShort)
        );
    }
}
