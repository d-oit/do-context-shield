//! Segmented (v2) canary boundary markers for multi-part output attestation.
//!
//! The v2 format extends the v1 canary (see [`crate::canary`]) by binding each
//! segment of a multi-part request to a host-generated request identity, a
//! segment index, and a total segment count. This lets a verifier confirm that
//! *every* segment of a specific request was sanitized in order under the same
//! session — not just that *some* marker appears somewhere in the payload.
//!
//! Marker format: `<!-- do-context-shield-canary-v2: <request_id>:<index>:<total>:<64_hex> -->`
//!
//! The HMAC input is `DOMAIN_V2 || scope || request_id || segment_index ||
//! total_segments`, domain-separated from v1 so the same key safely serves
//! both versions.

use do_context_shield_plugin_api::ScopeId;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::canary::{
    CanaryError, MAX_REQUEST_ID_BYTES, MAX_SEGMENTS, MIN_KEY_BYTES, decode_hex, hex,
};

/// Domain separator for v2 segmented markers.
const DOMAIN_V2: &[u8] = b"do-context-shield-canary-v2\0";
/// Marker prefix written before the v2 token.
const MARKER_PREFIX_V2: &str = "<!-- do-context-shield-canary-v2: ";
/// Marker suffix written after the token.
const MARKER_SUFFIX: &str = " -->";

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

/// Mint a v2 segmented canary token for one segment of a multi-part request.
///
/// The tag binds the session `scope`, the host-generated `request_id`, the
/// `segment_index` within the request, and the `total_segments` count.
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
/// present exactly once), with valid HMAC tags under `key` and `scope`.
///
/// Legacy v1 markers are detected but do not satisfy a v2 verification.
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

    if text.contains(crate::canary::MARKER_PREFIX) {
        found_v1 = true;
    }

    if markers.is_empty() {
        return Ok(if found_v1 {
            SegmentedVerification::LegacyOnly
        } else {
            SegmentedVerification::Missing
        });
    }

    let expected: Vec<&ParsedMarkerV2> = markers
        .iter()
        .filter(|m| m.request_id == request_id)
        .collect();

    if expected.is_empty() {
        return Ok(SegmentedVerification::WrongRequest { index: 0 });
    }

    let total = expected[0].total_segments;
    if total == 0 || total > MAX_SEGMENTS {
        return Ok(SegmentedVerification::Malformed);
    }

    for marker in &expected {
        if marker.total_segments != total {
            return Ok(SegmentedVerification::WrongTotal {
                index: marker.segment_index,
            });
        }
    }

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
