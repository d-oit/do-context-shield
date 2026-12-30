//! Content-bound segmented (v2) canary markers.
//!
//! Extends [`crate::canary_v2`] with content binding: each marker's HMAC
//! additionally covers a SHA-256 hash of the segment's sanitized content, so
//! tampering with any segment's text invalidates its tag.
//!
//! The content-bound marker is minted over the segment text *without* the
//! marker. The caller appends the marker to form the final segment. The
//! verifier locates the marker, strips it, and verifies the HMAC against the
//! remaining text — which must exactly match what was minted.
//!
//! The HMAC input is `DOMAIN_V2_BOUND || scope || request_id ||
//! segment_index || total_segments || SHA256(content)`, domain-separated
//! from both v1 and unbound v2 so the same key safely serves all three.

use do_context_shield_plugin_api::ScopeId;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::canary::{CanaryError, MAX_REQUEST_ID_BYTES, MAX_SEGMENTS, MIN_KEY_BYTES, hex};
use crate::canary_v2::{
    MARKER_PREFIX_V2, MARKER_SUFFIX, MAX_SEGMENT_CONTENT_BYTES, Segment, SegmentedVerification,
    parse_marker_v2,
};

/// Domain separator for content-bound v2 segmented markers.
const DOMAIN_V2_BOUND: &[u8] = b"do-context-shield-canary-v2-bound\0";

/// Mint a content-bound v2 segmented canary token for one segment.
///
/// In addition to the v2 bindings (scope, `request_id`, `segment_index`,
/// `total_segments`), the tag also binds a SHA-256 hash of the segment's
/// sanitized `content`. The `content` passed here must be the segment text
/// *without* the marker — the caller appends the returned marker afterward.
/// Tampering with the content invalidates the tag.
///
/// # Errors
///
/// Returns the same errors as [`crate::canary_v2::canary_token_v2`], plus
/// [`CanaryError::InvalidSegmentCount`] when `content` exceeds
/// [`MAX_SEGMENT_CONTENT_BYTES`].
pub fn canary_token_v2_bound(
    key: &[u8],
    scope: &ScopeId,
    request_id: &str,
    segment_index: usize,
    total_segments: usize,
    content: &str,
) -> Result<String, CanaryError> {
    let mac = mac_for_v2_bound(
        key,
        scope,
        request_id,
        segment_index,
        total_segments,
        content,
    )?;
    Ok(hex(&mac.finalize().into_bytes()))
}

/// Mint the full content-bound v2 HTML-comment marker for one segment.
///
/// The `content` is the segment text without the marker. The caller appends
/// the returned marker to form the final segment.
///
/// # Errors
///
/// Returns the same errors as [`canary_token_v2_bound`].
pub fn canary_marker_v2_bound(
    key: &[u8],
    scope: &ScopeId,
    request_id: &str,
    segment_index: usize,
    total_segments: usize,
    content: &str,
) -> Result<String, CanaryError> {
    let token = canary_token_v2_bound(
        key,
        scope,
        request_id,
        segment_index,
        total_segments,
        content,
    )?;
    Ok(format!(
        "{MARKER_PREFIX_V2}{request_id}:{segment_index}:{total_segments}:{token}{MARKER_SUFFIX}"
    ))
}

/// Verify an ordered list of sanitized segments with content-bound v2 markers.
///
/// The caller provides the exact segment partitions. Each segment's content
/// must consist of the sanitized text with its content-bound v2 marker
/// appended (the marker is minted over the sanitized text alone, then
/// appended). The verifier locates the marker, strips it, and verifies the
/// HMAC tag against the remaining content hash.
///
/// Segments must be provided in ascending index order with no gaps or
/// duplicates. This is the strictest verification mode: it detects missing,
/// duplicated, reordered, inserted, truncated, cross-session, and
/// content-tampered segments. A segmented request cannot pass because one
/// legacy or unrelated-scope marker appears somewhere in the payload.
///
/// # Errors
///
/// Returns [`CanaryError::KeyTooShort`] when `key` is under [`MIN_KEY_BYTES`].
/// All other failures are reported as [`SegmentedVerification`] variants.
pub fn verify_segments_v2_bound(
    key: &[u8],
    scope: &ScopeId,
    request_id: &str,
    segments: &[Segment<'_>],
) -> Result<SegmentedVerification, CanaryError> {
    if key.len() < MIN_KEY_BYTES {
        return Err(CanaryError::KeyTooShort);
    }
    if segments.is_empty() {
        return Ok(SegmentedVerification::Missing);
    }
    if segments.len() > MAX_SEGMENTS {
        return Ok(SegmentedVerification::TooManyMarkers);
    }

    let total = segments.len();

    // Check indices are exactly 0..total in order.
    for (position, segment) in segments.iter().enumerate() {
        if segment.index != position {
            return Ok(SegmentedVerification::OutOfOrder {
                index: segment.index,
                position,
            });
        }
        if segment.content.len() > MAX_SEGMENT_CONTENT_BYTES {
            return Ok(SegmentedVerification::ContentTooLarge {
                index: segment.index,
            });
        }
    }

    // Verify each segment's content-bound marker.
    for segment in segments {
        let verification = verify_single_segment_bound(
            key,
            scope,
            request_id,
            segment.index,
            total,
            segment.content,
        )?;
        if verification != SegmentedVerification::Valid {
            return Ok(verification);
        }
    }

    Ok(SegmentedVerification::Valid)
}

/// Verify a single segment's content-bound marker.
///
/// The `content` is the full segment text including the appended marker. The
/// marker is located, stripped, and the HMAC is verified against the
/// remaining text (the original sanitized content the marker was minted over).
fn verify_single_segment_bound(
    key: &[u8],
    scope: &ScopeId,
    request_id: &str,
    segment_index: usize,
    total_segments: usize,
    content: &str,
) -> Result<SegmentedVerification, CanaryError> {
    let Some(start) = content.find(MARKER_PREFIX_V2) else {
        return Ok(SegmentedVerification::Missing);
    };
    let rest = &content[start + MARKER_PREFIX_V2.len()..];
    let Some(end) = rest.find(MARKER_SUFFIX) else {
        return Ok(SegmentedVerification::Malformed);
    };
    let body = &rest[..end];
    let marker_end = start + MARKER_PREFIX_V2.len() + end + MARKER_SUFFIX.len();

    let Some(marker) = parse_marker_v2(body) else {
        return Ok(SegmentedVerification::Malformed);
    };

    if marker.request_id != request_id {
        return Ok(SegmentedVerification::WrongRequest {
            index: segment_index,
        });
    }
    if marker.segment_index != segment_index {
        return Ok(SegmentedVerification::OutOfOrder {
            index: marker.segment_index,
            position: segment_index,
        });
    }
    if marker.total_segments != total_segments {
        return Ok(SegmentedVerification::WrongTotal {
            index: segment_index,
        });
    }

    // Strip the marker from the content to recover the original text the
    // marker was minted over. The marker occupies `start..marker_end`.
    let stripped = format!("{}{}", &content[..start], &content[marker_end..]);

    let mac = mac_for_v2_bound(
        key,
        scope,
        request_id,
        segment_index,
        total_segments,
        &stripped,
    )?;
    if mac.verify_slice(&marker.tag).is_err() {
        return Ok(SegmentedVerification::ContentMismatch {
            index: segment_index,
        });
    }

    Ok(SegmentedVerification::Valid)
}

fn mac_for_v2_bound(
    key: &[u8],
    scope: &ScopeId,
    request_id: &str,
    segment_index: usize,
    total_segments: usize,
    content: &str,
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
    if content.len() > MAX_SEGMENT_CONTENT_BYTES {
        return Err(CanaryError::InvalidSegmentCount);
    }
    let content_hash = Sha256::digest(content.as_bytes());
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| CanaryError::KeyTooShort)?;
    mac.update(DOMAIN_V2_BOUND);
    mac.update(scope.0.as_bytes());
    mac.update(b"\0");
    mac.update(request_id.as_bytes());
    mac.update(b"\0");
    mac.update(&segment_index.to_le_bytes());
    mac.update(&total_segments.to_le_bytes());
    mac.update(&content_hash);
    Ok(mac)
}
