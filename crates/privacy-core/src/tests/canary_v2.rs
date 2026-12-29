//! Tests for the segmented (v2) canary markers.

use crate::canary::{CanaryError, MAX_SEGMENTS, MIN_KEY_BYTES, canary_marker, canary_token};
use crate::canary_v2::{
    SegmentedVerification, canary_marker_v2, canary_token_v2, verify_canary_v2,
};
use do_context_shield_plugin_api::ScopeId;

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
    let base = canary_token_v2(&key, &scope("s1"), "req-1", 0, 3).unwrap_or_else(|e| panic!("{e}"));
    assert_ne!(
        base,
        canary_token_v2(&key, &scope("s1"), "req-2", 0, 3).unwrap_or_else(|e| panic!("{e}"))
    );
    assert_ne!(
        base,
        canary_token_v2(&key, &scope("s1"), "req-1", 1, 3).unwrap_or_else(|e| panic!("{e}"))
    );
    assert_ne!(
        base,
        canary_token_v2(&key, &scope("s1"), "req-1", 0, 5).unwrap_or_else(|e| panic!("{e}"))
    );
    assert_ne!(
        base,
        canary_token_v2(&key, &scope("s2"), "req-1", 0, 3).unwrap_or_else(|e| panic!("{e}"))
    );
}

#[test]
fn v2_rejects_invalid_parameters() {
    let key = key();
    assert_eq!(
        canary_token_v2(&key, &scope("s1"), "", 0, 3),
        Err(CanaryError::InvalidRequestId)
    );
    assert_eq!(
        canary_token_v2(&key, &scope("s1"), "req-1", 0, 0),
        Err(CanaryError::InvalidSegmentCount)
    );
    assert_eq!(
        canary_token_v2(&key, &scope("s1"), "req-1", 3, 3),
        Err(CanaryError::SegmentIndexOutOfRange { index: 3, total: 3 })
    );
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
    assert_eq!(
        verify_canary_v2(&key, &scope("s1"), "req-2", &text),
        Ok(SegmentedVerification::WrongRequest { index: 0 })
    );
}

#[test]
fn v2_legacy_only_is_not_valid_for_v2() {
    let key = key();
    let v1_marker = match canary_marker(&key, &scope("s1")) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    let text = format!("safe body\n{v1_marker}\n");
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
    let text = "<!-- do-context-shield-canary-v2: req-1:0:2:zzzz -->";
    assert_eq!(
        verify_canary_v2(&key, &scope("s1"), "req-1", text),
        Ok(SegmentedVerification::Malformed)
    );
    let text = "<!-- do-context-shield-canary-v2: req-1:0 -->";
    assert_eq!(
        verify_canary_v2(&key, &scope("s1"), "req-1", text),
        Ok(SegmentedVerification::Malformed)
    );
    let text = "<!-- do-context-shield-canary-v2: req-1:5:2:AB -->";
    assert_eq!(
        verify_canary_v2(&key, &scope("s1"), "req-1", text),
        Ok(SegmentedVerification::Malformed)
    );
}

#[test]
fn v2_wrong_total_fails() {
    let key = key();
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
    let text = format!(
        "{}\n{}\n{}\n{}\n",
        marker_v2(&key, "s1", "req-A", 0, 2),
        marker_v2(&key, "s1", "req-B", 0, 2),
        marker_v2(&key, "s1", "req-A", 1, 2),
        marker_v2(&key, "s1", "req-B", 1, 2),
    );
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

#[test]
fn v2_token_differs_from_v1_token() {
    let key = key();
    let v1 = canary_token(&key, &scope("s1")).unwrap_or_else(|e| panic!("{e}"));
    let v2 = canary_token_v2(&key, &scope("s1"), "req-1", 0, 1).unwrap_or_else(|e| panic!("{e}"));
    assert_ne!(v1, v2, "v1 and v2 use different domain separators");
}
