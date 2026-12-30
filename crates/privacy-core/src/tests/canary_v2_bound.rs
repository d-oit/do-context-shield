//! Tests for content-bound (v2) canary markers and order verification.

use crate::canary::{CanaryError, MAX_SEGMENTS, MIN_KEY_BYTES, canary_marker};
use crate::canary_v2::{
    MAX_SEGMENT_CONTENT_BYTES, Segment, SegmentedVerification, canary_marker_v2, canary_token_v2,
    verify_canary_v2,
};
use crate::canary_v2_bound::{
    canary_marker_v2_bound, canary_token_v2_bound, verify_segments_v2_bound,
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

/// Build a content-bound segment: mint the marker over `body\n` (the exact
/// text that remains after the marker is stripped), then append the marker.
/// Returns the full segment text (`body\n` + marker).
fn bound_segment(
    key: &[u8],
    scope_name: &str,
    req: &str,
    idx: usize,
    total: usize,
    body: &str,
) -> String {
    let to_mint = format!("{body}\n");
    let marker = match canary_marker_v2_bound(key, &scope(scope_name), req, idx, total, &to_mint) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    format!("{body}\n{marker}")
}

// --- Order verification tests (scan-based) ---

#[test]
fn v2_reordered_markers_fail_out_of_order() {
    let key = key();
    // Markers appear as 0, 2, 1 — reordered. Must not be accepted by sorting.
    let text = format!(
        "{}\n{}\n{}\n",
        marker_v2(&key, "s1", "req-1", 0, 3),
        marker_v2(&key, "s1", "req-1", 2, 3),
        marker_v2(&key, "s1", "req-1", 1, 3),
    );
    let result = verify_canary_v2(&key, &scope("s1"), "req-1", &text);
    assert!(
        matches!(result, Ok(SegmentedVerification::OutOfOrder { .. })),
        "reordered markers must fail with OutOfOrder, got {result:?}"
    );
}

#[test]
fn v2_reversed_markers_fail_out_of_order() {
    let key = key();
    let text = format!(
        "{}\n{}\n{}\n",
        marker_v2(&key, "s1", "req-1", 2, 3),
        marker_v2(&key, "s1", "req-1", 1, 3),
        marker_v2(&key, "s1", "req-1", 0, 3),
    );
    let result = verify_canary_v2(&key, &scope("s1"), "req-1", &text);
    assert!(
        matches!(result, Ok(SegmentedVerification::OutOfOrder { .. })),
        "reversed markers must fail with OutOfOrder, got {result:?}"
    );
}

#[test]
fn v2_cross_scope_marker_amid_incorrectly_scoped_segments() {
    let key = key();
    // Segment 0 has a valid marker for scope "s1", but segment 1 has a marker
    // minted for scope "s2" (wrong scope). Verification under "s1" must fail.
    let text = format!(
        "{}\n{}\n",
        marker_v2(&key, "s1", "req-1", 0, 2),
        marker_v2(&key, "s2", "req-1", 1, 2),
    );
    assert_eq!(
        verify_canary_v2(&key, &scope("s1"), "req-1", &text),
        Ok(SegmentedVerification::InvalidTag { index: 1 })
    );
}

#[test]
fn v2_valid_marker_from_another_scope_does_not_rescue() {
    let key = key();
    // A valid marker from scope "s2" appears amid segments that should all be
    // under "s1". The verifier for "s1" must not accept the "s2" marker.
    let text = format!(
        "{}\n{}\n{}\n",
        marker_v2(&key, "s1", "req-1", 0, 3),
        marker_v2(&key, "s2", "req-1", 1, 3),
        marker_v2(&key, "s1", "req-1", 2, 3),
    );
    assert_eq!(
        verify_canary_v2(&key, &scope("s1"), "req-1", &text),
        Ok(SegmentedVerification::InvalidTag { index: 1 })
    );
}

// --- Content-bound marker tests ---

#[test]
fn v2_bound_token_is_stable_and_fixed_width() {
    let key = key();
    let first = canary_token_v2_bound(&key, &scope("s1"), "req-1", 0, 3, "hello")
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        first,
        canary_token_v2_bound(&key, &scope("s1"), "req-1", 0, 3, "hello")
            .unwrap_or_else(|e| panic!("{e}"))
    );
    assert_eq!(first.len(), 64);
}

#[test]
fn v2_bound_token_differs_across_content() {
    let key = key();
    let a = canary_token_v2_bound(&key, &scope("s1"), "req-1", 0, 3, "content A")
        .unwrap_or_else(|e| panic!("{e}"));
    let b = canary_token_v2_bound(&key, &scope("s1"), "req-1", 0, 3, "content B")
        .unwrap_or_else(|e| panic!("{e}"));
    assert_ne!(a, b, "different content must produce different tags");
}

#[test]
fn v2_bound_token_differs_from_unbound() {
    let key = key();
    let bound = canary_token_v2_bound(&key, &scope("s1"), "req-1", 0, 3, "hello")
        .unwrap_or_else(|e| panic!("{e}"));
    let unbound = canary_token_v2(&key, &scope("s1"), "req-1", 0, 3)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_ne!(bound, unbound, "bound and unbound use different domains");
}

#[test]
fn v2_bound_complete_request_verifies() {
    let key = key();
    let seg0 = bound_segment(&key, "s1", "req-1", 0, 3, "segment A body");
    let seg1 = bound_segment(&key, "s1", "req-1", 1, 3, "segment B body");
    let seg2 = bound_segment(&key, "s1", "req-1", 2, 3, "segment C body");

    let segments = vec![
        Segment {
            index: 0,
            content: &seg0,
        },
        Segment {
            index: 1,
            content: &seg1,
        },
        Segment {
            index: 2,
            content: &seg2,
        },
    ];
    assert_eq!(
        verify_segments_v2_bound(&key, &scope("s1"), "req-1", &segments),
        Ok(SegmentedVerification::Valid)
    );
}

#[test]
fn v2_bound_single_segment_verifies() {
    let key = key();
    let seg = bound_segment(&key, "s1", "req-1", 0, 1, "only segment");
    let segments = vec![Segment {
        index: 0,
        content: &seg,
    }];
    assert_eq!(
        verify_segments_v2_bound(&key, &scope("s1"), "req-1", &segments),
        Ok(SegmentedVerification::Valid)
    );
}

#[test]
fn v2_bound_content_tampering_fails() {
    let key = key();
    let seg = bound_segment(&key, "s1", "req-1", 0, 1, "sensitive content here");
    // Tamper with the body text after the marker was minted.
    let tampered = seg.replace("sensitive", "modified");

    let segments = vec![Segment {
        index: 0,
        content: &tampered,
    }];
    assert_eq!(
        verify_segments_v2_bound(&key, &scope("s1"), "req-1", &segments),
        Ok(SegmentedVerification::ContentMismatch { index: 0 })
    );
}

#[test]
fn v2_bound_wrong_scope_fails() {
    let key = key();
    let seg = bound_segment(&key, "s1", "req-1", 0, 1, "segment body");
    let segments = vec![Segment {
        index: 0,
        content: &seg,
    }];
    assert_eq!(
        verify_segments_v2_bound(&key, &scope("s2"), "req-1", &segments),
        Ok(SegmentedVerification::ContentMismatch { index: 0 })
    );
}

#[test]
fn v2_bound_wrong_key_fails() {
    let key = key();
    let mut other_key = key;
    other_key[0] ^= 0xff;
    let seg = bound_segment(&key, "s1", "req-1", 0, 1, "segment body");
    let segments = vec![Segment {
        index: 0,
        content: &seg,
    }];
    assert_eq!(
        verify_segments_v2_bound(&other_key, &scope("s1"), "req-1", &segments),
        Ok(SegmentedVerification::ContentMismatch { index: 0 })
    );
}

#[test]
fn v2_bound_reordered_segments_fail() {
    let key = key();
    let seg0 = bound_segment(&key, "s1", "req-1", 0, 2, "first segment");
    let seg1 = bound_segment(&key, "s1", "req-1", 1, 2, "second segment");

    // Provide segments out of order.
    let segments = vec![
        Segment {
            index: 1,
            content: &seg1,
        },
        Segment {
            index: 0,
            content: &seg0,
        },
    ];
    assert_eq!(
        verify_segments_v2_bound(&key, &scope("s1"), "req-1", &segments),
        Ok(SegmentedVerification::OutOfOrder {
            index: 1,
            position: 0
        })
    );
}

#[test]
fn v2_bound_empty_segments_list_is_missing() {
    let key = key();
    let segments: Vec<Segment<'_>> = vec![];
    assert_eq!(
        verify_segments_v2_bound(&key, &scope("s1"), "req-1", &segments),
        Ok(SegmentedVerification::Missing)
    );
}

#[test]
fn v2_bound_too_many_segments_fails() {
    let key = key();
    let seg = bound_segment(&key, "s1", "req-1", 0, 1, "x");
    let segments: Vec<Segment<'_>> = (0..MAX_SEGMENTS + 1)
        .map(|index| Segment {
            index,
            content: &seg,
        })
        .collect();
    assert_eq!(
        verify_segments_v2_bound(&key, &scope("s1"), "req-1", &segments),
        Ok(SegmentedVerification::TooManyMarkers)
    );
}

#[test]
fn v2_bound_content_too_large_fails() {
    let key = key();
    let large_content = "x".repeat(MAX_SEGMENT_CONTENT_BYTES + 1);
    let segments = vec![Segment {
        index: 0,
        content: &large_content,
    }];
    assert_eq!(
        verify_segments_v2_bound(&key, &scope("s1"), "req-1", &segments),
        Ok(SegmentedVerification::ContentTooLarge { index: 0 })
    );
}

#[test]
fn v2_bound_short_key_is_rejected() {
    let key = key();
    let segments = vec![Segment {
        index: 0,
        content: "text",
    }];
    assert_eq!(
        verify_segments_v2_bound(&key[..8], &scope("s1"), "req-1", &segments),
        Err(CanaryError::KeyTooShort)
    );
}

#[test]
fn v2_bound_segment_without_marker_is_missing() {
    let key = key();
    let segments = vec![Segment {
        index: 0,
        content: "no marker here",
    }];
    assert_eq!(
        verify_segments_v2_bound(&key, &scope("s1"), "req-1", &segments),
        Ok(SegmentedVerification::Missing)
    );
}

#[test]
fn v2_bound_legacy_marker_does_not_satisfy() {
    let key = key();
    let v1_marker = match canary_marker(&key, &scope("s1")) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    let content = format!("body\n{v1_marker}");
    let segments = vec![Segment {
        index: 0,
        content: &content,
    }];
    // The partition-based verifier looks for v2 markers specifically.
    // A v1 marker is not a v2 marker, so this is Missing.
    assert_eq!(
        verify_segments_v2_bound(&key, &scope("s1"), "req-1", &segments),
        Ok(SegmentedVerification::Missing)
    );
}

#[test]
fn v2_bound_wrong_request_id_fails() {
    let key = key();
    let seg = bound_segment(&key, "s1", "req-1", 0, 1, "segment body");
    let segments = vec![Segment {
        index: 0,
        content: &seg,
    }];
    assert_eq!(
        verify_segments_v2_bound(&key, &scope("s1"), "req-2", &segments),
        Ok(SegmentedVerification::WrongRequest { index: 0 })
    );
}

#[test]
fn v2_bound_wrong_total_fails() {
    let key = key();
    // Mint with total=2 but provide only 1 segment (so verifier expects total=1).
    let marker = match canary_marker_v2_bound(&key, &scope("s1"), "req-1", 0, 2, "body") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    let content = format!("body\n{marker}");
    let segments = vec![Segment {
        index: 0,
        content: &content,
    }];
    assert_eq!(
        verify_segments_v2_bound(&key, &scope("s1"), "req-1", &segments),
        Ok(SegmentedVerification::WrongTotal { index: 0 })
    );
}

#[test]
fn v2_bound_large_segment_count_verifies() {
    let key = key();
    let total = 64;
    let owned: Vec<String> = (0..total)
        .map(|index| {
            bound_segment(
                &key,
                "s1",
                "req-big",
                index,
                total,
                &format!("segment {index} body"),
            )
        })
        .collect();
    let segments: Vec<Segment<'_>> = owned
        .iter()
        .enumerate()
        .map(|(index, content)| Segment { index, content })
        .collect();
    assert_eq!(
        verify_segments_v2_bound(&key, &scope("s1"), "req-big", &segments),
        Ok(SegmentedVerification::Valid)
    );
}

#[test]
fn v2_bound_marker_in_middle_of_content_verifies() {
    let key = key();
    // The marker doesn't have to be at the end; the verifier strips it from
    // wherever it appears and hashes the remainder.
    let body = "segment body";
    let marker = match canary_marker_v2_bound(&key, &scope("s1"), "req-1", 0, 1, body) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    // Insert marker at the beginning instead of the end.
    let content = format!("{marker}\n{body}");
    // The verifier strips the marker, leaving "\nsegment body" — which does
    // NOT match the original "segment body". So this must fail.
    // This test documents that the stripped content must exactly match what
    // was minted. The caller must append (not prepend) the marker, or mint
    // over the exact final text minus the marker.
    let segments = vec![Segment {
        index: 0,
        content: &content,
    }];
    assert_eq!(
        verify_segments_v2_bound(&key, &scope("s1"), "req-1", &segments),
        Ok(SegmentedVerification::ContentMismatch { index: 0 })
    );
}

#[test]
fn v2_scan_detects_duplicate_from_same_request() {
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
fn v2_scan_cross_request_markers_isolated() {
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
