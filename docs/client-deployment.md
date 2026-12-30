# Client deployment: canary verification

This document describes how clients deploy and verify do-context-shield
canary markers for multi-part (segmented) outbound requests.

## Overview

The canary system has three versions:

| Version | Module | Use case |
|---------|--------|----------|
| V1 | `canary` | Legacy single-segment CLI/MCP output |
| V2 scan | `canary_v2` | Multi-segment detection from arbitrary text |
| V2 bound | `canary_v2_bound` | Multi-segment with content tampering detection |

All versions share the same per-install HMAC key (minimum 32 bytes). Domain
separation prevents cross-version tag reuse.

## V1: legacy single-segment

The CLI `sanitize --canary-key-file <path>` appends a v1 marker to sanitized
output. A verifier holding the same key calls:

```rust
use do_context_shield_core::canary::verify_canary;

let ok = verify_canary(key, &scope, &text)?;
```

V1 verification scans for the first marker and returns a boolean. It does
not detect reordering, duplication, or content tampering. Use v2 for
multi-part requests.

## V2 scan-based: multi-segment detection

Use `verify_canary_v2` when the verifier receives arbitrary joined text and
needs to detect which segments were sanitized:

```rust
use do_context_shield_core::canary_v2::{verify_canary_v2, SegmentedVerification};

match verify_canary_v2(key, &scope, "request-42", &text)? {
    SegmentedVerification::Valid => { /* all segments present, in order */ }
    SegmentedVerification::Incomplete { expected, found } => { /* gaps */ }
    SegmentedVerification::OutOfOrder { index, position } => { /* reordered */ }
    SegmentedVerification::Duplicate { index } => { /* duplicated */ }
    SegmentedVerification::InvalidTag { index } => { /* wrong scope/key */ }
    SegmentedVerification::WrongRequest { index } => { /* wrong request */ }
    SegmentedVerification::WrongTotal { index } => { /* inconsistent total */ }
    SegmentedVerification::LegacyOnly => { /* only v1 markers found */ }
    SegmentedVerification::Missing => { /* no markers */ }
    SegmentedVerification::Malformed => { /* bad format */ }
    SegmentedVerification::TooManyMarkers => { /* exceeds 512 */ }
    SegmentedVerification::ContentMismatch { index } => { /* bound only */ }
    SegmentedVerification::ContentTooLarge { index } => { /* bound only */ }
}
```

The scan-based verifier:
- Parses all v2 markers from the text (up to `MAX_SEGMENTS` = 512).
- Groups markers by request id and filters to the expected request.
- Checks completeness (all indices `0..total` present exactly once).
- Checks ascending order (reordering fails, not sorted).
- Verifies each HMAC tag under the given key and scope.

**Limitation**: the scan-based verifier cannot bind markers to content. An
attacker who can forge or replay markers (e.g., has the key) can craft
valid-looking output. Use the content-bound mode for tamper detection.

## V2 content-bound: partition-based verification

Use `verify_segments_v2_bound` when the client retains the exact segment
partitions and needs content tampering detection:

### Minting (sanitizer side)

```rust
use do_context_shield_core::canary_v2_bound::canary_marker_v2_bound;

// For each segment:
// 1. Sanitize the segment text.
// 2. Mint a content-bound marker over the EXACT text that will remain
//    after the marker is stripped (including any separator like "\n").
// 3. Append the marker to form the final segment.
let sanitized = pipeline.sanitize(&scope, raw_segment, &context)?;
let minted_content = format!("{}\n", sanitized.text);
let marker = canary_marker_v2_bound(key, &scope, "request-42", 0, 3, &minted_content)?;
let final_segment = format!("{}{}", minted_content, marker);
```

**Important**: the marker is minted over the exact text that remains after
the verifier strips the marker. If you append the marker with a newline
separator (`body\n<marker>`), mint over `body\n` (not `body`). The verifier
strips the marker and hashes the remainder, which must byte-for-byte match
what was minted.

### Verification (verifier side)

```rust
use do_context_shield_core::canary_v2::Segment;
use do_context_shield_core::canary_v2_bound::verify_segments_v2_bound;

let segments = vec![
    Segment { index: 0, content: &segment_0_text },
    Segment { index: 1, content: &segment_1_text },
    Segment { index: 2, content: &segment_2_text },
];

match verify_segments_v2_bound(key, &scope, "request-42", &segments)? {
    SegmentedVerification::Valid => { /* all segments verified */ }
    other => { /* fail closed */ }
}
```

The content-bound verifier:
- Requires segments in ascending index order (0, 1, 2, ...).
- Locates each segment's marker, strips it, and verifies the HMAC against
  the remaining text's SHA-256 hash.
- Detects content tampering: modifying any byte of a segment invalidates
  its tag.

**Requirement**: the caller must retain the exact segment partitions. The
verifier does not guess segment boundaries from joined output.

## Bounds and limits

| Limit | Constant | Value |
|-------|----------|-------|
| Max segments per request | `MAX_SEGMENTS` | 512 |
| Max request id bytes | `MAX_REQUEST_ID_BYTES` | 64 |
| Max segment content bytes (bound) | `MAX_SEGMENT_CONTENT_BYTES` | 1 MiB |
| Min key bytes | `MIN_KEY_BYTES` | 32 |

All limits are enforced during parsing and verification. Exceeding any limit
returns a typed error — never a silent truncation or skip.

## OpenCode egress adapter

The OpenCode egress adapter (`adapters/opencode-egress`) sanitizes multi-part
context (system prompts, messages, tool results) through the MCP
`sanitize`/`sanitize_batch` tools. As of this writing, the adapter **does
not** integrate v2 canary markers. See
`docs/decisions/2026-12-30-opencode-egress-canary-v2.md` for the decision
record and rationale.

The adapter cannot claim a security state verified by detecting an unkeyed
constant or any existing marker. It must either opt into exact segment
verification (future work) or explicitly decline with its design reason.

## Migration from v1

Existing v1 markers and stored material keep their documented behavior.
Legacy matching cannot be silently applied as proof for a new segmented
request:

- V1 markers are detected by v2 verifiers but return `LegacyOnly`.
- A segmented request does not pass because one v1 marker appears in it.
- New integrations should use v2 (scan or bound) for multi-part requests.
