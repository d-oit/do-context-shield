# Invariants

This document records the invariants that hold for the do-context-shield
canary boundary markers. Each invariant maps to tests in
`crates/privacy-core/src/tests/`.

## Canary scope (v1 and v2)

A canary is a keyed attestation marker, not an enforcement mechanism.

- **INV-CANARY-1**: A canary proves only that the holder of the HMAC key
  processed text under a specific session scope. It does not detect untouched
  PII, does not substitute for the sanitizer, and does not act as a shield
  filter, policy, or egress block on an unavailable client.
- **INV-CANARY-2**: The canary tag is derived from the scope (v1) or
  scope + request id + segment index + total (v2). It never contains vault
  plaintext, raw segment content, session identifiers in logs, or the HMAC
  key. It cannot be forged without the key.
- **INV-CANARY-3**: Verification failures always fail closed. A malformed,
  missing, duplicated, reordered, cross-scope, or content-tampered marker
  returns a typed error — never a silent pass.

## V1 canary (legacy single-segment)

- **INV-CANARY-V1-1**: `verify_canary` returns `true` only when the text
  contains a marker whose HMAC tag verifies under the given key and scope.
  It scans for the first marker and returns a boolean.
- **INV-CANARY-V1-2**: V1 markers remain valid for single-segment CLI/MCP
  behavior. They are detected by v2 verifiers but cannot satisfy a v2
  verification (`SegmentedVerification::LegacyOnly`).

## V2 canary (segmented, scan-based)

- **INV-CANARY-V2-1**: `verify_canary_v2` parses all v2 markers in the text,
  groups them by request id, and checks completeness (all indices
  `0..total` present exactly once) for the expected request id.
- **INV-CANARY-V2-2**: Markers must appear in ascending segment index order.
  Reordering is detected (`SegmentedVerification::OutOfOrder`) and is not
  accepted by sorting markers.
- **INV-CANARY-V2-3**: A valid marker from another scope amid incorrectly
  scoped segments causes failure (`SegmentedVerification::InvalidTag`).
  A single valid marker does not rescue a multi-segment request with
  wrong-scope segments.
- **INV-CANARY-V2-4**: Cross-request markers are isolated. Markers for
  request A do not affect verification of request B, and vice versa.
- **INV-CANARY-V2-5**: Bounded parsing: at most `MAX_SEGMENTS` (512) markers
  are parsed. Exceeding this returns `SegmentedVerification::TooManyMarkers`.
  Request ids are bounded to `MAX_REQUEST_ID_BYTES` (64).

## V2 canary (segmented, content-bound, partition-based)

- **INV-CANARY-V2B-1**: `verify_segments_v2_bound` requires the caller to
  provide the exact ordered segment partitions. Each segment's marker HMAC
  binds a SHA-256 hash of the segment content (with the marker stripped).
- **INV-CANARY-V2B-2**: Content tampering invalidates the tag
  (`SegmentedVerification::ContentMismatch`). The verifier strips the marker
  from the segment text and verifies the HMAC against the remainder, which
  must exactly match what was minted.
- **INV-CANARY-V2B-3**: Segments must be provided in ascending index order
  with no gaps. Out-of-order or gapped indices return
  `SegmentedVerification::OutOfOrder`.
- **INV-CANARY-V2B-4**: Segment content is bounded to
  `MAX_SEGMENT_CONTENT_BYTES` (1 MiB). Larger content returns
  `SegmentedVerification::ContentTooLarge`.
- **INV-CANARY-V2B-5**: A legacy v1 marker in a segment does not satisfy
  content-bound verification (`SegmentedVerification::Missing`).

## No secret-bearing diagnostics

- **INV-CANARY-LOG-1**: Verification errors never include raw text, raw
  segment digests, vault mappings, session IDs, or HMAC keys. Error variants
  carry only segment indices and counts.
- **INV-CANARY-LOG-2**: Verification does not expose guessed values. An
  attacker cannot use error responses to oracle key material or content.
