# Security model

This document describes the security model for the do-context-shield canary
boundary marker system. It states what the canary proves, what it does not
prove, and the threat model for verifiers.

## What the canary proves

A canary marker is an HMAC-SHA256 tag computed over a domain separator and
scope-binding material, keyed by a per-install secret (minimum 32 bytes).

- **V1** (`canary.rs`): the tag binds `DOMAIN_V1 || scope`. It proves the
  key holder processed text under that session scope.
- **V2 scan-based** (`canary_v2.rs`): the tag binds `DOMAIN_V2 || scope ||
  request_id || segment_index || total_segments`. It proves the key holder
  processed each segment of a specific multi-part request under that scope.
- **V2 content-bound** (`canary_v2_bound.rs`): the tag binds `DOMAIN_V2_BOUND
  || scope || request_id || segment_index || total_segments ||
  SHA256(content)`. It additionally proves the segment content has not been
  tampered with since sanitization.

All three versions use distinct domain separators, so the same key safely
serves all versions without cross-protocol tag reuse.

## What the canary does not prove

The canary is explicitly **not**:

- A detector of untouched PII. A canary marker says nothing about whether
  sensitive data remains in the text.
- A substitute for the sanitizer. The sanitizer removes or transforms
  sensitive values; the canary attests that sanitization occurred.
- A shield filter, policy engine, or egress block. It cannot prevent
  unsanitized text from leaving the machine.
- A guarantee about clients that are unavailable or not running the shield.

These limits are documented in `docs/invariants.md` and must not be
overclaimed in client integrations.

## Threat model

### Assets

- The HMAC key (per-install secret, minimum 32 bytes).
- The integrity of sanitized output segments.
- The session scope binding.

### Attacker capabilities

- **Arbitrary text injection**: an attacker controls the text being verified
  and can insert, remove, reorder, or modify markers and content.
- **Marker replay**: an attacker can copy a valid marker from one context
  into another.
- **Cross-scope marker injection**: an attacker can place a valid marker
  from scope A into a request being verified under scope B.
- **Malformed framing**: an attacker can send truncated, oversized, or
  non-UTF-8 marker payloads.

### Defenses

| Attack | Defense | Error variant |
|--------|---------|---------------|
| Forged marker | HMAC-SHA256 with per-install key | `InvalidTag` / `ContentMismatch` |
| Replayed v1 marker in v2 request | Domain separation + `LegacyOnly` detection | `LegacyOnly` |
| Reordered segments | Ascending order check, no sorting | `OutOfOrder` |
| Duplicated segment | Index uniqueness check | `Duplicate` |
| Missing segment | Completeness check (all `0..total` present) | `Incomplete` |
| Cross-scope marker | Scope bound into HMAC input | `InvalidTag` |
| Cross-request marker | Request id bound into HMAC input | `WrongRequest` |
| Wrong total declared | Total bound into HMAC input + consistency check | `WrongTotal` |
| Content tampering (v2 bound) | SHA-256 content hash in HMAC input | `ContentMismatch` |
| Malformed marker | Strict format parsing, exact-width hex | `Malformed` |
| Marker flood | `MAX_SEGMENTS` bound (512) | `TooManyMarkers` |
| Oversized content | `MAX_SEGMENT_CONTENT_BYTES` bound (1 MiB) | `ContentTooLarge` |
| Oversized request id | `MAX_REQUEST_ID_BYTES` bound (64) | `Malformed` |

### Key management

- The key must be at least `MIN_KEY_BYTES` (32) bytes. Shorter keys are
  rejected with `CanaryError::KeyTooShort`.
- The same key serves v1, v2, and v2-bound markers safely because each
  version uses a distinct domain separator.
- The key must be distributed to every verifier that needs to check markers.
  Verifiers that lack the key cannot verify markers (and must fail closed).

### Verification failures always deny

Every verification error variant represents a denial. There is no code path
where a malformed, missing, or invalid marker results in a pass. Verifiers
must treat any non-`Valid` result as a failure.

### No secret-bearing diagnostics

Error variants carry only segment indices and counts. They never include raw
text, content digests, vault mappings, session IDs, or key material. An
attacker cannot use error responses to oracle secrets.
