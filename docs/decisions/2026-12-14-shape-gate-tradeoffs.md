# Decision: label and shape gates for ambiguous identifier kinds

- **Date**: 2026-12-14
- **Status**: accepted
- **Scope**: `do-context-shield-detector-regex`, detection-quality corpus
  revision `dcs-detector-quality-v6`

## Context

The regex detector reported several kinds from their shape alone. On the
synthetic detection-quality corpus that produced exactly two false positives,
both `phone`: the digit run of a synthetic tax identifier and the digit groups
of an IBAN with a bad checksum. Admitting those groups also exposed a third
problem — the same digit run passed Luhn, so it would have been reported as a
card once the phone match no longer covered it. Two further shapes are
ambiguous by nature:

- a passport number is one or two letters plus six to nine digits, which is
  also an order reference or a build tag;
- a birth date is `MM/DD/YYYY`, which is also a release date, an invoice date,
  or a log timestamp.

Neither kind has a checksum or a fixed format, so a pattern alone cannot
separate a real value from an ordinary identifier.

## Decision

A structural candidate is reported only when it has a property the ambiguous
shape lacks:

| Kind | Added condition | Rejected without it |
| --- | --- | --- |
| `phone` | 9–15 digits, plus a leading `+` or a separator between digit groups | tax identifiers, routing numbers, reference numbers |
| `credit_card` | Luhn valid, with at least two distinct digits | padding runs such as `0000 0000 0000 0000` |
| `passport` | a passport label within 48 bytes on either side | order references, build tags, part numbers |
| `date_of_birth` | a birth label within 48 bytes on either side | release dates, invoice dates, log timestamps |

The label window is 48 bytes, checked on raw bytes so a multi-byte character
next to the span cannot cause a slice panic. The comparison ignores ASCII case.

## Consequences

- Measured on corpus revision v6 (33 cases): 0 false positives in `regex`,
  `decode`, `entropy`, and `extended`; recall is 0.929 / 0.933 / 1.000 / 0.938.
  The single false negative is the documented glued-only residual.
- The gates are covered by gated corpus positives and negatives, so a change
  that removes one fails CI. See `quality/README.md` and
  [`docs/test-evidence/extended-preset-quality.md`](../test-evidence/extended-preset-quality.md).
- Detection is given up for values the new conditions exclude. These are
  recorded as residual risks in [`plans/backlog.md`](../../plans/backlog.md):
  - an unseparated 9-to-15 digit run written without a `+`, for example
    `4155550123`, is not reported as a phone number;
  - a passport number with no label within 48 bytes, for example a bare table
    cell under a distant header, is not reported;
  - a birth date with no label within 48 bytes is not reported;
  - two dates close to one label are both reported as birth dates.

## Revisit when

- A measured real-world sample shows missed phone, passport, or birth-date
  values that users cannot correct with a label.
- The policy layer gains a confidence threshold that can separate a bare shape
  from a labelled one without a new detector rule.

## References

- `crates/detector-regex/src/lib.rs` — `phone_valid`, `card_valid`, `labelled`
- `quality/corpus/v1.json` — revision `dcs-detector-quality-v6`
- [`docs/decisions/2026-10-20-glued-only-secret-detection.md`](2026-10-20-glued-only-secret-detection.md)
  — the related held detection gap
