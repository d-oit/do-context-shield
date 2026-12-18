# Detection-quality corpus

`corpus/v1.json` is a versioned, maintainer-authored synthetic evaluation corpus.
It is released under CC0-1.0. No external dataset, real person, customer record,
issued credential, or production secret is included. Email domains use
`example.com`; database credentials and hosts are fake and use `example.test`;
account-shaped values and government identifiers are explicit test-only
placeholders.

## Annotation contract

- `schema_version` describes the JSON shape; `revision` identifies the corpus
  contents. Change the revision when changing examples, annotations, or gates.
- `start_char` and `end_char` are zero-based, half-open Unicode scalar-value
  offsets. The runner converts them to UTF-8 byte offsets before comparing
  detector spans.
- `surface` lets corpus validation reject stale or off-by-one annotations. It
  is never included in the generated report.
- `modes` selects expected labels for `regex`, `decode`, `entropy`,
  `extended`, `gliner2`, and `hybrid` runs. Matching requires the exact entity
  kind and byte span; duplicate predictions count as false positives.
- `decode` and `extended` report the raw regex spans as well, so every
  regex-labelled entity also carries a `decode` and an `extended` label. An
  entity only the decode wrapper or the entropy detector reports carries just
  those labels.
- `gate_modes` selects modes whose case-level false positives or false
  negatives fail CI. The checked-in corpus gates deterministic regex cases, the
  decode and extended cases that need an encoded form, the entropy case that
  needs an unlabelled high-entropy token, the German/English coding fixtures
  with their matched controls, and earlier negatives (benign Base64, a commit
  hash, a synthetic tax identifier, a tax identifier with separators, an
  encoded tax identifier, an IBAN with a bad checksum, an unlabelled
  passport-shaped order code, an unlabelled release date, and a routing number
  with a bad checksum) that no local mode may report;
  model-only categories and known boundary gaps still contribute findings and
  metrics but are not silently treated as regression-free.
- A `phone` prediction needs a phone-number shape: 9 to 15 digits and either a
  leading `+` or a separator between digit groups. A bare digit run is a
  reference or document number, not a phone number. A card prediction needs a
  Luhn-valid run with at least two distinct digits, so padding runs such as
  `0000 0000 0000 0000` are not cards. A `passport` prediction needs a passport
  label within 48 bytes on either side, because the same letter-and-digit shape
  is common in ordinary identifiers. A `date_of_birth` prediction needs a birth
  label in the same window, because `MM/DD/YYYY` is also a release date, an
  invoice date, or a log timestamp.
- Every local mode must gate at least one case that expects a finding and one
  that expects none. `every_local_mode_gates_a_positive_and_a_negative_case`
  enforces this; the counts are:

  | Mode | Gated positives | Gated negatives |
  | --- | --- | --- |
  | `regex` | 27 | 28 |
  | `decode` | 14 | 9 |
  | `entropy` | 1 | 3 |
  | `extended` | 15 | 9 |

  Update the table with the corpus whenever a gate changes.
- `manual_review_priority` marks sensitive misses, especially credential
  false negatives, for review.

## Running and reading reports

The CI-gated regex, decode, entropy, and extended reports are produced by:

```bash
cargo test -p do-context-shield --test detection_quality -- --nocapture
```

CI runs this integration test as part of `cargo test --workspace --all-features`.
It prints a structured JSON report prefixed by `DETECTION_QUALITY_REPORT`.
Aggregate and per-kind precision, recall, and F1 are computed from summed
true-positive, false-positive, and false-negative counts (micro-averaging).
Undefined ratios are JSON `null`. Findings contain only case IDs, categories,
entity kinds, UTF-8 byte spans, and review priorities; the report contains no
case text or entity values. Corpus revision and SHA-256 plus detector and regex
pattern identities make a report traceable to its inputs.

A local GLiNER2 and hybrid report is opt-in. It requires an existing local ONNX
model, its matching ONNX Runtime library, and an explicit model version; no
model is discovered or downloaded:

```bash
export ORT_DYLIB_PATH=/absolute/path/to/libonnxruntime.so
export DO_CONTEXT_SHIELD_QUALITY_MODEL_DIR=/absolute/path/to/local-model
export DO_CONTEXT_SHIELD_QUALITY_MODEL_VERSION='model-name@revision'
cargo test -p do-context-shield --features gliner2 \
  --test detection_quality -- --nocapture
```

The model report identifies the supplied model version, tokenizer SHA-256,
`config.json` SHA-256 (or the built-in GLiNER2 fragment config identity), and
runtime-config SHA-256. It does not include the local model path. With the model
directory unset, the model test skips; an incomplete explicit setup fails.
Each configured model mode runs twice and must produce the same structured report for identical inputs.

## Interpretation and updates

These scores describe this synthetic corpus, not production detection
reliability or privacy guarantees. Aggregate scores can conceal per-kind
failures. Review false positives and false negatives individually; credential
false negatives require manual review. Do not change detector patterns solely
to increase a score. Any boundary change needs false-positive review and a
security regression.

When updating the corpus, keep all examples synthetic, verify every declared
surface against its Unicode-scalar span, add both positive and negative cases
for the boundary under review, and explicitly choose whether that case is a CI
gate. Bump `revision`, review the report for new false positives and false
negatives, and never add real PII or usable credentials.

# Adversarial red-team corpus

`adversarial/v1.json` is the versioned maintainer-authored corpus of synthetic
attack-shaped sensitive-value cases. It tracks detection behavior over time,
including selected encoding and obfuscation cases; it is not a prompt-injection
or model/agent-behavior evaluation.
The same license and synthetic-only provenance rules apply; credential-shaped
values embed the marker word SYNTHETIC.

## Annotation contract

- `schema_version` and `revision` follow the detection-quality corpus rules;
  bump `revision` when changing cases, expectations, or gates.
- Each case declares one `attack` span (`surface` plus Unicode-scalar offsets,
  validated by the runner) and a per-mode expectation: the entity kind a
  defense must report overlapping that span, or `null` when no finding may
  overlap it (a negative expectation — e.g. placeholder forgery must produce
  no finding).
- `modes` are the deterministic built-in detectors: `regex`, `entropy`,
  `decode`.
- `gate_modes` selects the modes whose expectations fail CI. Ungated cases
  (documented residuals such as split payloads and homoglyph domains) still
  contribute catch rates to the report; gating them would pin a known gap as
  if it were a contract.

## Running and reading reports

The CI-gated report is produced by:

```bash
cargo test -p do-context-shield --test adversarial_redteam -- --nocapture
```

It prints a structured JSON report prefixed by `ADVERSARIAL_REDTEAM_REPORT`
with, per mode and category, `caught`, `as_expected`, `total`, and
`catch_rate`, plus the corpus revision and SHA-256. Findings carry case IDs,
categories, and rates only — never case text or entity values. A regression in
any gated expectation fails the test with the failing case and mode.

Measured runs and triage live in
[`docs/test-evidence/adversarial-redteam.md`](../test-evidence/adversarial-redteam.md);
a gated-case change must update that record with the new measured report.
EOF
cargo fmt --check && echo FMT-OK; cargo clippy --workspace --all-targets 2>&1 | grep -cE "^warning:|^error"