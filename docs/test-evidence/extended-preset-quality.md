# Detector-quality evidence: the `extended` preset

This record measures the `extended` preset on the synthetic detection-quality
corpus and compares it with the `regex`, `decode`, and `entropy` selections
over the same labels. The corpus and runner are described in
[`quality/README.md`](../../quality/README.md). Scores describe this synthetic
corpus only; they are not a production-reliability or privacy-guarantee claim.
The latest run is over revision `dcs-detector-quality-v9`; earlier runs are
kept below.

## Run 8 — 2026-12-18 (revision `dcs-detector-quality-v9`, issue #295)

- **Measured**: `cargo test -p do-context-shield --test detection_quality -- --nocapture`
  and `cargo test -p do-context-shield --test adversarial_redteam`
- **Corpus**: 61 cases (37-case v8 subset plus 24 new paired fixtures), SHA-256
  `968b570274f9f0edf46b8352e4e3e302f8a03b0b1669a973c58032d8f53a455f`
- **Runtime**: `rustc 1.88.0`, Linux x86_64, built-in detectors, no model and no
  network.
- **Gate result**: 0 gate failures in every mode. Gated cases per mode:
  `regex` 27 positives and 28 negatives, `decode` 14 and 9, `entropy` 1 and 3,
  `extended` 15 and 9. All prior v8 gates remain; both the adversarial red-team
  report and its gates pass.

Run 8 adds 24 synthetic coding fixtures: six formats (bug report, stack trace,
config snippet, CI output, git metadata, code comment) in German and English,
each with one positive and one matched control. Denominators for the new
fixtures: German 12 cases (6 positive, 6 control), English 12 (6 positive,
6 control); formats 4 cases each (2 positive, 2 control); positives 12 and
controls 12. Positive labels are `email` 4, `generic_secret` 6,
`openai_project_key` 2, and the model-only `api_key` 2; controls have no
labels. No pattern or detector code changed.

| Mode | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| `regex` | 27 | 0 | 1 | 1.000 | 0.964 | 0.982 |
| `decode` | 28 | 0 | 1 | 1.000 | 0.966 | 0.982 |
| `entropy` | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `extended` | 29 | 0 | 1 | 1.000 | 0.967 | 0.983 |

On the old v8 subset, Run 7's results still hold: all 37 original cases keep
their labels and gates, with the same single documented false negative
(`credential_glued_only_known_gap`). Run 8 adds exactly 12 true positives per
local mode that labels the new positive fixtures (`regex`, `decode`,
`extended`), 0 false positives, and 0 new false negatives. The one known gap
is unchanged and is reported with `manual_review_priority: credential`; it is
not gated as a regression-free case.

## Run 7 — 2026-12-14 (revision `dcs-detector-quality-v8`)

- **Measured**: `cargo test -p do-context-shield --test detection_quality -- --nocapture`
- **Corpus**: 37 cases, SHA-256
  `0a81037e6cf6d8fe525e6de9d43f727bcb167c6cd6d83001e82e6fd51c1e3e71`
- **Runtime**: `rustc 1.88.0`, Linux x86_64, built-in detectors, no model and no
  network.
- **Gate result**: 0 gate failures in every mode. Gated cases per mode:
  `regex` 15 positives and 16 negatives, `decode` 8 and 9, `entropy` 1 and 3,
  `extended` 9 and 9.

Run 7 adds German secret labels and an encoded identifier case:

- `generic_secret` now matches `Passwort`, `Kennwort`, `Zugangstoken`, and
  `Geheimnis` assignments. The German alternatives match inside a compound
  (`Datenbankpasswort=…`), because a compound has no word boundary before the
  label. The English alternatives keep their boundary rule.
- `german_password_assignment` is a gated positive.
- `encoded_tax_identifier_negative` encodes a tax identifier as Base64; no local
  mode may report the encoded or the decoded span.

| Mode | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| `regex` | 15 | 0 | 1 | 1.000 | 0.938 | 0.968 |
| `decode` | 16 | 0 | 1 | 1.000 | 0.941 | 0.970 |
| `entropy` | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `extended` | 17 | 0 | 1 | 1.000 | 0.944 | 0.971 |

Scoring itself is graded, not assumed: `support_tests.rs` evaluates a detector
that reports nothing (a lost expected hit fails its gated case, precision stays
JSON `null`) and one that reports an extra span on every case (each prediction
counts as a false positive and fails the gated case).

The modes are scored on the entities the corpus labels for them: the
decode-with-regex and `extended` selections report the raw regex spans too, so
every regex-labelled entity also carries `decode` and `extended` labels.
`entropy` has a single labelled entity and is scored only against it, so its
1.000 is a statement about that one case, not a broader accuracy claim.

## Reading the difference

- `extended` finds the encoded credential, mapped back to its encoded span as
  `api_key` (the decoded inner key matches the shorter `api_key` shape, not
  `openai_project_key`), and the standalone high-entropy token with no
  credential keyword as `generic_secret`. It therefore gains the `decode` and
  `entropy` true positives on one pass.
- No mode reports a false positive. The run-2 `phone` false positives stay gone,
  the unlabelled passport-shaped code is not reported, a release date is not a
  birth date, and the encoded tax identifier is not reported as a secret.
- The trade-offs are deliberate and listed in
  [`docs/decisions/2026-12-14-shape-gate-tradeoffs.md`](../decisions/2026-12-14-shape-gate-tradeoffs.md):
  an unseparated 9-to-15 digit run is not a phone number, a passport code needs
  a passport label, and a date needs a birth label.
- The one false negative is unchanged: `credential_glued_only_known_gap`, the
  documented residual where a credential glued to ordinary letters is not
  reported. The preset does not close it, and does not hide it.
- The preset adds no false positive over `decode` on this corpus. That is the
  measured statement for these 37 synthetic cases; the entropy admission paths
  still flag generated identifiers in real text, which is why the preset stays
  opt-in.

## Model-mode path check (no score)

The model selections produce no score without a local model, but their test path
was run: `cargo test -p do-context-shield --features gliner2 --test detection_quality`
passes 14 tests on 2026-12-14 (Linux x86_64, no model directory, no network).
`local_model_reports_run_only_when_explicitly_configured` skips the GLiNER2 and
hybrid reports when the environment is unset, and the two identity tests build a
real identity from synthetic tokenizer and config files without exposing the
path. This proves the feature compiles and the model path fails closed; it does
not measure model accuracy.

### Run 6 — 2026-12-14 (revision `dcs-detector-quality-v7`)

35 cases, SHA-256
`4b7ed74b50faa999322ff7a5d122a21f1faaba4ccf0ea7cf2a22c95d509cad3d`. Run 6
added a spaced German phone number as a gated positive and a tax identifier with
separators as a gated negative. It measured `regex` 14/0/1 (P 1.000, R 0.933),
`decode` 15/0/1 (1.000, 0.938), `entropy` 1/0/0, and `extended` 16/0/1
(1.000, 0.941).

### Run 5 — 2026-12-14 (revision `dcs-detector-quality-v6`)

33 cases, SHA-256
`2a3af73610e697b71a83a3200c3b1c05d41f3fba95a8fc028c0a8e6b1b142916`. Run 5 added
the birth-date label rule, one gated positive for a driver's licence number, and
one gated positive for a synthetic routing number. It measured `regex` 13/0/1
(P 1.000, R 0.929), `decode` 14/0/1 (1.000, 0.933), `entropy` 1/0/0, and
`extended` 15/0/1 (1.000, 0.938).

### Run 4 — 2026-12-14 (revision `dcs-detector-quality-v5`)

28 cases, SHA-256
`1585496320fea319d6ceadf90ba9c51f34a1d5f84db6ccf6472ad4a38e4e6ce3`. Run 4
added the passport label rule, one gated positive (`passport_with_label`) and
one gated negative (`unlabelled_passport_shaped_code_negative`). It measured
`regex` 10/0/1 (P 1.000, R 0.909), `decode` 11/0/1 (1.000, 0.917), `entropy`
1/0/0, and `extended` 12/0/1 (1.000, 0.923).

### Run 3 — 2026-12-14 (revision `dcs-detector-quality-v4`)

26 cases, SHA-256
`9c71ec80a4e522a9a372c315ab9dcc9d7d5c7c57b94bb640e412eb35440da02c`. Run 3
changed the `phone` matcher and gated the two cases it used to report as false
positives. A `phone` candidate is kept only with a phone-number shape: 9 to 15
digits plus either a leading `+` country code or a separator between digit
groups. The run also exposed that the invalid IBAN digit groups pass Luhn, so a
card candidate now needs at least two distinct digits. It measured `regex`
9/0/1, `decode` 10/0/1, `entropy` 1/0/0, and `extended` 11/0/1.

### Run 2 — 2026-12-14 (revision `dcs-detector-quality-v3`)

25 cases, SHA-256
`68a71c26365303fe24350cdbf09b43bd320bab70953cce6d4fc788feb7d76c59`. Run 2
added two gated negatives that no local mode may report: benign Base64 of
ordinary prose and a 40-character commit hash. It measured `regex` 8/2/1
(P 0.800, R 0.889), `decode` 9/2/1 (0.818, 0.900), `entropy` 1/0/0, and
`extended` 10/2/1 (0.833, 0.909). Both false positives were the `phone`
matcher reporting the tax identifier and the invalid IBAN digit groups.

### Run 1 — 2026-12-13 (revision `dcs-detector-quality-v2`)

The first run, before the two gated negatives existed: 23 cases, SHA-256
`c64cd3b1cc53abb43615f947598f1f25622d6f2f3bb80976768ae68c66443664`, gated
cases `encoded_api_credential_base64` for `decode` and `extended` and
`entropy_standalone_unlabelled_token` for `entropy` and `extended`. It measured
the same table as run 2 and 0 gate failures.

## Updating this record

A corpus revision, a changed label, or a changed gate must update this file with
the measured report (revision, corpus SHA-256, the table above) and the triage
decision before the change merges. Do not adjust a detector pattern to raise a
score; a boundary change needs false-positive review and a security regression.
