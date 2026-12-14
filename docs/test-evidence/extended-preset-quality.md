# Detector-quality evidence: the `extended` preset

This record measures the `extended` preset on the synthetic detection-quality
corpus (revision `dcs-detector-quality-v4`) and compares it with the `regex`,
`decode`, and `entropy` selections over the same labels. The corpus and runner
are described in [`quality/README.md`](../../quality/README.md). Scores describe
this synthetic corpus only; they are not a production-reliability or
privacy-guarantee claim.

## Run 3 — 2026-12-14 (revision `dcs-detector-quality-v4`)

- **Measured**: `cargo test -p do-context-shield --test detection_quality -- --nocapture`
- **Corpus**: 26 cases, SHA-256
  `9c71ec80a4e522a9a372c315ab9dcc9d7d5c7c57b94bb640e412eb35440da02c`
- **Runtime**: `rustc 1.88.0`, Linux x86_64, built-in detectors, no model and no
  network.
- **Gate result**: 0 gate failures in every mode. Gated cases per mode:
  `regex` 9 positives and 11 negatives, `decode` 2 and 4, `entropy` 1 and 2,
  `extended` 3 and 4.

Run 3 changes the `phone` matcher and gates the two cases it used to report as
false positives. A `phone` candidate is now kept only with a phone-number shape:
9 to 15 digits (the E.164 maximum) plus either a leading `+` country code or a
separator between digit groups. A bare digit run is treated as an identifier,
not a phone number. The run also exposed that the invalid IBAN digit groups
passed Luhn, so a card candidate now needs at least two distinct digits; a run
of one repeated digit is padding, not a card. Two cases joined the gate — the
synthetic tax identifier and the invalid-checksum IBAN — and one positive was
added for the `+`-prefixed form (`phone_e164_reserved_prefix`).

| Mode | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| `regex` | 9 | 0 | 1 | 1.000 | 0.900 | 0.947 |
| `decode` | 10 | 0 | 1 | 1.000 | 0.909 | 0.952 |
| `entropy` | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `extended` | 11 | 0 | 1 | 1.000 | 0.917 | 0.957 |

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
- The false positives of run 2 are gone: the tax identifier and the
  invalid-checksum IBAN digit groups now report nothing in `regex`, `decode`,
  and `extended`. The cost is deliberate: an unseparated 9-to-15 digit run is no
  longer reported as a phone number, because the same digits without a
  separator cannot be told apart from an account, document, or reference number.
- The one false negative is unchanged: `credential_glued_only_known_gap`, the
  documented residual where a credential glued to ordinary letters is not
  reported. The preset does not close it, and does not hide it.
- The preset adds no false positive over `decode` on this corpus. That is the
  measured statement for these 26 synthetic cases; the entropy admission paths
  still flag generated identifiers in real text, which is why the preset stays
  opt-in.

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
