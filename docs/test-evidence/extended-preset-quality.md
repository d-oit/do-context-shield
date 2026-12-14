# Detector-quality evidence: the `extended` preset

This record measures the `extended` preset on the synthetic detection-quality
corpus (revision `dcs-detector-quality-v6`) and compares it with the `regex`,
`decode`, and `entropy` selections over the same labels. The corpus and runner
are described in [`quality/README.md`](../../quality/README.md). Scores describe
this synthetic corpus only; they are not a production-reliability or
privacy-guarantee claim.

## Run 5 — 2026-12-14 (revision `dcs-detector-quality-v6`)

- **Measured**: `cargo test -p do-context-shield --test detection_quality -- --nocapture`
- **Corpus**: 33 cases, SHA-256
  `2a3af73610e697b71a83a3200c3b1c05d41f3fba95a8fc028c0a8e6b1b142916`
- **Runtime**: `rustc 1.88.0`, Linux x86_64, built-in detectors, no model and no
  network.
- **Gate result**: 0 gate failures in every mode. Gated cases per mode:
  `regex` 13 positives and 14 negatives, `decode` 6 and 7, `entropy` 1 and 2,
  `extended` 7 and 7.

Run 5 adds a birth-date rule and gates the three PII kinds that had thin
coverage. `MM/DD/YYYY` is every date, so a `date_of_birth` candidate is now kept
only with a birth label (`dob`, `date of birth`, `birth date`, `birthdate`,
`born`, `Geburtsdatum`, `geboren`) within 48 bytes on either side. The corpus
gains three gated positives (`date_of_birth_with_label`,
`us_drivers_license_placeholder`, `us_bank_routing_synthetic_valid`) and two
gated negatives (`unlabelled_release_date_negative`,
`us_bank_routing_invalid_checksum_negative`).

| Mode | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| `regex` | 13 | 0 | 1 | 1.000 | 0.929 | 0.963 |
| `decode` | 14 | 0 | 1 | 1.000 | 0.933 | 0.966 |
| `entropy` | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `extended` | 15 | 0 | 1 | 1.000 | 0.938 | 0.968 |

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
  the unlabelled passport-shaped code is not reported, and a release date is not
  a birth date.
- The trade-offs are deliberate and listed in
  [`docs/decisions/2026-12-14-shape-gate-tradeoffs.md`](../decisions/2026-12-14-shape-gate-tradeoffs.md):
  an unseparated 9-to-15 digit run is not a phone number, a passport code needs
  a passport label, and a date needs a birth label.
- The one false negative is unchanged: `credential_glued_only_known_gap`, the
  documented residual where a credential glued to ordinary letters is not
  reported. The preset does not close it, and does not hide it.
- The preset adds no false positive over `decode` on this corpus. That is the
  measured statement for these 33 synthetic cases; the entropy admission paths
  still flag generated identifiers in real text, which is why the preset stays
  opt-in.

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
