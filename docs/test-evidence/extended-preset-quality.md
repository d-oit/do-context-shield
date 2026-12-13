# Detector-quality evidence: the `extended` preset

This record measures the `extended` preset on the synthetic detection-quality
corpus (revision `dcs-detector-quality-v2`) and compares it with the `regex`,
`decode`, and `entropy` selections over the same labels. The corpus and runner
are described in [`quality/README.md`](../../quality/README.md). Scores describe
this synthetic corpus only; they are not a production-reliability or
privacy-guarantee claim.

## Run 1 — 2026-12-13 (revision `dcs-detector-quality-v2`)

- **Measured**: `cargo test -p do-context-shield --test detection_quality -- --nocapture`
- **Corpus**: 23 cases, SHA-256
  `c64cd3b1cc53abb43615f947598f1f25622d6f2f3bb80976768ae68c66443664`
- **Runtime**: `rustc 1.88.0`, Linux x86_64, built-in detectors, no model and no
  network.
- **Gate result**: 0 gate failures in every mode, including the two new gated
  cases (`encoded_api_credential_base64` gated for `decode` and `extended`;
  `entropy_standalone_unlabelled_token` gated for `entropy` and `extended`).

| Mode | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| `regex` | 8 | 2 | 1 | 0.800 | 0.889 | 0.842 |
| `decode` | 9 | 2 | 1 | 0.818 | 0.900 | 0.857 |
| `entropy` | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `extended` | 10 | 2 | 1 | 0.833 | 0.909 | 0.870 |

The modes are scored on the entities the corpus labels for them: the
decode-with-regex and `extended` selections report the raw regex spans too, so
every regex-labelled entity also carries `decode` and `extended` labels.
`entropy` has a single labelled entity and is scored only against it, so its
1.000 is a statement about that one case, not a broader accuracy claim.

## Reading the difference

- `extended` finds both new cases: the Base64-encoded credential mapped back to
  its encoded span as `api_key` (the decoded inner key matches the shorter
  `api_key` shape, not `openai_project_key`), and the standalone high-entropy
  token with no credential keyword as `generic_secret`. It therefore gains the
  `decode` and `entropy` true positives on one pass.
- The two false positives are the same in `regex`, `decode`, and `extended`: the
  `phone` pattern reports the tax identifier and the invalid IBAN digit groups.
  They are pre-existing pattern behavior, unchanged by the preset and visible
  per case in the report.
- The one false negative is also shared: `credential_glued_only_known_gap`, the
  documented residual where a credential glued to ordinary letters is not
  reported. The preset does not close it, and does not hide it.
- The preset adds no false positive over `decode` on this corpus. That is the
  measured statement for these 23 synthetic cases; the entropy admission paths
  still flag generated identifiers in real text, which is why the preset stays
  opt-in.

## Updating this record

A corpus revision, a changed label, or a changed gate must update this file with
the measured report (revision, corpus SHA-256, the table above) and the triage
decision before the change merges. Do not adjust a detector pattern to raise a
score; a boundary change needs false-positive review and a security regression.
