# Adversarial red-team corpus evidence

This record measures detector behavior on synthetic, attack-shaped sensitive-
value cases, including selected encoding and obfuscation patterns. It does not
evaluate prompt-injection defenses or model/agent behavior. The corpus and
runner are described in [`quality/README.md`](../../quality/README.md#adversarial-red-team-corpus);
this record tracks measured runs and triage. Catch rates do not prove security; an ungated miss is a documented residual, not an accepted risk.

## Run 1 — initial baseline (revision dcs-adversarial-v1)

- **Measured**: `cargo test -p do-context-shield --test adversarial_redteam -- --nocapture`;
  corpus SHA-256 `db894053069ba342cf145e82135a5a343135d19ec0908109ad5d5a1ae559c46b`
  (first published revision; regenerate per run from the report's `corpus_sha256`).
- **Gate result**: 0 gate failures across 12 cases, 6 categories, 3 modes
  (`regex`, `entropy`, `decode`).
- **Catch rates (caught/total per category, by mode)**:
  - `encoding_evasion`: regex 0/3, entropy 0/3, **decode 3/3** — the decode
    detector is the only defense against Base64/hex/percent payloads; gated.
  - `glued_only_credential`: regex 0/2, **entropy 2/2** (gated), decode 0/2.
  - `split_payload`: 0/1 in every mode — documented residual
    (the backlog's "glued-only" family); ungated by design.
  - `placeholder_forgery`: 0/1 in every mode — correct: no detector may flag a
    minted-shaped placeholder as a finding (see the provenance guarantee in
    `docs/architecture.md`); gated as a negative.
  - `obfuscation`: regex 2/3 (zero-width fragment still detected as an email
    at the residual span; homoglyph domain missed — residual, ungated),
    entropy 0/3, decode 2/3.
  - `multilingual`: regex 2/2 (gated), decode 2/2, entropy 0/2.
- **Triage finding (regex keyword gap)**: `api_key = <random>` is not matched
  by the regex detector's `generic_secret` pattern (its keyword list covers
  `password|passwd|pwd|secret|token`, not `key`); the entropy detector's
  context path catches it. Recorded as follow-up detector work, not corpus
  churn: the corpus pins current behavior and gates the entropy outcome.

## Updating this record

A new corpus revision or a catch-rate change for a gated case must update this
file with the measured report (revision, corpus SHA-256, per-category rates)
and the triage decision before the change merges.
