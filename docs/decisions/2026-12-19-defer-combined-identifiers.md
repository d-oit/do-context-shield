# Defer combined-identifier warning experiment

- **Date**: 2026-12-19
- **Issue**: #298
- **Status**: decision — stop/defer feasibility experiment

## Context

#298 starts only if #295 or a confirmed workflow exposes a contextual privacy
gap where a combination of otherwise nonsensitive clues (for example employer +
role + location or repository owner + username + internal hostname) identifies
someone after direct identifiers are removed. It is a feasibility decision with
no production behavior change.

## Evidence examined

- #295 expanded the synthetic corpus to revision `dcs-detector-quality-v9`
  (61 cases) with 24 German/English paired coding fixtures across six formats
  and matched controls. All positive labels are direct identifiers or
  credentials; every control has no expected entity and produced no false
  positive in the measured local modes. No contextual combination gap appeared.
- No confirmed coding workflow case with a combined-identifier disclosure is
  recorded in `plans/backlog.md` or the issue trackers at this decision date.
- The #294 residual-disclosure baseline found no leaked hand-annotated
  credential or identifier in CLI/MCP output; tool-added metadata is handled
  separately in #296 (its matrix records remaining free-form content risks).

The combined-identifier experiment was not run, so its denominators are 0; this
is a stop/defer decision based on the missing start condition, not a claim that
combinations can never identify someone.

## Decision

1. Do not add combined-identifier warnings, cross-session linkage, population
   estimates, or external calls now.
2. Keep serialized output, vault state, restoration behavior, and direct
   credential redaction unchanged (existing tests remain the contract).
3. Revisit only if a confirmed workflow or corpus case exposes a contextual
   disclosure gap; any future work needs a separate proposal, paired synthetic
   multilingual examples, measured warning usefulness/false positives, and an
   explicit warning-only deterministic rule over one record.

## Evidence links

- [Quality evidence Run 8](../test-evidence/extended-preset-quality.md)
- [Residual-disclosure baseline](../test-evidence/residual-disclosure.md)
- [Developer-metadata channel matrix](../architecture.md#developer-metadata-channel-matrix)
