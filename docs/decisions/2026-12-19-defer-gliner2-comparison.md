# Defer GLiNER2 and hybrid cost/quality comparison

- **Date**: 2026-12-19
- **Issue**: #297
- **Status**: decision — deferred, retain current defaults

## Context

GLiNER2 and hybrid detection are opt-in local inference paths. The existing
model-mode test proves the feature compiles and fails closed when no local
model is configured, and it runs an unscored identity path check
([extended-preset-quality](../test-evidence/extended-preset-quality.md)). It
does not measure accuracy, latency, memory, or disk footprint.

The comparison requires a license-compatible local ONNX model, its matching
ONNX Runtime library, and explicit model/version checksums. No model weights or
runtime are available in this environment, so every model metric is unmeasured;
missing weights are not a passing score.

## Decision

1. Retain `regex` as the default, `extended` as the opt-in local deterministic
   preset, and `gliner2`/`hybrid` as operator-configured local paths. Do not add
   a scheduled download, remote inference, new default dependency, or training
   pipeline.
2. Defer the scored comparison until ordinary coding-agent usage shows a
   recurring detection gap that the deterministic presets cannot cover. #298
   combined-identifier warnings are deferred separately; neither gap is open
   now.
3. When revisited, define and record budgets before scoring. Provisional review
   thresholds for an interactive coding-context task are: no new false negative
   on protected credential kinds, no precision regression on the synthetic
   corpus, warm p95 detection overhead at most 500 ms and peak RSS at most
   1 GiB on the recorded hardware, and a local license-compatible model with
   pinned checksums. Confirm those budgets in the comparison record before
   scoring; a miss on any protected credential regression is disqualifying.
4. Fallback remains the current `regex`/`extended` presets (and operator-supplied
   local `gliner2`/`hybrid` configuration). Any future adoption or integration
   is a separate PR with measured evidence and does not change these defaults.

## Evidence and reproducibility

The reproducible commands and empty measurement table are in
[gliner2-comparison](../test-evidence/gliner2-comparison.md). Model reports must
pin commit, corpus hash, model revision, runtime, hardware, feature flags, and
thread settings before any comparison is recorded. Default CI stays offline.

## Follow-up trigger

Open a new experiment only when usage tallies (#299) or a confirmed corpus gap
show repeatable misses that the deterministic presets cannot cover within the
provisional error budget. Absent that trigger, keep this decision unchanged.
