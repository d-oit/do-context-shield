# GLiNER2 and hybrid comparison — reproducibility and unmeasured baseline

Issue #297 compares optional local GLiNER2/hybrid inference with the
deterministic `regex`, `decode`, `entropy`, and `extended` presets. This record
pins the commands and fields to collect. **No model weights or ONNX Runtime are
available in this environment, so every model metric below is unmeasured; an
empty result is not a passing score.**

## Reproducible commands

```bash
# Deterministic baseline on the synthetic corpus (offline, no model):
cargo test -p do-context-shield --test detection_quality -- --nocapture

# Model-mode path check without weights (must skip the model tests):
cargo test -p do-context-shield --features gliner2 --test detection_quality

# Scored model/hybrid run only when a local model and runtime are supplied:
export ORT_DYLIB_PATH=/absolute/path/to/libonnxruntime.so
export DO_CONTEXT_SHIELD_QUALITY_MODEL_DIR=/absolute/path/to/local-model
export DO_CONTEXT_SHIELD_QUALITY_MODEL_VERSION='model-name@revision'
cargo test -p do-context-shield --features gliner2 \
  --test detection_quality -- --nocapture
```

Inspect `crates/do-context-shield-cli/src/pipeline.rs` for the exact hybrid
composition before recording a run. Do not download a model or call a remote
service in CI.

## Fields to pin

- commit SHA; `quality/corpus/v1.json` revision and SHA-256;
- model name/revision and checksum, tokenizer/config/runtime-config hashes;
- ONNX Runtime library version, feature flags, hardware CPU/RAM, thread count;
- cold start separate from warm p50/p95; peak RSS; disk footprint;
- repetitions and variability; unsupported label kinds reported separately.

## Measurement table

| Mode | Cold start | Warm p50/p95 | Peak RSS | Disk | Precision/recall by kind and language | Residual disclosure (#294) / unnecessary edits | Status |
|---|---|---|---|---|---|---|---|
| `regex` | not required | not required | not required | built-in | measured on synthetic corpus in [`extended-preset-quality.md`](extended-preset-quality.md) | measured baseline in [`residual-disclosure.md`](residual-disclosure.md) | deterministic baseline |
| `extended` | not required | not required | not required | built-in | measured on synthetic corpus in [`extended-preset-quality.md`](extended-preset-quality.md) | measured baseline in [`residual-disclosure.md`](residual-disclosure.md) | deterministic opt-in baseline |
| `gliner2` | unmeasured | unmeasured | unmeasured | unmeasured | unmeasured | unmeasured | blocked on local weights/runtime |
| `hybrid` | unmeasured | unmeasured | unmeasured | unmeasured | unmeasured | unmeasured | blocked on local weights/runtime |

Credential regressions are recorded separately from entity recall: an entity
recall improvement does not offset a protected credential regression.

## Decision

Retain the current deterministic defaults and opt-in local model paths; defer
scoring until usage shows a recurring gap that the presets cannot cover. See
[defer-gliner2-comparison](../decisions/2026-12-19-defer-gliner2-comparison.md).
