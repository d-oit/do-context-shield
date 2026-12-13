---
name: plugin-development
description: >
  Implement a new detector, judge, policy, transformer, or vault plugin for do-context-shield.
  Use when asked to "add a detector", "support a new entity type", "customize the policy",
  "add a vault backend", or change what gets detected, judged, decided, transformed, or stored.
license: MIT
metadata:
  author: d-oit
  version: "1.0"
  category: development
  compatibility: Requires the Rust workspace in this repository (Rust 1.88, edition 2024). Heavy model dependencies must stay behind opt-in Cargo features.
  tags: plugin detector policy transformer vault rust
---
## Guides
See references/heuristics.md for distilled heuristics.
## Guides

See [references/heuristics.md](references/heuristics.md) for distilled heuristics.

# Plugin Development Skill

Every runtime capability in `do-context-shield` is replaceable behind a `plugin-api` trait.
Follow this skill to add a new implementation without breaking the privacy boundary.

## Capability map

| Capability | Trait (`crates/plugin-api/src/lib.rs`) | Built-in | Future direction |
|---|---|---|---|
| detection | `Detector::detect` | `detector-regex` (default), `detector-entropy`, `detector-decode`, `detector-extended` (decode-with-regex plus entropy in one pass), `detector-gliner2` (local ONNX NER, `gliner2` feature), `detector-hybrid` (regex + model), `plugin-process` (`detect`) | custom local NER, rules (`docs/plugins.md`) |
| judging | `SemanticJudge::judge` | `judge-heuristics` (reserved-domain and role-address rules), `plugin-process` (`judge`) | local model, hosted judge via process |
| policy | `Policy::plan` | `policy-default`, `policy-matrix` (opt-in jurisdiction adequacy + purpose mapping, `--policy matrix` / `[policy_matrix]`), `plugin-process` (`plan`) | project / enterprise DLP policy |
| transformation | `Transformer::transform` | `transformer-pseudonymize`, `transformer-generalize`, `transformer-mask`, `plugin-process` (`transform`) | redact, encrypt, format-preserving |
| storage | `Vault::get_or_insert`, `Vault::get_or_insert_many`, `Vault::resolve`, `Vault::resolve_many`, `Vault::delete_scope`, `Vault::expire` | `vault-memory`, `vault-json`, `plugin-process` (`vault_get_or_insert`, `vault_resolve`) | SQLite, OS keychain |

## Workflow

1. Read the trait contract in `crates/plugin-api/src/lib.rs` first. Do not change the trait unless the change is genuinely cross-plugin.
2. Create `crates/<name>/` with `Cargo.toml` (workspace inheritance: `version.workspace`, `edition.workspace`, `license.workspace`, `[lints] workspace = true`) and `src/lib.rs`.
3. Register the plugin by logical name in `crates/plugin-registry/src/lib.rs` (`detector()`, `judge()`, `policy()`, `transformer()`, or `vault()`).
4. Select it at the CLI: `--detector`, `--judge`, `--policy`, `--transformer`, or `--vault` with the logical name. Process plugins use `--<capability>-program` plus repeatable `--<capability>-arg` and share `--process-timeout-ms`; file-backed argv lives in `[process_plugins.<capability>]` (`docs/configuration.md`). `gliner2` needs `--model-dir <dir>` and `--vault json` needs `--vault-file <path>`. The pipeline composes as `Detector -> SemanticJudge (optional) -> Policy -> Transformer -> Vault`.
5. Add unit tests in the new crate and extend `crates/privacy-core/tests/` invariants if behavior changes.
6. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets`, `cargo test --workspace`. If the crate has an opt-in feature, also run `cargo check -p <crate> --features <feature>` and `cargo clippy -p <crate> --all-targets --features <feature> -- -D warnings`.

## Hard rules (from AGENTS.md)

- Keep the core provider-agnostic. Never add cloud LLM SDKs to runtime crates.
- Prefer local/CPU implementations. Heavy native dependencies (e.g. ONNX Runtime) must stay behind an opt-in Cargo feature that is off by default, so the base workspace builds light and offline.
- New crates.io dependencies must satisfy `deny.toml` (license allow-list, no wildcards, crates.io-only); note that `cargo deny check` uses default features, so verify feature-gated trees explicitly before release.
- Never log raw sensitive input or vault mappings.
- Use explicit session scopes (`ScopeId`) for mappings.
- Preserve semantic relationships when transforming entities (repeated entity → stable token; detectors drop overlapping candidates through `plugin-api::resolve_overlaps`).
- Secrets are redacted (`Action::Redact`), never pseudonymized.
- Policies receive `ProcessingContext` and may block requests via `Action::Block`.
- Vaults support `delete_scope` and `expire` for lifecycle cleanup. A vault that cannot delete a scope must override `delete_scope` with an error: the trait default fails closed rather than acknowledging a deletion it did not perform. `expire` keeps its no-op default for vaults without a lifetime policy.
- `unwrap()` and `expect()` are forbidden; propagate typed errors (`DetectorError`, `PolicyError`, `TransformError`, `VaultError`).
- Document every `Result`-returning function with an `# Errors` section.
- Keep files under 500 LOC where practical.

## Cross-language plugins

For non-Rust replacements, do not use a dynamic-library ABI. Implement the process protocol in `docs/process-plugin.md` (newline-delimited JSON on stdin/stdout); `crates/plugin-process` already drives detectors, policies, transformers, and vaults that way (`--detector`/`--policy`/`--transformer`/`--vault process` with `--<capability>-program` and repeated `--<capability>-arg` options). A process transformer stays reversible only when the configured vault resolves the placeholders it emits.

## Red flags

- [ ] New dependency on a network client or provider SDK in a runtime crate
- [ ] `println!`/`eprintln!`/`log` of `input`, `original`, `value`, or vault contents
- [ ] Session id ignored or shared across unrelated tasks
- [ ] Overlapping entity spans emitted without `plugin-api::resolve_overlaps` (hand-rolled leftmost-first dedup drops a later span that covers more text, leaving its uncovered tail raw in sanitized output)
