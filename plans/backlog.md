# Backlog

Only active work, external or approval blockers, and documented residual risks belong here. Every item has machine-checked status metadata. Completed investigations and decisions live in `docs/decisions/`; detailed mutation and fuzz measurements live in `docs/test-evidence/`.

The do-harness task runtime (`.do-harness/agent_state.db`, `do-harness task list`) is the live task record; `plans/tasks.json` is its exported snapshot, not the active backlog. Promote actionable work with `do-harness task add "<title>" --method <name>`. Do not keep completed work in this file.

## External blockers

### Claude Code end-to-end client probe

- **Status**: blocked
- **Blocker**: the recorded Claude Code attempts produced no output or returned `401 Invalid Authentication`; further CLI invocation requires explicit human approval. Agents must not invoke it without that approval.
- **Next action**: with approval, run one non-interactive turn calling `context.inspect` and `context.sanitize`, verify the reply contains only the sanitized placeholder, and update `docs/client-integration.md`.
- **References**: [historical client-probe record](../docs/decisions/2026-11-11-client-e2e-status.md), `AGENTS.md`.

### Homebrew tap activation

- **Status**: blocked
- **Blocker**: The initial formula is in public tap PR [#1](https://github.com/d-oit/homebrew-do-context-shield/pull/1), which is not yet merged. The `HOMEBREW_TAP_TOKEN` repository secret is also not configured, so release preflight will fail closed.
- **Next action**: The maintainer merges tap PR #1 and adds a fine-grained token with Contents read/write limited to `d-oit/homebrew-do-context-shield` as `HOMEBREW_TAP_TOKEN` in `d-oit/do-context-shield`. The next ordinary release can then publish the formula. Do not re-run or overwrite existing v0.2.0 assets.
- **References**: issue #231, [release contract](../docs/releasing.md), and tap PR #1.

## Residual risks

### Glued-only secret occurrences can evade detection

- **Status**: residual-risk
- **Risk**: a credential occurrence that never matches a detector boundary can remain raw; the central redaction postcondition cannot check a value that was never detected. This is an explicit limitation, not an implementation task under the current hold decision.
- **OWASP cross-reference**: This held detection gap is a partial LLM02:2026 coverage item in the [crosswalk](../docs/owasp-llm-2026.md); the current hold decision remains unchanged.
- **Evidence**: the 2026-10-20 workspace mutation re-dispatch recorded zero missed mutants, but mutation scores do not prove security and do not resolve this residual. See the [decision record](../docs/decisions/2026-10-20-glued-only-secret-detection.md) and [mutation/fuzz evidence](../docs/test-evidence/mutation-fuzz-runs.md).
