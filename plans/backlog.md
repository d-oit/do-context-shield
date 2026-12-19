# Backlog

Only active work, external or approval blockers, and documented residual risks belong here. Every item has machine-checked status metadata. Completed investigations and decisions live in `docs/decisions/`; detailed mutation and fuzz measurements live in `docs/test-evidence/`.

The do-harness task runtime (`.do-harness/agent_state.db`, `do-harness task list`) is the live task record; `plans/tasks.json` is its exported snapshot, not the active backlog. Promote actionable work with `do-harness task add "<title>" --method <name>`. Do not keep completed work in this file.

## Active work

### Maintenance review window (#299)

- **Status**: active
- **Window**: 2026-12-18 to 2027-02-16; the review date does not authorize archival.
- **Progress**: safety/correctness work #283–#287, #290, #294, #295, and #296 is implemented through PRs with evidence tests. #297 (GLiNER2/hybrid comparison) and #298 (combined identifiers) are deferred by decision records because no recurring usage gap is confirmed.
- **Follow-ups**: use the current CLI/MCP on ordinary coding tasks (trace preparation, sanitized diffs, generated-output checks) and keep a local weekly aggregate tally of eligible tasks, uses, useful catches, misses, broken context, restore failures, bypass reasons, and maintenance time. Publish aggregate counts only; no telemetry, project names, raw prompts, credentials, paths, or vault records. On 2027-02-16 summarize and record the decision in `docs/decisions/` with evidence in `docs/test-evidence/`; keep #297/#298 deferred unless a repeated gap appears.
- **References**: [GLiNER2 comparison evidence](../docs/test-evidence/gliner2-comparison.md), [combined-identifier decision](../docs/decisions/2026-12-19-defer-combined-identifiers.md), [extended-preset quality evidence](../docs/test-evidence/extended-preset-quality.md).

## External blockers

### Claude Code end-to-end client probe

- **Status**: blocked
- **Blocker**: Earlier Claude Code attempts returned empty output or `401 Invalid Authentication`. A user-approved 2026-12-07 invocation with Claude Code 2.1.251 connected the strict local MCP server and exposed only `context.inspect`/`context.sanitize`, but the API returned `authentication_failed` (HTTP 403) on eight retries; no assistant or tool events occurred, and the process timed out with exit 124 after 90 seconds. Valid local Claude Code authentication is still required.
- **Next action**: after authentication is working, obtain fresh explicit approval and run one synthetic non-interactive turn calling both tools; verify the reply is only the sanitized placeholder.
- **References**: [historical client-probe record](../docs/decisions/2026-11-11-client-e2e-status.md), `AGENTS.md`.


## Residual risks

### Glued-only secret occurrences can evade detection

- **Status**: residual-risk
- **Risk**: a credential occurrence that never matches a detector boundary can remain raw; the central redaction postcondition cannot check a value that was never detected. This is an explicit limitation, not an implementation task under the current hold decision.
- **OWASP cross-reference**: This held detection gap is a partial LLM02:2026 coverage item in the [crosswalk](../docs/owasp-llm-2026.md); the current hold decision remains unchanged.
- **Evidence**: the 2026-10-20 workspace mutation re-dispatch recorded zero missed mutants, but mutation scores do not prove security and do not resolve this residual. See the [decision record](../docs/decisions/2026-10-20-glued-only-secret-detection.md) and [mutation/fuzz evidence](../docs/test-evidence/mutation-fuzz-runs.md).

### Free-form developer metadata in pasted content stays raw

- **Status**: residual-risk
- **Risk**: internal hostnames, private remote names, HOME paths, cloud account IDs, and non-secret CI variables inside pasted traces are not default detector rules. Broad path/host scanning would remove useful source locations and needs utility and false-positive evidence before becoming a default; tool-added file names are separated through `--redact-paths`.
- **Mitigation**: detected emails/keys/assignments are redacted; relative source locations, path separators, and stack line numbers survive. Shared `--path` output should use `--redact-paths` or `verify --path --summary`.
- **Evidence**: [developer-metadata channel matrix](../docs/architecture.md#developer-metadata-channel-matrix), `crates/do-context-shield-cli/tests/cli_developer_metadata.rs`.

### Ambiguous shapes need a label or a checksum

- **Status**: residual-risk
- **Risk**: the `phone`, `credit_card`, `passport`, and `date_of_birth` candidates are admitted only with an extra property, so the excluded values stay raw. Not reported: an unseparated 9-to-15 digit run without a `+` (for example `4155550123`), a passport number with no label within 48 bytes, a date with no birth label within 48 bytes, and a second nearby date that shares one birth label. A user can always correct a missed value by adding a label, but the detector does not guess.
- **Why it stays**: each shape is also an ordinary identifier — a tax number, a padding run, an order reference, or a release date. Reporting them all put two false positives on the quality corpus and would have reported a padded digit run as a card.
- **Evidence**: measured on corpus revision `dcs-detector-quality-v6` (33 cases): 0 false positives in `regex`, `decode`, `entropy`, and `extended`; recall 0.929 / 0.933 / 1.000 / 0.938. Every gate has a graded positive and negative case. See the [decision record](../docs/decisions/2026-12-14-shape-gate-tradeoffs.md) and [quality evidence](../docs/test-evidence/extended-preset-quality.md).
