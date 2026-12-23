---
name: harness
description: >
  Map this repository's feedforward guides and feedback sensors, and run the
  self-correction protocol when a computational sensor fires. Use when a sensor
  fails (fmt, check, clippy, test, opencode-egress, loc, shellcheck, hooks, skills,
  skill-evals, backlog, deps, audit, commitlint),
  before committing, or when setting up agent context for a task.
  Triggers: "harness", "sensor fire", "CI failure", "quality gates",
  "self-correction".
license: MIT
metadata:
  version: "2.0"
  tags: harness sensors feedback feedforward self-correction quality
---
## Guides
See references/heuristics.md for distilled heuristics.
## Guides

See [references/heuristics.md](references/heuristics.md) for distilled repository heuristics.

# Harness Skill

Agent = Model + Harness. Feedforward guides (this skill, `AGENTS.md`, `CONTRIBUTING.md`, `plans/methods.json`) prevent errors before coding; feedback sensors (the `do-harness.toml` suite, CI) catch violations after coding. Computational output strictly supersedes LLM self-assessment.

## Feedforward guides

| Guide | Path | Purpose |
|---|---|---|
| Agent contract | `AGENTS.md` | Operating rules, 6-phase workflow, project rules |
| Method catalog | `plans/methods.json` | HTN methods and their sensor gates |
| Invariants | `plans/invariants.json` | Decision headers (invariant/rationale/sensor/category); four normalized categories with evidence rules in `AGENTS.md` → Machine-readable decisions |
| Planning | `.agents/skills/htn-planner/SKILL.md` | Task decomposition |
| Spikes | `.agents/skills/spike-runner/SKILL.md` | De-risking throwaway prototypes |
| Distillation | `.agents/skills/skill-distiller/SKILL.md` | Turning recoveries into guides |
| Skill authoring | `.agents/skills/skill-creator/SKILL.md` | Structure gate and eval fixtures |
| Product skills | `.agents/skills/private-data/SKILL.md`, `.agents/skills/plugin-development/SKILL.md` | Agent-facing usage and plugin development |
| Privacy boundary | `.agents/skills/fail-closed-boundary/SKILL.md` | Stage ownership, validation, and fail-closed tests |
| Active backlog | `plans/backlog.md` | Actionable work, external blockers, and residual risks only |
| Historical records | `docs/decisions/`, `docs/test-evidence/` | Dated decisions and detailed run evidence, outside the active list |

## Feedback sensors

`do-harness.toml` is the canonical executable definition: every sensor's `argv` and every signal set live there and nowhere else. The table below is the stage/fix-hint map — `scripts/check-skills.sh` fails if a row's command or stage drifts from the config, so change the config first, then mirror it here.

| Sensor | Command | Stage | Fix hint |
|---|---|---|---|
| fmt | `cargo fmt --all -- --check` | pre-commit, CI | `cargo fmt --all` |
| check | `cargo check --workspace` | pre-commit, CI | fix the compile error |
| clippy | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | pre-push, CI | fix the lint; no `unwrap()`/`expect()`; document `Result` fns with `# Errors` |
| test | `cargo test --workspace` (`--all-features` in CI) | pre-push, CI | fix the test; update it first when behavior changes intentionally |
| opencode-egress | `bash scripts/check-opencode-egress.sh` | verification, CI | build the CLI, install pinned Bun dependencies, then typecheck and exercise the local adapter against the sanitizer and loopback fake provider |
| loc | `bash scripts/check-loc.sh` | pre-commit, CI | decompose at 450 LOC; extract a module or a `<module>_tests.rs` |
| shellcheck | `bash scripts/check-shellcheck.sh` | pre-push, CI | fix the finding (SC2059: keep `printf` format strings constant, values as arguments) |
| ci-auto-retry-macos | `python3 tests/test_ci_auto_retry_macos.py` | verification, CI | fix the classification or hermetic fixture; never widen the retry to genuine failures, forks, superseded runs, or later attempts |
| hooks | `bash scripts/check-hooks.sh` | pre-push, CI | mirror the new sensor in the hand-written hook, make `.githooks/*` executable, or unpick the double hook mode (`core.hooksPath` vs `.git/hooks`) |
| skills | `bash scripts/check-skills.sh` | `verification` set, CI | fix frontmatter/evals; see skill-creator |
| skill-evals | `bash scripts/check-skill-evals.sh` | verification, CI | Fix the failing graded assertion or fixture; do not bless a failure |
| shared-skills | `bash scripts/check-shared-skills.sh` | verification, CI | fix export contract manifest or adopter pin drift; see check-shared-skills.sh |
| deps | `bash scripts/check-deps.sh` | pre-push, CI | license allow-list, crates.io only, no wildcards, and the offline ban list (`Cargo.lock` must contain no network client, TLS stack, or hosted-model SDK); check feature-gated trees explicitly |
| audit | `bash scripts/check-audit.sh` | CI | resolve or document the advisory in `deny.toml` / `.cargo/audit.toml` |
| publish-order | `bash scripts/check-publish-order.sh` | pre-push, CI | add the missing crate to `ORDER` in `scripts/publish-crates.sh`, after its dependencies |
| release-preflight | `bash scripts/check-release-preflight.sh` | verification, CI | verify versions, metadata, package-root README metadata/file/archive inclusion, package surface whitelist, and publish order; use `--check-registry` for exact crates.io package/version verification |
| fuzz-check | `bash scripts/check-fuzz.sh` | verification | check the detached fuzz workspace through its manifest path; the same script backs the separate CI job |
| security-regression | `bash scripts/check-security-regression.sh` | verification, CI | update the dependency map or run full verification on unknown/global paths |
| backlog | `bash scripts/check-backlog.sh` | verification, CI | keep only active work, blockers, and residual risks; preserve local links |
| commitlint | `bash scripts/check-commitlint.sh` | commit-msg hook, `verification` set | conventional commit with a type prefix; PR titles are enforced separately by `commitlint.yml` |
| structure | `python3 scripts/validate-structure.py` | CI | restore required files; remove unwrap/expect; shrink files |
| deny | `cargo deny check` | CI | dependency policy (`deny.toml`) |
| mcp-conformance | `bash scripts/check-mcp-conformance.sh` (MCP Inspector + stdio fixtures; pinned Node 22 / inspector 2.13.0) | CI | keep Node and the inspector version pinned; see `docs/client-integration.md` |
| secret-scan | gitleaks (`.github/workflows/secret-scan.yml`) | CI | remove and rotate the secret |

Changed-only gate: `do-harness verify --changed --set verification`; preview with `do-harness explain --set verification --changed`. Signal-set names and membership are defined only in `do-harness.toml`. The full local verification set includes the detached fuzz workspace; CI runs its configured set unfiltered and adds a JSON sensor-selection summary, while fuzz also runs as a separate CI job. The always-on `security-regression` sensor checks `plans/security-regression-map.json` against the actual selected sensors; global, unknown, ambiguous, renamed-out, or under-selected paths run full verification. A tool that is unavailable prints `SKIP:` and is reported as WARN, never as a silent pass; under `--strict` a warn is not a pass.

## Self-correction protocol

1. Read the full error message.
2. Classify: fmt / compile / lint / test / supply-chain / structure / skills.
3. Apply the minimal fix — do not refactor unrelated code.
4. Re-run that sensor only (`do-harness verify --only <name>`).
5. Commit only when green; for an intentional behavior change, update the test first.

## Fail-fast policy

The same subtask failing a sensor 3 consecutive times halts: record the signature with `do-harness verify --record`, inspect it with `do-harness errors list --format json`, and resolve the underlying defect before re-running. `do-harness task done <id>` refuses until the method's named sensor has an ok beat.

## Steering loop

A sensor firing more than twice in one task is a feedforward-guide defect. Update the matching guide (this skill, `AGENTS.md`, a project skill) with the generalized heuristic — `.agents/skills/skill-distiller/SKILL.md` carries the procedure, and `do-harness distill --from-strikes --dry-run` shows what a recorded strike would scaffold. The loop closes: sensors fire -> guides update -> sensors fire less.

## Gotchas

- Never trust LLM self-assessment over a computational sensor's exit code.
- `ci-auto-retry-macos` treats an empty macOS `steps` list as necessary but not sufficient: branch/head freshness, same-repository ownership, the attempt cap, every other job, and readable API facts must also pass; missing facts fail closed.
- Merge discipline: `main` requires `CI Success` on an up-to-date branch, and the check is bound
  to the PR's merge commit — auto-merge never updates a `BEHIND` head, so run
  `scripts/update-pr-branches.sh` before each merge and re-run it after every merge (see
  `AGENTS.md` → "Pull-request merges"). Arm auto-merge (`--auto`) only while no review comment or
  review is unanswered: it waits for CI, never for comments.
- Never weaken or delete the sensor that fired; fix the cause.
- Every publishable crate needs a README inside its package root, `package.readme` set to it, and the README included when `package.include` is explicit. `release-preflight` checks the file and `cargo package --list`; a workspace-root README is outside each crate archive.
- After publishing a CLI, install the exact crates.io version in a fresh
  `CARGO_HOME` and `CARGO_TARGET_DIR`, then run `--version`, `doctor`, and the
  normal zero-leak smoke against that installed binary; a workspace-built
  binary does not verify the registry artifact. If publication is intentionally
  skipped, state it in the workflow summary and keep binary release available.
- The optional `scripts/check-release-preflight.sh --check-registry [tag]` verifies every version from the publish order against crates.io; missing versions and registry/network errors fail. `scripts/publish-crates.sh --dry-run` is a rehearsal, not a completeness check.
- `.do-harness/` (state database, evidence) and `target/` are gitignored local state — never durable evidence, never committed.
- `do-harness status` compares the *uncommitted* workspace and config fingerprints, not HEAD: after a pull, merge, rebase, or commit, re-run the sensor set before quoting `status` as current (observed in 0.1.1: evidence recorded at one commit stayed "current" after a source change was committed). CI is unaffected — `verify` and `status` run in the same checkout.
- `do-harness eval` needs `.agents/skills/skill-creator/scripts/quick_validate.py` (dependency-free, no PyYAML) in its sandbox, and `--strict-fixtures` rejects thin datasets; grader drift requires an explicit `--bless`. A *failed graded assertion*, however, still exits 0 (only the per-skill `pass_rate` drops) and `--format json` produced no output in 0.1.1 — so the `skill-evals` sensor wraps the command (`scripts/check-skill-evals.sh`) and fails on any verdict that is not `structure=ok evals=<n>/<n> fixture=ok`; never `--bless` a failure. An attempt that prints no verdict line at all (the evaluation never ran) is retried once — that cannot be a graded failure, since graded and structural outcomes always carry `evals=…` — while a verdict with `evals=<n>/<m>`, `n<m` fails immediately.
- When a CI job or agent loop runs `do-context-shield verify --path` on a large tree, request `--summary` so the report stays aggregate-only (threshold, totals, coverage, verdict; no per-file records or skip list). Rerun locally without `--summary` (optionally with `--ext` or a narrower root) to see which document failed or was skipped; statuses stay 0/1/2/3 and incomplete coverage still exits 3 under `--fail-on none`.
- Feature-gated crates (`--features gliner2`) are not covered by the default suite: run the feature build explicitly. The Linux `Test` job provisions the pinned ONNX Runtime (1.28.0, cached) and sets `DO_HARNESS_REQUIRE_ORT=1` so the runtime-backed tests cannot silently skip there; locally, set `ORT_DYLIB_PATH` (see `docs/plugins.md`) to make them run.

## References

- Sensor wiring: `do-harness.toml`, `.github/workflows/ci.yml`.
- Contributor workflow: `CONTRIBUTING.md`. Project rules: `AGENTS.md`.
