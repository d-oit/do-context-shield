# Release Contract and Automation

This document defines the release distribution contract, release verification rules, and automated workflows for `do-context-shield`.

## Distribution Channels

`do-context-shield` supports four release distribution paths:

1. **crates.io**:
   - Source-based installation via `cargo install do-context-shield`.
   - All 18 workspace crates published bottom-up in topological dependency order.
   - Idempotent publish workflow skips already-published versions.

2. **cargo-binstall**:
   - Prebuilt binaries for Linux x86_64, macOS Intel/Apple Silicon, and Windows x86_64.
   - The published CLI crate carries the package URL/format metadata and the minisign public key.
   - The release workflow signs each binary archive; `cargo-binstall --only-signed` rejects unsigned downloads.
   - Existing crates.io versions are immutable; Binstall support starts with the first version published with this metadata.

3. **GitHub Release binaries**:
   - Pre-compiled executable archives attached to version tags (`v*.*.*`).
   - Releases produced by the updated workflow include `SHA256SUMS` and detached minisign signatures (`<archive>.sig`).
   - Supported targets: `x86_64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, and `x86_64-pc-windows-msvc`.

4. **Homebrew tap**:
   - The public `d-oit/homebrew-do-context-shield` tap contains the formula; installation requires no credentials.
   - A workflow in the tap repo checks the latest stable public release daily, or on manual dispatch, and opens or refreshes a formula-update PR using the tap repo's own `GITHUB_TOKEN`.
   - The tap-side workflow reads the public release's `SHA256SUMS` and needs only `contents: write` and `pull-requests: write` in the tap repo; no cross-repository PAT or secret is required.
   - The formula installs the prebuilt binary and verifies its SHA-256 checksum.

### Release publisher credentials

The source release workflow requires only the `BINSTALL_SIGNING_SECRET_KEY` repository Actions secret:

- `BINSTALL_SIGNING_SECRET_KEY`: passwordless minisign private key. Its matching public key is committed in `crates/do-context-shield-cli/Cargo.toml`; the signing step verifies every generated signature before upload.

Never print or log the signing secret. Rotate it by changing the CLI crate's public key and the Actions secret together; old published crate versions retain their original verification key.

## Release Preflight Verification

Before publication, the release automation enforces preflight verification (`scripts/check-release-preflight.sh`):

- **Tag Matching**: The tag version (e.g. `v0.1.0`) must match `[workspace.package].version` in `Cargo.toml`.
- **Workspace Version Agreement**: Every workspace crate under `crates/` must share the exact workspace package version.
- **Metadata Completeness**: Every published crate manifest must contain `description`, `license`, and `repository`.
- **Topological Order**: `scripts/publish-crates.sh` must maintain a complete and topologically valid publishing order (`scripts/check-publish-order.sh`).
- **Package Surface Hygiene**: Every workspace crate must satisfy `cargo package --list` without error.

- **Registry completeness (opt-in)**: `scripts/check-release-preflight.sh --check-registry [vX.Y.Z]` checks the exact package/version set in `scripts/publish-crates.sh` against the crates.io API. Missing versions and registry/network failures fail the check; without the flag, preflight remains local-only. `scripts/publish-crates.sh --dry-run` is a publication rehearsal, not proof that every expected version is present.
- **Release tag binding**: `tests/test_release_guard.py` (run offline by preflight) verifies that the requested tag resolves to a single peeled commit, that a dispatch from another revision never reads that revision's sources, and that GitHub publication creates or uploads only missing assets without replacing existing signed files.

## Release Smoke Testing

Release candidate binaries are tested before publishing assets (`scripts/smoke-test-release.sh`):

1. Binary execution and `--version` output.
2. `inspect` processing with synthetic sensitive data.
3. `sanitize` with session scoping and local vault.
4. **Zero-Leak Assertion**: Verifies that raw sensitive input values are never written to stdout, stderr, or log outputs during sanitization.
5. `restore` functionality from vault file.
6. `mcp-stdio` JSON-RPC tool calls over stdio.
7. After the registry publish job succeeds, a separate job installs the exact release version from crates.io in a temporary `CARGO_HOME`, checks `--version` and `doctor`, then runs the existing synthetic zero-leak sanitize/restore smoke against that installed executable. This verifies the published package rather than only the workspace binary.
8. If a manual dispatch explicitly disables crate publication, the workflow summary records the skip and the registry-install smoke is skipped; GitHub binary releases remain enabled.

## Cutting a release

The ordinary path is automatic. A push to `main` first runs the `CI` workflow;
only the successful run for the exact current `main` commit can start
`auto-release.yml`. After at least three release-worthy commits since the last
published release, it derives the next version from the conventional commits
and opens — or refreshes — a `chore(release): vX.Y.Z` pull request that applies
it. A maintainer may dispatch the workflow with `force=true` to release a
smaller batch, but the exact main commit must still have a successful CI run.

`scripts/release-manager.sh` is the single source of truth for the derivation
and the bump. `status` reports it, `next` emits it as JSON, `eligible` applies
the batch threshold, and `prepare <version>` applies the bump to the managed
manifest surface: `[workspace.package].version` in `Cargo.toml` (every member
crate inherits it through `version.workspace = true`), the intra-workspace
path-dep requirement pins in `[workspace.dependencies]` (cargo reads them as
`^<version>` ranges, so a minor or major bump that skipped them would leave
the tree unresolvable), and `Cargo.lock`. The
derivation is pinned by `--self-test`, a hermetic control suite that runs in a
throwaway repository with no network and no real cargo; `--e2e` is the opt-in
integration half, running the real `prepare` in a scratch `git worktree` and
asserting the bumped tree still resolves under `cargo metadata --locked`.

The bump pull request is opened by `github-actions[bot]`, so GitHub queues its
`pull_request` workflows as `action_required` until a maintainer approves them:
the pull request then shows `BLOCKED` with no failing check. Approve them with
`bash scripts/approve-release-runs.sh --branch release/vX.Y.Z` (`--dry-run`
prints the plan). It approves only held runs on the current head of a
`release/*` branch, only for the release-gate workflows (`CI`, `Commitlint`,
`Release Drafter`, `Secret scan`), and only when the triggering actor is
`github-actions[bot]`; any other held run is the human review that gate exists
for, and is reported rather than approved.

Refreshing means the branch *and the body* are brought up to date (the body
carries the derived version, the bump class, the basis tag, and the commit
count, so it must not age), and any open automation-owned
`release/v<major>.<minor>.<patch>` pull request that no longer matches the
current derivation is closed with a comment naming the surviving proposal. The
sweep matches that full shape only, so a differently-shaped human branch
(`release/v2-docs`) is never touched. Merging the bump pull request puts the
version on `main`; the next green CI run lets `ship` tag `vX.Y.Z` and dispatch
the release pipeline. The version is derived, not hand-picked: to override it,
edit the version in the open pull request and merge before new commits land on
`main` re-derive and force-push the branch.

### Bump policy

The highest applicable bump for the commit range since the last release tag
determines the version. The batch threshold (three release-worthy commits)
controls when a proposal is opened.

| Commits since the last tag | Bump |
|---|---|
| any range while the version is `0.0.x` (a breaking change included) | patch |
| `!` subject or a `BREAKING CHANGE:`/`BREAKING-CHANGE:` footer | major at >= 1.0, minor at 0.x |
| `feat` | minor (except the `0.0.x` rule above) |
| `fix`, `perf` | patch |
| a subject that is not a conventional commit | patch |
| docs, chore, test, refactor, ci, build, style, revert | nothing on its own |
| a merge commit | nothing — the log is read with `--no-merges`, so a merge subject is never classified |
| a rename of a shipped surface (a published crate manifest, `crates/plugin-api/src`, `crates/do-context-shield-cli/src`, the sensor config `do-harness.toml`, or the published example config) with no `Rename-Confirmed:` trailer and no breaking marker in the range | `held-rename`: auto-release proposes nothing until a human confirms; once confirmed it is breaking → major at >= 1.0, minor at 0.x |
| the same rename confirmed by a `Rename-Confirmed:` trailer or a `!`/`BREAKING CHANGE:` marker | breaking → major at >= 1.0, minor at 0.x |
| an internal rename (tests, docs, plans, examples, scripts, adapters, quality, fuzz, benchmarks) | nothing on its own |

Under [SemVer 2.0.0 §4](https://semver.org/spec/v2.0.0.html), version zero is
initial development. This project uses `0.(y+1).0` for features and breaking
changes. The proposal flags breaking changes declared in the commit range;
document the migration steps in the **Breaking changes** section of the release
notes. The declaration of a stable public API at `1.0.0` remains a deliberate
decision.

A tag is not a finished release: `ship` creates the tag, and the crates.io
packages and the GitHub Release follow in `release.yml`. The derivation is
told which tags have a *published* release (`--published`), and a basis tag
missing from that list derives `bump=pending-release` — the missing step is
finishing that release, so no new version is proposed on top of it.

### Recovery

A tag run executes the workflow file from the tagged commit; a tagged dispatch
executes the workflow file from the dispatched ref but resolves the requested
tag once to its peeled commit and checks out that commit for every product step
(preflight, build, signing, registry publication and smoke). A `release.yml` fix
can therefore be applied to an already-pushed tag without moving it: `gh workflow
run release.yml --ref main -f tag_name=<tag>` runs the fixed file on `main`
against the tagged commit. Only the workflow's control script
(`scripts/release_guard.py`) is fetched from the workflow revision; product
sources and scripts always come from the tag commit. `ship` also detects a tag
without a GitHub Release and dispatches that recovery itself.

Retry a failed release by re-running the failed jobs of that same run (or
dispatching again for the same tag after a fix). Existing signed assets are
never replaced:

- **Same-run retry:** the signed bundle (`signed-<sha>`) produced by
  `sign-binaries` is reused by `publish-github-release`, so a failed
  publication retries the actual signed bytes rather than re-signing them.
- **Existing GitHub Release:** `publish-github-release` verifies every archive,
  signature and `SHA256SUMS` digest against the downloaded bundle. Identical
  assets make the step a no-op; a missing file uploads only the missing files.
  A different digest for an existing filename is a terminal conflict that
  names the file; nothing is deleted, clobbered or rewritten.
- **crates.io:** `publish-crates-io` runs only after `publish-github-release`
  succeeds. If GitHub publication fails, the registry job is blocked and the
  summary reports its result, not an intentional opt-out. A failed registry
  publication is retried without touching the GitHub Release.

Re-cut the tag (delete it, re-create it on the fixed commit, push it) only when
the version itself must be replaced: a version that has already shipped cannot
be replaced, only followed by a new one.

### Releasing by hand

A release that no commit implies is applied by hand: run
`bash scripts/release-manager.sh next` to confirm the derivation, then
`bash scripts/release-manager.sh prepare <version>`, commit
`chore(release): v<version>` on a branch, and open a pull request to `main`.
Merging it lets the automatic `ship` path tag and release it — never push a
`v*.*.*` tag directly.

## Triggering a Release

Releases are boundary-gated and maintainer-reviewed:

1. Merge approved PRs into `main`. `CI` gates every merge; Release Drafter
   automatically updates draft release notes.
2. After the batch threshold is reached, `auto-release.yml` opens the version
   bump pull request (see "Cutting a release" above). A maintainer approves its
   held runs and merges it.
3. The merge puts the version on `main`; after the next green CI run,
   `auto-release.yml` (`ship`) tags `vX.Y.Z` — the tag must equal the workspace
   `[workspace.package].version`, and the release preflight fails otherwise.
4. The `.github/workflows/release.yml` workflow executes:
   - Runs `check-release-preflight.sh v0.1.0`.
   - Compiles release binaries across supported platforms.
   - Executes `smoke-test-release.sh` against compiled binaries.
   - Generates `SHA256SUMS`, signs each archive with minisign, and verifies the signatures before uploading archives and `.sig` files.
   - Publishes the crates bottom-up with `scripts/publish-crates.sh` using **crates.io trusted publishing**: the job requests `id-token: write`, exchanges the GitHub OIDC token with `rust-lang/crates-io-auth-action`, and passes the short-lived token to the script. No long-lived `CARGO_REGISTRY_TOKEN` secret is stored in the repository.

Separately, the tap-side scheduled updater polls the latest public release and opens or refreshes a formula PR. Dispatch it manually after publication for an immediate update.

### Trusted publishing setup

Trusted publishing is configured per crate on crates.io for this repository and the `release.yml` workflow; it needs no repository secret. The publish job's `id-token: write` permission and the `rust-lang/crates-io-auth-action` step provide a short-lived token. **The first publish of a new crate must use a registry token** (`cargo login` locally, then `scripts/publish-crates.sh`), because crates.io can only accept a trusted-publisher configuration once the crate exists. Configure the trusted publisher for each new crate after that first publish.

`scripts/setup-crates-io-trusted-publishers.sh` does that configuration idempotently from the same `cargo login` credentials: it derives the crate list from `scripts/publish-crates.sh --list-crates`, surveys the crates.io trusted-publishing API, and registers the missing publisher (`d-oit/do-context-shield`, `release.yml`, no environment) only when absent. `--dry-run` surveys without writing. The token needs the trusted-publishing scope and ownership of every crate; its value is never printed. All 21 release crates are registered (verified 2026-12-19: the 18 crates configured on 2026-11-09, `do-context-shield-detector-entropy` (config id 43439) and `do-context-shield-detector-decode` (config id 43440) bootstrap-published with the `v0.3.0` release, and `do-context-shield-detector-extended` bootstrap-published with the `v0.5.0` release).

The publish job checks the registry first and skips the OIDC exchange when every workspace version is already published, so re-running a release whose crates are live is green. `CARGO_REGISTRY_TOKEN` still overrides the credentials stored by `cargo login` when publishing locally.

A manual dispatch can opt out of publishing explicitly when the first publish of a new crate was done locally:

```bash
gh workflow run release.yml --ref main -f tag_name=v0.1.0 -f publish_crates=false
```

Tag pushes always publish; `publish_crates` only applies to `workflow_dispatch`.
