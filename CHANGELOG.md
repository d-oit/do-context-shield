# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Completed the #324 acceptance criteria for compact tokens: added `compact_placeholder_from_entropy` to `plugin-api` for deterministic token formatting in tests; refactored `MemoryVault` and `JsonVault` collision retry into testable `mint_compact_unique`/`mint_compact_unique_locked` methods with deterministic collision fixtures; added privacy-core compact restore tests (round-trip, scope isolation, fabricated tokens, malformed/nested shapes, mixed legacy+compact restore, scan-budget, forget, duplicate tokens, constant token length across kind sizes); added a `compact_token_sizes` criterion benchmark reporting measured token character counts for legacy vs compact across kind lengths and a representative multiword-pseudonym conversation (#324, acceptance-criteria completion — deterministic collision fixtures, privacy-core restore tests, benchmark).

- Wired the opt-in compact token format into the CLI and MCP server: `--vault-compact` / `--no-vault-compact`, the `[vault] vault_compact` configuration key, and `DO_CONTEXT_SHIELD_VAULT_COMPACT` select compact minting (`__DO_PRIVATE_<16_HEX>__`, 31 chars) for the memory, JSON, and process vaults, with the usual CLI > environment > file > default precedence and a `vault_compact` entry in the `config` report. Both token families keep resolving, so persisted mappings are never rewritten or invalidated (#324, CLI wiring — the acceptance-criteria benchmark remains a follow-up).

- Added opt-in compact token minting to `JsonVault` via `with_compact(true)`: compact tokens (`__DO_PRIVATE_<16_HEX>__`, 31 chars) are minted with collision retry instead of the legacy kind-tagged format. Both formats resolve through the same vault regardless of the mode it was opened with — a legacy-mode vault resolves compact tokens and vice versa (#324, vault-json support — process vault support is a follow-up).

- Added opt-in compact token negotiation to `ProcessVault` via `with_compact(true)`: insert requests (`vault_get_or_insert`, `vault_get_or_insert_many`) then carry an optional `"token_format":"compact"` field asking the child to mint compact tokens (`__DO_PRIVATE_<16_HEX>__`, 31 chars). The field is omitted entirely by default, so existing children see byte-identical requests; the child owns token policy, so children that honor the field mint compact tokens and children that ignore it keep their usual format, with the host's shape and resolve round-trip verification identical for both families (#324, process vault support — CLI/privacy-core wiring is a follow-up).

- Migrated the MCP `context.sanitize_batch` handler to `PrivacyPipeline::sanitize_batch`: when the configured vault supports batch transactions (`MemoryVault`), all inserts are staged and only committed when every item succeeds — a failure on any item aborts the batch atomically. Vaults without transaction support (`JsonVault`, `ProcessVault`) fall back to sequential sanitization (#323, MCP handler migration).

- Added atomic batch sanitization: `PrivacyPipeline::sanitize_batch` stages all vault inserts via a new `Vault` transaction protocol (`supports_batch`/`begin_batch`/`commit_batch`/`abort_batch`). When any item fails, `abort_batch` discards all mappings created during the batch while preserving pre-existing ones. `MemoryVault` implements snapshot-based staging; vaults without support fall back to sequential sanitization with no atomicity promise (#323, foundation — JSON vault and process vault transaction support are follow-ups).

- Added opt-in validated `get_or_insert_many` batch support to `ProcessVault` via `with_batch_insert(true)`: one round trip per batch with strict per-result validation — scope, kind, and original must match the request at the same index; cardinality mismatches, wrong keys, invalid tokens, duplicate tokens across different values, and unstable tokens for repeated keys all fail closed. Default remains sequential for backward compatibility with existing process vault children (#321).

- Added opt-in compact placeholder token format (`__DO_PRIVATE_<16_HEX>__`, 31 chars vs 39+ for legacy) alongside the legacy kind-tagged format. New `is_compact_placeholder_token`, `is_any_minted_placeholder_token`, and `mint_compact_placeholder` functions in `plugin-api`. `MemoryVault` gains `with_compact(true)` for opt-in compact minting with collision retry. Both formats resolve through the same vault; kind is stored in the mapping rather than embedded in the token (#324, foundation — vault-json and process vault support are follow-ups).

- Added segmented (v2) canary markers for multi-part output attestation: `canary_token_v2`, `canary_marker_v2`, and `verify_canary_v2` bind each segment to a host-generated request id, segment index, and total segment count. Verification returns typed `SegmentedVerification` errors (Incomplete, Duplicate, InvalidTag, WrongRequest, WrongTotal, Malformed, LegacyOnly, TooManyMarkers) instead of an ambiguous boolean. Legacy v1 markers are detected but cannot satisfy a v2 verification (#325, foundation — adapter integration is a follow-up).

- Extended segmented (v2) canary markers with order verification and content binding (#325). `verify_canary_v2` now detects out-of-order markers (`SegmentedVerification::OutOfOrder`) — reordering is not accepted by sorting. New `canary_v2_bound` module adds `canary_token_v2_bound`, `canary_marker_v2_bound`, and `verify_segments_v2_bound` for partition-based verification where each marker's HMAC additionally binds a SHA-256 hash of the segment content (`SegmentedVerification::ContentMismatch` on tampering). New `Segment` struct carries index + content for exact partition verification. Added `MAX_SEGMENT_CONTENT_BYTES` (1 MiB) bound. New `fuzz_canary_v2` target covers malformed framing, replay/reorder, and segment-count bounds. Documentation added: `docs/invariants.md`, `docs/security-model.md`, `docs/client-deployment.md`, and `docs/decisions/2026-12-30-opencode-egress-canary-v2.md` (adapter declines keyed integration with recorded rationale).

- Added opt-in persistent worker mode for process plugins (detector and vault): one child process serves multiple correlated requests with `request_id` matching, a `hello` version/capability handshake at spawn, fail-closed permanent failure on any protocol violation, and bounded process-tree cleanup on drop. One-shot remains the default; there is no silent fallback (#322).

- Added the bounded, session-scoped `context.sanitize_batch` tool and OpenCode chunked batching, reusing the existing sequential privacy pipeline. Added allowlisted `regex`/`extended` adapter selection and bounded idle/deleted-session retention that rejects active-work eviction and unresolved revocation expiry.

### Fixed

- Updated `field-offset` from yanked `0.3.6` to `0.3.8` (pulled in by `windows-acl` on Windows) so `cargo audit --deny warnings` passes. Also drops the now-unused `rustc_version` and `semver` transitive dependencies.

- Replaced Windows-incompatible timeout test shell invocations with compiled process fixtures while keeping process termination and literal-argument coverage.

- Added a bounded CI watchdog for hosted macOS capacity cancellations. It
  requeues only the latest same-repository CI run whose sole code-job failure
  is `Test (macos-latest)` cancelled before any step; genuine failures, fork
  heads, superseded runs, and later attempts stay red for a human (#312).

### Changed

- Release publication is bound to the requested tag's peeled commit: every
  source checkout, build, signing step, GitHub publication, crates.io
  publication, and registry smoke run uses the resolved commit SHA, and a
  dispatch from another revision can no longer build or publish that revision
  even when both share a version. Signing and GitHub publication are split so a
  failed publication retries the actual signed bundle; existing release assets
  are verified and never replaced (only missing files are uploaded, and a
  changed digest is a terminal conflict). crates.io publication is gated on
  GitHub publication success. The workflow keeps `contents: read` by default
  and grants `contents: write` only to GitHub publication (#318).

- Documented the `v0.5.0` bootstrap of the new
  `do-context-shield-detector-extended` crate and its trusted-publisher
  registration in `docs/releasing.md`.

- Recorded the #297 GLiNER2/hybrid comparison as deferred with an unmeasured
  comparison table and provisional review budgets in
  `docs/test-evidence/gliner2-comparison.md` and
  `docs/decisions/2026-12-19-defer-gliner2-comparison.md`; recorded the #298
  combined-identifier experiment as deferred in
  `docs/decisions/2026-12-19-defer-combined-identifiers.md`. The #299
  maintenance review window and the free-form metadata residual risk are tracked
  in `plans/backlog.md`.

- `sanitize --canary-key-file` now validates and prepares the marker before
  building the pipeline or writing output. A missing, malformed, or
  over-permissive key fails with a non-zero exit, empty stdout, and no vault
  or audit changes. Write and flush errors for the trailing marker return an
  error instead of panicking; a streaming consumer must still check the
  producer exit status.

- `inspect --path` and `sanitize --path` now support `--redact-paths`. It omits
  file names from report entries and from skip, input, and detector
  diagnostics, uses stable report ids in warnings, and keeps default local
  paths usable without the flag. `sanitize --path --check` and `inspect --path`
  keep their warning-only exit behavior and coverage counts; `sanitize`
  default stdout headers stay numbered. Added developer-metadata channel
  regression fixtures and the matrix in `docs/architecture.md` (issue #296).

- The shared-skills gate separates local checksum validation from offline
  provenance verification. An adopter pin must match a reviewed export record
  in `.agents/exported-skills.json` on source repository, skill ID, canonical
  path, digest, and declared revision. A historical pin whose revision has no
  reviewed record passes only with an explicit repository-local
  `local_snapshot` `{path, digest}`; otherwise strict verification fails with
  `provenance unverified` instead of printing OK. `--allow-unverified-provenance`
  downgrades only that case to a warning and never fetches the network.
  Duplicate pin or export IDs also fail.

- `verify --path --redact-paths` now also removes file names from skip
  warnings and scan failures on stderr. Redacted skip diagnostics name the
  report id and reason; root, traversal, decoding, budget, and detector
  errors give a stable reason without the path. Unredacted runs keep the
  local diagnostics unchanged.

- `inspect --path` and `sanitize --path --check` now report the same
  `coverage` object (`complete`, `selected`, `scanned`) and `skipped` list
  as `verify --path`, with stable 1-based ids and skip reasons, so an
  automation that reads only the JSON can tell a complete scan from one
  that skipped a binary or oversized candidate. Scanned entries also keep
  a stable `id`. Skip reasons never contain a matched value, both commands
  keep their warning-only exit behavior, write no vault or audit state, and
  the stdin report shapes stay unchanged. Use `verify --path` for a CI
  gate that must fail closed on incomplete coverage.

- `--path` now enforces `--max-file-bytes` on the bytes actually read, not
  only on the metadata length, so a file that grows between the stat and the
  read is skipped or rejected as oversized instead of passing a larger
  document to a detector. Both the metadata check and the bounded read use
  one reader path; the binary probe is limited by the per-file allowance plus
  one overflow byte, the probe window stays fixed for aggregate accounting,
  and the `u64::MAX` cap cannot overflow. When both the per-file cap and the
  remaining aggregate budget are crossed, the per-file cap takes precedence
  and a tie counts as oversized; binary candidates still skip without
  spending budget.

- `sanitize --path` frames multiple documents on stdout with numbered headers
  (`### do-context-shield: document 1`, ...) instead of file paths by default,
  so directory and file names in the input no longer enter the output. A
  single document keeps the bare stream, and mirrored `--output` files keep
  their native paths. `--named-headers` keeps file names in those stdout
  headers; control characters in a name are escaped so a filename cannot add
  a header line.

- The vault key reader and the canary key reader now share one owner-only
  permission validator in `plugin-api` (Unix mode check or Windows path ACL
  allow-list for the effective user, SYSTEM, and Administrators), with the
  Windows effective-token identity lookup shared too. Each boundary maps the
  path-free failure category to its own option name and remediation; the
  handle-based Windows key-creation check stays separate and deliberately
  stricter. The CLI drops its direct `windows-acl` and `winsafe` dependencies.

- `generic_secret` recognises German labels: `Passwort`, `Kennwort`,
  `Zugangstoken`, and `Geheimnis` assignments are secrets too. The German
  alternatives need no word boundary, so a compound such as
  `Datenbankpasswort=…` matches; the English alternatives keep theirs, so
  ordinary words that contain `key` or `token` do not. The case is gated as
  `german_password_assignment`.

- `verify --path` accepts an opt-in `--summary` flag that emits an
  aggregate-only report: threshold, aggregate totals, coverage, and verdict,
  with no per-file records, per-file ids, or skip list. The default report
  schema and statuses 0/1/2/3 are unchanged (incomplete coverage still exits
  3 under `--fail-on none`), the summary contains no paths or matched values,
  and its output size grows only with the aggregate counter widths on large
  trees. Rerun without `--summary` to see which document failed or was
  skipped.

- The regex detector keeps a `date_of_birth` candidate only next to a birth
  label (`dob`, `date of birth`, `birth date`, `birthdate`, `born`,
  `Geburtsdatum`, `geboren`) within 48 bytes on either side. `MM/DD/YYYY` is
  every date, so a release date or a log timestamp is no longer reported as a
  birth date. The case is gated in the `dcs-detector-quality-v6` corpus.

- The regex detector keeps a `passport` candidate only next to a passport
  label (`passport`, `pass no`, `Reisepass`, `Reisedokument`, `travel document`)
  within 48 bytes on either side. A passport number has no checksum and no
  single format, so the same letter-and-digit shape is also an order reference
  or a build tag; without a label the code now stays unreported. The case is
  gated in the `dcs-detector-quality-v5` corpus.

- The regex detector keeps a `phone` candidate only with a phone-number shape:
  9 to 15 digits and either a leading `+` or a separator between digit groups.
  A bare digit run is treated as an identifier, so the synthetic tax identifier
  and the digit groups of an invalid IBAN stop being reported as phones. The
  same run exposed that those groups pass Luhn, so a `credit_card` candidate now
  needs a Luhn-valid run with at least two distinct digits; a run of one
  repeated digit is padding, not a card. Both cases are gated in the corpus
  that first covered them, where `regex`, `decode`, and `extended` precision
  rose from 0.800/0.818/0.833 to 1.000.

- Overlap resolution (`resolve_overlaps`, used by the regex detector and
  pipeline validation) keeps a start index above 256 candidates instead of
  comparing every candidate with every kept span: 10,000 disjoint spans drop
  from 33 ms to 2.2 ms and 1,024 from 329 µs to 182 µs on the benchmark host,
  with identical results. Small results, reversed spans, and empty spans keep
  the pairwise scan, which stays the test oracle. Numbers and host in
  `docs/performance.md`.

- Added an independent residual-disclosure measurement suite (issue #294) over
  hand-annotated synthetic fixtures. It checks CLI stdout, stderr, audit, and
  restored output plus MCP serialized response, decoded payload, stderr, and
  audit for forbidden credentials and identifiers, annotated controls,
  JSON parseability, right-session restoration, and error responses; a
  deliberately leaking control proves the checker fails. Baseline is in
  `docs/test-evidence/residual-disclosure.md`.

### Added

- Expanded the detection-quality corpus (`dcs-detector-quality-v9`, 61 cases)
  with 24 German/English coding fixtures across bug reports, stack traces,
  config snippets, CI output, git metadata, and code comments, each paired with
  a matched control and gated. Prior gates stay; the single documented
  credential gap is unchanged. Measurements are in
  `docs/test-evidence/extended-preset-quality.md`.

- The detection-quality corpus (`dcs-detector-quality-v8`, 37 cases) gates a
  positive and a negative case for every local mode: `regex`, `decode`,
  `entropy`, and `extended`. Nine negatives are gated — benign Base64 of
  ordinary prose, a 40-character commit hash, a synthetic tax identifier, a tax
  identifier with separators, an encoded tax identifier, an IBAN with a bad
  checksum, an unlabelled passport-shaped order code, an unlabelled release
  date, and a routing number with a bad checksum — and no local mode may report
  any of them. A gate-matrix test fails if a mode
  loses its graded positive or negative, and scorer tests fail when an expected
  hit disappears or an extra prediction appears. The gate matrix is in
  `quality/README.md`.

- The detection-quality corpus scores the `extended` preset, `decode`, and
  `entropy` on the same revision (`dcs-detector-quality-v8`, 37 cases): a
  Base64-encoded credential, a standalone high-entropy token, a `+`-prefixed
  phone number, a spaced German phone number, a German password assignment, a
  labelled passport number, a labelled birth date, a driver's licence number,
  and a synthetic routing number were added and are gated for the modes that
  must report them. Measured on this corpus: `extended` precision 1.000 / recall
  0.944 against `regex` 1.000 / 0.938 and `decode` 1.000 / 0.941; only the
  glued-only residual remains as a false negative, so the
  preset adds encoded and unlabelled coverage without adding a false positive
  over `decode`. The report is in
  `docs/test-evidence/extended-preset-quality.md`.

- `--detector extended` merges structured identifiers, their single-level
  encoded forms, and high-entropy credential shapes in one pass (issue #263).
  It runs decode-with-regex once and entropy once over the same text, then
  merges both by a fixed precedence: secrets before personal data, a specific
  secret kind before `generic_secret`, longer spans first, then position, then
  kind. A partly overlapping lower-ranked span is split around the kept span,
  so the whole sensitive region stays covered and a secret is never narrowed
  into a restorable span; an exact tie keeps the specific secret kind. Either
  component failing fails the call, and the default stays `regex`. The preset
  raises the false-positive risk for generated identifiers. Also selectable as
  `[plugins] detector = "extended"` and through the MCP detector field;
  `doctor` reports it ready.

- `--max-total-bytes` bounds the decoded text of one call for stdin and for
  every `sanitize`, `inspect` and `verify --path` document (issue #265). The
  walker reads at most the fixed binary probe plus the remaining budget and one
  probe byte, so an over-budget file fails before it is read whole; account-
  ing uses checked arithmetic, and an aggregate overflow aborts the call before
  any write and before a detector sees a truncated prefix. Skipped binary and
  oversized candidates do not consume the budget. The default stays unbounded
  for existing callers, and the budget bounds input text, not total process
  memory (MCP request frames keep their own limit).

- `verify --path` scans files and directories with the same threshold as stdin
  (issue #261). It reuses the bounded `--path` walk and selectors from issue
  #228, scans each document independently, and emits one JSON report with
  per-file kind counts, secret flags and gate decisions in sorted order, stable
  numeric ids, aggregate totals, and coverage; `--redact-paths` omits file names
  for a report shared outside the workspace. A binary or oversized candidate
  skipped by the walker is incomplete coverage and exits 3 even under
  `--fail-on none`; an empty selection or an unreadable document is also 3.
  Symlinks are never followed, `--ext` exclusions stay outside the selection,
  and the command stays detector-only (no vault, transformer, judge, policy or
  audit state). MCP `context.verify` remains text-only.

- Passphrase-derived vault keys (issue #230). `create-key --passphrase` derives the JSON vault's AES key from a passphrase with Argon2id (OWASP-recommended `m=19456` KiB, `t=2`, `p=1`; ~25 ms per derivation) and stores only public KDF parameters — never key material — in a versioned, platform-restricted file. `--vault-key-file` accepts both formats; raw 64-hex key files work unchanged. The passphrase is supplied through `DO_CONTEXT_SHIELD_VAULT_PASSPHRASE` (or an echo-disabled double prompt on an interactive terminal at creation); a missing or empty passphrase, a malformed or tampered parameter file, and a wrong passphrase all fail closed with value-free errors. Parameters are bounded (`m ≤ 1 GiB`, `t ≤ 16`, `p ≤ 8`) so a tampered file cannot force an unbounded allocation.
- File and directory sanitize/inspect mode (issue #228). `sanitize` and `inspect` accept `--path <file|dir>` instead of stdin: deterministic bounded directory walks (`--ext`, `--max-depth`, `--max-files`, `--max-file-bytes`; binary and oversized files skipped with a warning, undecodable content and exceeded bounds fail closed), one session scope shared across all documents of a call, `--output` mirroring the tree, explicit opt-in `--in-place`, a value-free `--check` report for sanitize, and per-file JSON output for `inspect --path`.
- Fixed the release bump to rewrite the intra-workspace path-dep pins in `[workspace.dependencies]` alongside `[workspace.package].version`; a minor or major bump previously left the workspace unresolvable under `cargo metadata --locked` (first live `auto-release` run, patched the same day).
- Ported the do-harness release management model: `scripts/release-manager.sh` derives the next version from conventional commits (with a rename hold for shipped surfaces and a publication gate), `auto-release.yml` opens, refreshes, retires, and ships version bump pull requests after a green main CI gate, and `scripts/approve-release-runs.sh` approves the held bot runs on `release/*` branches. `docs/releasing.md` documents the automatic flow, the bump policy, recovery, and the manual path.
- Added a package-local README to every publishable crate, declared and included it in Cargo manifests, and extended release-preflight to reject missing or unarchived READMEs. Published versions remain immutable; these packaging changes apply to future releases.

- Added a post-publication crates.io install smoke that installs the exact release version into an isolated Cargo home, checks `--version` and `doctor`, and exercises the installed binary with the existing zero-leak sanitize/restore smoke. Manual registry skips are visible in the workflow summary without disabling binary releases.

- Added an active-only backlog with machine-checked status and Markdown-link validation; moved completed decisions and client investigations to dated records, mutation/fuzz measurements to a dedicated evidence file, and preserved external blockers and the glued-only detection residual (issue #199).

- Added a fail-closed changed-only security regression gate with a documented dependency map for detector, policy, transformer, vault, plugin, MCP, audit, configuration, shared-API, fixture, and fuzz changes. Unmapped or global inputs fall back to full verification; CI summarizes selected harness sensors and their reasons.

- Added an opt-in release-preflight registry check for every package/version in publish order. Missing versions and crates.io/network errors fail verification rather than being treated as a successful preflight.

- Official MCP Rust SDK (`rmcp` 3.x) interoperability tests (`crates/do-context-shield-cli/tests/mcp_rmcp_interop.rs`, issue #191). Exercises `do-context-shield mcp-stdio` using the official SDK client over stdio for both modern (2026-07-28 discovery/per-request meta) and legacy (2025-11-25 initialize handshake) protocols, verifying tool enumeration, default model-facing surface restrictions, sanitize/restore/forget lifecycles, and error reporting without raw canary leakage.

- Added a fail-closed OpenCode V2 egress plugin (issue #192). The optional local adapter sanitizes supported model context through the existing MCP pipeline and scopes mappings by OpenCode session.
  It cleans up after deletion or unload. Unsupported payloads and sanitizer failures stop dispatch; this is not a network proxy or universal egress control.
  Its README identifies protected assets, trust boundaries, attacker capabilities, assumptions, and bypasses, and clarifies that loopback fake-provider tests do not prove complete egress interception or external canary coverage.

- Structured process-plugin argv configuration (issue #193). Replaced whitespace-split command strings with separate executable paths and ordered argument vectors for all five process stages. CLI options and `[process_plugins.<capability>]` config preserve spaces, Unicode, empty arguments, and shell metacharacters literally; obsolete combined command settings fail with a safe migration hint.

- Added `explain-policy` for value-free policy simulation (issue #194). It uses the configured detector, optional judge, and actual default or matrix policy; reports byte spans, actions, stable reason codes, and rule/default metadata without matched text; and never opens a transformer, vault, or audit sink.

- Added reproducible Criterion benchmarks for synthetic regex/hybrid detection, policy, transformation, vault, and process-plugin stages (issue #195), plus optional local GLiNER2 cold/warm runs that require a caller-supplied model identity and a manual baseline-comparison workflow using explicit Bash `pipefail` so benchmark failures cannot publish baselines. Reports include environment and corpus metadata; no network downloads or flaky CI thresholds.

- Secure key-file generation (issue #190). `do-context-shield create-key --output <path>` writes a random 32-byte key in hex without printing it,
  refuses existing destinations, and publishes atomically. Unix files use
  mode `0600`; Windows supplies a protected allow-list DACL through
  `SECURITY_ATTRIBUTES` in the initial `CREATE_NEW` operation before writing
  key material. The same command creates vault and canary keys; existing files
  are validated but never have permissions or ACLs changed.

- Windows ACL validation for vault and canary key files (issue #190). On
  Windows, `VaultKey::from_file`, `check_key_file_permissions`, and
  `read_canary_key` validate the key file's DACL to ensure only the current
  user, SYSTEM, and Built-in Administrators have access; broad access
  (Everyone, Users, Guests), NULL DACLs, callback/object ACEs, and unsupported
  ACE types fail closed with a path-free, non-sensitive diagnostic.

- Added deterministic `quick-fix`, `feature`, and `security-critical` workflow profiles (issue #196). Classification uses fixed low-risk allowlists and escalates unknown, ambiguous, shared, workspace, and security-sensitive changes to full verification; quick-fix runs backlog-link validation for decision and test-evidence docs.

- MCP stdio conformance gate (`scripts/check-mcp-conformance.sh`, `mcp-conformance`
  CI job, issue #181). The pinned MCP Inspector CLI (2.13.0, Node 22) runs over
  stdio for both advertised revisions — `--protocol-era modern` exercises the
  2026-07-28 `server/discover` flow, `legacy` the 2025-11-25 `initialize`
  handshake — checking tool listing, a benign inspect, a synthetic PII
  sanitize, and default-denied restore. `crates/do-context-shield-cli/tests/mcp_stdio_revisions.rs`
  adds direct stdio fixtures per revision (discovery/initialize, batch
  rejection, no raw-value egress). Results are uploaded as CI artifacts, and
  the summary records why the official `@modelcontextprotocol/conformance`
  server runner is *not* scored: it accepts only an HTTP `--url` (stdio
  support is upstream issue #258), so HTTP-only scenarios are neither run nor
  marked as passed. No network transport was added to the product.

- Consolidated contributor and harness guidance around `do-harness.toml` (issue #197), with a validator for canonical sensor commands and normalized invariant categories/evidence. Existing enforcement remains intact.

- Local detector preflight: `do-context-shield doctor` (issue #182). It checks
  plugin availability, feature support, model layout, tokenizer/`id2label`
  metadata, ONNX Runtime loadability, and the effective limits without reading
  input, downloading anything, printing model contents, or falling back to
  regex. `--format json` emits `{detector, available, reason_code, guidance,
  layout, max_tokens, intra_threads}` with stable codes (`ready`,
  `feature_disabled`, `not_configured`, `missing_model_dir`,
  `missing_model_file`, `missing_tokenizer`, `missing_labels`,
  `unsupported_export`, `incomplete_fragments`, `runtime_unavailable`); exit 0
  when ready, 1 otherwise. A `hybrid` report is unavailable whenever its
  `gliner2` half is, and a `process` detector is configuration-only. Inference
  limits are explicit on `sanitize`, `inspect`, and `mcp-stdio`:
  `--model-max-tokens` (default 512) and `--model-threads` (default 2).

- Reproducible detection-quality corpus and report (issue #189). `quality/corpus/v1.json`
  is synthetic CC0 data with Unicode-scalar annotations and a deterministic regex
  CI gate. The runner reports aggregate/per-kind precision, recall, F1, and FP/FN
  spans without emitting input text or entity values; local GLiNER2/hybrid
  evaluation is explicit, versioned, and download-free. Credential misses remain
  marked for manual review; no detector patterns were changed to improve scores.
  Fragment identities now hash the tokenizer selected by `gliner2-rs` precision
  and include its precision/execution mode in the runtime configuration identity.


- Single-file GLiNER2 engine reuse and bounded inference (issue #178). The
  tokenizer, label map, and ONNX session now load once per detector instance on
  a worker thread and are reused across calls (previously every detection
  reloaded `tokenizer.json` and rebuilt the session). Input is split into
  overlapping byte and token windows instead of one unbounded sequence, with
  explicit `max_tokens`/`intra_threads`; over-limit input is fully scanned, an
  unevaluable window fails the whole call, tensor shapes are validated against
  `[1, seq, labels]`, and non-finite logits or scores are rejected instead of
  becoming a confidence. The crate also exposes a network-free
  `probe(&Gliner2Config)` readiness report (`ReadinessReport`,
  `ReadinessCode`, `ModelLayout`), used by `doctor`.

- Verifiable audit integrity and opt-in retention (issue #179). Each record is
  now a versioned envelope with `sequence`, `previous_hash`, and a SHA-256
  `record_hash` over the canonical event bytes. `FileAuditSink::open` verifies
  the whole chain before accepting appends, and `do-context-shield
  verify-audit --audit-file <path> [--format json]` detects modification,
  deletion, truncation, and reordering while reporting only a record index and
  a safe category. Legacy v1 JSONL files are recognized, never rewritten or
  upgraded, and the sink refuses to append to them. Rotation is opt-in with
  `--audit-max-records`/`--audit-max-bytes` (the previous file is preserved as
  `<name>.1`, each file keeps its own chain); the default remains unbounded and
  never deletes.

- Adversarial boundary regression matrix (issue #180). MCP cases are a
  table-driven manifest (`crates/do-context-shield-cli/tests/fixtures/mcp_threat_cases.json`)
  over the real stdio transport: batch mutation, missing name, non-object
  arguments, unsupported task field, default-denied restore/forget, fabricated
  placeholders, unknown method, malformed JSON, modern-then-initialize, invalid
  context, and an oversized frame with a persistent-vault side-effect check.
  Process-plugin cases (`crates/plugin-process/tests/adversarial.rs`) pin that a
  policy cannot keep a secret, overlapping secret/non-secret aliases follow
  longest-span-wins, a transformer edit outside planned spans is accepted only
  under the documented trusted-text contract and stays reversible, a smuggled
  second response line is never read, and a failed hostile call does not poison
  the next one.

- Security contract documentation (issue #183): `docs/architecture.md` gains a
  threat model (assets, trust boundaries, attacker capabilities, guarantees,
  capability matrix, deployment profiles), `README.md` gains a "What this does
  not protect against" section, and `SECURITY.md`/`docs/process-plugin.md`
  state that plugins are trusted local software, process isolation is not
  sandboxing, restore belongs in trusted harness code, encrypted vaults protect
  data at rest only, and audit files are tamper-evident rather than
  tamper-proof.

### Changed

- MCP stdio frames are bounded (issue #174): `DEFAULT_MAX_REQUEST_BYTES`
  (4 MiB) replaces the unbounded `read_line`. A frame over the limit buffers at
  most `limit + 1` bytes, gets one `null`-id invalid-request error, and ends
  the session without being parsed, so it never reaches the sanitizer, a
  plugin, the vault, or the audit sink. An unterminated trailing frame is a
  `null`-id parse error; a complete bounded frame that is not valid UTF-8 is a
  parse error and is skipped. The framing newline is consumed with its frame
  (a leftover newline previously spun the read loop forever).

- JSON-RPC batch arrays are rejected in both advertised revisions (issue
  #175). An array is one invalid MCP message (`-32600`, `null` id) and no
  member executes, even when the first member is a valid mutation; a committed
  fuzz seed and `fuzz/tests/seed_corpus.rs` pin that a batched forget cannot
  delete a live mapping.

- MCP request metadata and method parameters are validated before dispatch
  (issue #176). `params._meta` must be an object; `tools/call` requires a
  non-empty bounded `name` and an object `arguments` when present;
  `server/discover`, `tools/list`, and `initialize` accept only their fields
  plus `_meta` (pagination is not implemented, so a cursor is rejected);
  `initialize` is rejected under modern metadata and validates
  `protocolVersion`/`capabilities`; `clientInfo` is validated when supplied but
  stays informational and never influences authorization or policy. Rejected
  requests produce no pipeline, vault, plugin, or audit side effects and never
  echo submitted argument text.

- Process plugins terminate the whole process tree (issue #177). Unix launches
  each child in its own process group and kills the group; Windows assigns it
  to a kill-on-close Job Object. The writer reports broken-pipe/write failures,
  reader/writer completion is bounded (a pipe-blocked helper is detached rather
  than awaited), and the call stays within `timeout + exit grace + 500 ms`. No
  shell is introduced.

### Fixed

- `verify` now reports a status a CI job can read without guessing (issue
  #260). A completed scan below the threshold exits 0 (including `--fail-on
  none`), a scan that meets the threshold exits 1, an invalid invocation or
  configuration exits 2, and a scan or report that cannot complete (invalid
  UTF-8, an unavailable detector, an unwritable report) exits 3. Previously a
  finding and every failure shared status 1, and the `none` help implied
  unconditional success. The success report keeps its fields, and the status
  is documented in `verify --help`, `README.md`, and `docs/client-integration.md`;
  the MCP `context.verify` tool keeps its `isError` semantics.

- `sanitize --path ... --output` can no longer overwrite its own source
  (issue #259). The complete destination plan is now resolved before the first
  document is transformed: a destination that aliases an input file (same path,
  equivalent relative spelling, or hard link), overlaps the input tree, or maps
  two documents to one file fails with a diagnostic pointing at `--in-place`,
  and no file has changed yet. Directory mirrors join the native relative path
  instead of the lossy display string, so distinct non-UTF-8 names no longer
  collapse into one target. Each commit is staged beside its target, flushed,
  synced, and renamed into place: a failed write leaves the previous file
  intact, leaves no partial content or temporary file, and an `--in-place`
  rewrite keeps a restrictive mode.

- The release bump now rewrites the detached fuzz workspace's
  `do-context-shield-core` version pin (`fuzz/Cargo.toml`) alongside the root
  and member manifests; a minor or major bump previously left `fuzz`
  unresolvable against the rewritten workspace version. Also moved the fuzz
  lock past the yanked serde 1.0.229 (1.0.230).

- Updated `serde` past the yanked 1.0.229 release (1.0.230) and `serde_json` to
  the patched 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650), and dropped the
  now-unmatched RUSTSEC-2024-0436 advisory ignore that failed the dependency
  policy check.

- Added `scripts/setup-crates-io-trusted-publishers.sh`, an idempotent setup
  for crates.io Trusted Publishing: it derives the crate list from
  `publish-crates.sh --list-crates` and registers each crate's missing GitHub
  publisher (`d-oit/do-context-shield`, `release.yml`, no environment) through
  the crates.io API using the `cargo login` credentials, so a crate
  bootstrap-published with a registry token is trusted for the next OIDC
  release run.

- Security-regression fallback fixtures keep their probe sentinel under the
  temporary repository's `.git` directory, so nested strict verification does
  not alter its untracked-input evidence.

- crates.io first-time publishing now orders all workspace dependencies,
  including development, build, and optional dependencies, before their
  dependents; the publish-order check enforces the same graph.

- Windows key files now receive their protected allow-list DACL in the initial
  `CREATE_NEW` call. Creation and both permission validators derive the owner
  SID from the effective access token, eliminating account-name ambiguity and
  the post-create `WRITE_DAC` race; unresolved token identity fails closed.
  Windows tests compare the token SID with
  `WindowsIdentity.GetCurrent().User.Value` and check inherited broad DACLs
  immediately after creation.

- Process-plugin stdout stays open through the bounded exit grace after the
  first response line. This prevents a child writing a second line from racing
  a closed pipe on Windows; extra lines are still not parsed, and natural
  non-zero exits still fail closed.

- Vault, canary, and configuration diagnostics no longer disclose filesystem
  paths or raw configured values (issue #184). `VaultKey::from_file`,
  `check_key_file_permissions`, the canary key loader, and the config loader
  now report fixed operation labels and safe failure categories
  (missing/inaccessible/not-owner-only/invalid format) with flag-based
  remediation (`chmod 600` preserved), never the resolved path, OS error text,
  key bytes, ciphertext, mode bits, or TOML source excerpts; an unknown
  configuration field is still named because a field name is not a value.
  Regression tests assert a canary directory and value never appear in the
  rendered errors.

### Fixed

- Release workflow: the crates.io publish job guarded on
  `secrets.CARGO_REGISTRY_TOKEN` in a job-level `if`, which GitHub rejects
  (`secrets` is not an allowed context there), so every release run failed at
  startup with no jobs. Publishing now uses crates.io trusted publishing
  (GitHub OIDC via `rust-lang/crates-io-auth-action`, `id-token: write`), so no
  long-lived registry secret is required; the job first checks the registry and
  skips the exchange when every version is already published, so re-running a
  release is green. The first publish of a new crate still needs a token
  (`cargo login` locally, then `scripts/publish-crates.sh`, which now accepts
  those credentials when `CARGO_REGISTRY_TOKEN` is unset). The release build
  installs each cross target for the pinned 1.88.0 toolchain, fixing the
  macOS x86_64 `E0463` failure, and the checksum step uses `sha256sum -- *` so
  `actionlint` is clean. A manual dispatch can set `publish_crates=false` when
  the first publish of a new crate was done locally; tag pushes always publish.

## [0.1.0] - 2026-10-30

### Added

- The `fuzz_vault_json` target asserts the JSON vault's persisted-state
  contract instead of only driving its API: a malformed file is refused with a
  typed error and left byte-for-byte alone (it is never rewritten into an empty
  vault), and a token the vault mints resolves in the minting instance, from a
  fresh instance over the same file, and stops resolving after `delete_scope`.
  The committed vault seeds pin the same two halves deterministically in
  `fuzz/tests/seed_corpus.rs`.

- Fuzzing and mutation-test signal for the secret-detection and sanitization boundary (`fuzz/`, `.github/workflows/fuzz.yml`, `.github/workflows/mutants.yml`). Four cargo-fuzz targets cover the regex detector, the sanitize pipeline (redaction invariant), the JSON vault parser, and the MCP request parser. The `fuzz/` workspace is detached from the shipping lockfile and policy, so libFuzzer never enters the dependency closure. `fuzz/tests/seed_corpus.rs` pins every committed CHANGELOG regression seed at its exact kind and span and keeps every seeded credential `SYNTHETIC`-marked, so the gitleaks allowlist stays scoped to the marked value rather than to a path. The `fuzz-check` CI job compiles the targets and runs the seed tests on every pull request; fuzzing and mutation testing run only on schedule or manual dispatch. Mutation reports keep missed mutants (exit 2) and mutant test timeouts (exit 3) separate from tool failures, which fail the job. Every mutant is tested against the *whole workspace* (`--test-workspace true`, one `cargo test --workspace` per mutant) instead of only the mutated package's own tests: cargo-mutants' default scope hides consumer-side coverage, and the first dispatch listed three `plugin-api::validate_judgments` mutants as survivors although privacy-core asserts the rejected-index and duplicate-index paths — under the workspace scope they are caught. The mutant list is sharded eight ways (`--shard k/8`, `fail-fast: false`) so the added test time stays inside the job timeout, and every shard uploads its own report artifact. Mutants proven equivalent are excluded with their proof in `.cargo/mutants.toml` instead of being reported as survivors.

- Keyed egress canary markers (`crates/privacy-core/src/canary.rs`):
  `sanitize --canary-key-file <path>` appends
  `<!-- do-context-shield-canary: <hex> -->`, an HMAC-SHA256 tag over the
  domain-separated session scope. `verify-canary --session <id>
  --canary-key-file <path>` checks stdin and exits non-zero on a missing,
  forged, wrong-session, or wrong-key marker. The canary key is a separate
  per-install file (64 hex characters, owner-only on Unix) so a leaked canary
  key cannot expose vault ciphertext. Verification uses the MAC's
  constant-time verifier.
- Detection for Anthropic keys (`anthropic_key`: `sk-ant-api03-` /
  `sk-ant-admin01-`), OpenAI project and service-account keys
  (`openai_project_key`: `sk-proj-` / `sk-svcacct-`), and Azure storage
  connection strings (`azure_storage_credential`). All three are secret kinds
  and are redacted, never pseudonymized.
- MCP `tools/list` advertises the 2026-07-28 schema-defined tool behavior
  hints (`readOnlyHint`, `destructiveHint`, `openWorldHint`) for the four
  `context.*` tools. Cache hints remain `ttlMs: 300000` and
  `cacheScope: "private"`. Malformed or missing `clientCapabilities` remains
  an invalid-params error (`-32602`); `-32021` is for a missing required
  capability, not malformed metadata.


### Fixed

- Auto-discovered repository configuration can no longer weaken the one-shot
  enforcement context (issue #161). A working-directory
  `do-context-shield.toml` still supplies plugin, vault, and limit defaults,
  but its `[context]` section is ignored, so a checked-out repository cannot
  select `recipient = "local"` or `data_category = "non_personal"` for an
  unconfigured `sanitize` call that would otherwise keep a raw value. An
  explicit `--config <path>` opts the section in, the user-level `$HOME`
  config's `[context]` remains operator configuration, and environment/CLI
  overrides still win. The `config` diagnostic reports the ignored section as
  `default`/`none` instead of `file`, and the discovery tests cover ambient,
  explicit, home, environment, and CLI precedence.

- Security advisory `RUSTSEC-2026-0385` (non-constant-time mask generation and
  `u128` comparisons) is cleared by updating `ctutils` 0.4.3 → 0.4.7 in
  `Cargo.lock`. It reaches the workspace only through `digest`/`hmac`/`sha2`,
  which back the keyed egress canary, and the update stays inside `digest`'s
  `0.4` semver requirement, so no manifest change is needed; `cargo audit`
  and `cargo deny check advisories` are clean on the updated lockfile.

- Supply-chain pinning for every GitHub Actions workflow: the six floating
  `uses:` tags (`commitlint.yml`, `labeler.yml`, `release-drafter.yml`,
  `secret-scan.yml`) now pin the immutable commit SHA their tag resolves to,
  with the release version kept as a comment, and
  `scripts/validate-structure.py` rejects any `uses:` ref that is not
  `owner/repo@<40-hex sha>` (local `./` and `docker://` refs exempt), so the
  rule cannot silently regress. The plan-validation, canary-tag-width, and
  vault-envelope-marker guards also gained mutation-verified tests (each
  mutant applied by hand and observed dying), and vault-json `decode_hex`'s
  `|`→`^` mutant is recorded as proven equivalent in `.cargo/mutants.toml`.

- `PrivacyPipeline::restore`'s placeholder scan is bounded fail-closed: an
  explicit pass budget (`input.len() + 1`, one byte of progress per pass)
  turns a non-advancing cursor into a typed error instead of an infinite
  loop, and a budget-sizing test proves heavy legitimate rescanning (200
  malformed prefixes before a real token) never trips it. The two hanging
  `+`→`*` mutants now die on the existing restore tests. The action wire
  names (`keep`/`pseudonymize`/`redact`/`block`, the process-protocol and
  audit-log surface) and the audit wall-clock stamp are also pinned by
  contract tests that kill their constant-replacement mutants.

- Windows local-gate fixes: `.githooks/*` are now checked out LF
  (`.gitattributes`), so the shellcheck sensor no longer fails on CRLF
  artifacts; `scripts/check-publish-order.sh` normalizes `cargo metadata` path
  separators, so it finds the workspace crates on Windows instead of
  reporting "no workspace crates under crates/"; and the Unix-only audit
  tests and branches (`audit-file` helpers, `cli_audit`/`mcp_stdio_audit`
  helpers, `plugin-registry`'s non-Unix branch, `vault-json`'s
  `restrict_permissions` no-op) compile clean under clippy on non-Unix
  targets instead of tripping `dead_code`, `unused_imports`,
  `needless_return`, or `unnecessary_wraps` in cfg'd-out code.

- The scheduled fuzz workflow now actually runs (`.github/workflows/fuzz.yml`):
  its first dispatch failed on every target because `rust-toolchain.toml` pins
  1.88.0 and overrides the toolchain the setup action installs, so cargo-fuzz
  passed `-Zsanitizer=address` to stable rustc; the job now sets
  `RUSTUP_TOOLCHAIN=nightly`. With nightly selected, cargo-fuzz then defaulted
  to `x86_64-unknown-linux-musl`, where ASAN refuses a statically linked libc,
  so the step also names the host target `x86_64-unknown-linux-gnu`. A dispatch
  of the branch ran all four targets successfully, and both failure modes are
  recorded in the harness heuristics.

- The scheduled-fuzz duration resolver is overflow-proof
  (`scripts/fuzz-duration.sh`, used by `.github/workflows/fuzz.yml`). It
  compared digit strings only after `$((10#…))`, so the manual-dispatch request
  `18446744073709551615` wrapped to `-1` — neither zero nor above the cap — and
  reached libFuzzer as `-max_total_time=-1`, which libFuzzer documents as
  limiting the run only when positive, i.e. an unbounded run. The resolver now
  compares digit counts and strings before any arithmetic, keeps the default,
  cap, and rejections it always had, and exposes its modes as subcommands
  (`resolve` / `self-test`) so a request like `--self-test` is validated as data
  instead of being dispatched. stdout carries only the duration, and the
  workflow re-asserts that shape and range where the value becomes
  `-max_total_time`. The `fuzz-check` CI job runs the boundary table (oversized,
  long-leading-zero, mode-looking, and rejected inputs), and the fuzz step
  carries its own `timeout-minutes`, so the hard bound does not depend on the
  arithmetic at all.

- The pipeline enforces the plan's promise on the transformed text
  (`crates/privacy-core/src/plan.rs`): `sanitize` now fails closed when a value
  the plan redacts or pseudonymizes still appears anywhere in the output. A
  duplicated secret sitting just outside every detectable span — one copy
  glued to a word character, another hidden by a width boundary — was
  previously redacted only at the detected span, so the raw value left the
  boundary as "sanitized" text. The check applies to every transformer,
  built-in or process, and its error names the entity kind, never the value.
  Found by the `fuzz_sanitize_pipeline` target, which is back in the scheduled
  `fuzz.yml` matrix with a `glued_duplicate` seed pinning the refusal.

- Hardened the redaction postcondition above against two bypasses found in
  review. A plan decision must now carry the same kind, span, and value as the
  detected entity it decides: a policy answering with a decoy value had the
  decoy checked while the real value survived. And a `Keep` on another entity
  carrying the same bytes no longer exempts a value some decision removes — a
  detector labelling one secret under both a secret and a non-secret kind made
  the default policy redact one span and keep the other, returning the raw
  value for a local recipient. Both bypasses now fail closed, with
  failing-before regressions in
  `crates/privacy-core/src/tests/{redaction,policy}.rs`.

- `google_api_key` detection now covers exact-width keys whose 35-character
  tail ends in `_` (`crates/detector-regex`): the final word-character class
  of the exact-width pattern was `[0-9A-Za-z]`, so an underscore-final
  tail — inside the declared alphabet — matched neither the `\b`-anchored
  word branch nor the hyphen branch and the whole key passed through raw
  (undetected, unredacted). The class is now `[0-9A-Za-z_]`; alphanumeric-,
  hyphen-, and underscore-final tails all detect at the exact 39-byte span
  and redact to `__DO_PRIVATE_REDACTED__` (CLI and MCP, all built-in
  policies/transformers, judge on or off; redaction never mints a
  reversible vault mapping). The quality benchmark gains an underscore-tail
  google_api_key case (606 generated cases total) and the detector-regex
  unit tests pin every allowed tail ending with exact byte offsets plus
  34-/36-character width rejections.

- `gitlab_token` detection now covers routable and versioned routable Personal
  Access Tokens (`crates/detector-regex`): modern GitLab tokens append routing
  and CRC information in dot-separated lowercase-alphanumeric segments
  (`glpat-<payload>.<routing>` or `glpat-<payload>.<version>.<routing>`). The
  pattern was previously limited to `[0-9a-zA-Z_\-]`, which truncated routable
  tokens at the dot and leaked the suffix. The updated pattern matches the
  full routable token while requiring at least two characters after any dot
  (`(?:\.[0-9a-zA-Z]{2,})*`), preventing trailing sentence periods in prose
  from being swallowed into the secret span.

- `generic_secret` detection now covers quoted assignments (`crates/detector-regex`):
  passwords and secret tokens enclosed in double or single quotes
  (`password="my secret passphrase with spaces"` or `API_SECRET='s3cr3t#pass;!'`)
  previously leaked raw or truncated because `\S{8,}` required non-whitespace
  characters and word boundaries `\b` dropped trailing punctuation and closing
  quotes. The assignment pattern now explicitly matches quoted literals
  (`(?:"[^"\r\n]{4,}"|'[^'\r\n]{4,}')`), preserving internal spaces, special
  characters, and closing quotes while holding the 8-character floor and word
  boundary for unquoted code assignments to prevent keyword false positives.

### Added

- `deps` sensor: the dependency closure is checked for network clients, TLS stacks, and hosted-model SDKs (`Cargo.lock`, which covers every feature including `gliner2`), because "nothing leaves the process" was only review-enforced. The closure currently contains none of them; the ban list is overridable with `DO_HARNESS_FORBIDDEN_DEPS` for the sensor's own negative tests.

- `publish-order` sensor (`scripts/check-publish-order.sh`, in the `verification`, `release`, and `ci` sets, and the `pre-push` hook): the publish script's hardcoded `ORDER` is checked against `cargo metadata` — every workspace crate must be listed (completeness) and every normal, non-optional workspace dependency must appear earlier (topological validity) — so a crate added to the workspace without joining the publish order, or a reordered array, fails the gate instead of failing mid-release with crates.io as the oracle.

- `hooks` sensor (`scripts/check-hooks.sh`, in the `verification`, `release`, and `ci` sets): the git hooks are the local gate, so the wiring is now machine-checked — `.githooks/{pre-commit,pre-push,commit-msg}` exist and are executable, every sensor `do-harness.toml` declares under `[hooks]` is really invoked by that hand-written hook (adding a sensor without mirroring it fails instead of silently weakening the gate), `core.hooksPath` stays on `.githooks`, and the `.githooks` / `.git/hooks` installation modes are never combined.

- Opt-in `matrix` policy (`crates/policy-matrix`, `plugins.policy = "matrix"` / `--policy matrix` / MCP policy selection, config `[policy_matrix]`): the jurisdiction-pairing and purpose-mapping decisions the conservative default deliberately leaves to an operator. Adequacy is a **pair** decision — a destination is adequate for special-category data only when it is the declared `origin` itself (domestic, not a cross-border transfer) or a member of `adequate_jurisdictions`, so an unset origin makes nothing adequate and an unconfigured matrix is never looser than the default; country codes are case-normalized. `purpose_rules` map an exact `purpose` (optionally filtered by `data_category` and `recipients`) to `keep`/`pseudonymize`/`block` in declaration order. Two fail-closed invariants hold under every rule: secret-kind entities and judge-`Secret`-labeled entities always redact, and a `[policy_matrix]` section under a file policy that names another policy is rejected at startup instead of being silently ignored. Documents the value lists in `docs/configuration.md`, `docs/plugins.md`, `README.md`, and the example config; unit plus black-box CLI tests cover secrets-always-redact, unknown-recipient, failed adequacy (inadequate/malformed/unset destination), the undeclared-origin cell, rule ordering, and CLI/file selection.

- Database connection credentials and modern developer tokens (`crates/detector-regex`, `crates/plugin-api`): `db_credential` detects URI connection strings with embedded credentials (`postgres://`, `mysql://`, `mariadb://`, `mongodb://`, `redis://`, `amqp://`, `mssql://`, `snowflake://`), eliminating a critical failure mode where `user:password@domain` was previously misclassified as an `email` and pseudonymized (or kept under purpose rules) while passwords on non-domain hosts (`localhost`, internal IPs) leaked raw; `is_secret_kind` now redacts any `credential` kind. Modern developer tokens expand the detection taxonomy: modern GitHub fine-grained personal access tokens (`github_pat_[A-Za-z0-9_]{60,}` joining classic `gh[pousr]_`), Stripe keys (`sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`, `pk_live_`, `pk_test_`) and webhook signing secrets (`whsec_`), Hugging Face tokens (`hf_`), PyPI tokens (`pypi-AgEI...`), and GitLab personal access tokens (`glpat-`). All 24 declared kinds are covered by the repeatable quality benchmark (600/600 generated samples detected at exact spans, adversarial lookalikes rejected, benign text clean).

- CI: the Linux `Test` job now provisions the pinned ONNX Runtime (1.28.0, cached per version) and runs `cargo test --workspace --all-features` with `DO_HARNESS_REQUIRE_ORT=1`. The runtime-backed `gliner2` tests previously skipped there in complete silence — an unset `ORT_DYLIB_PATH` was indistinguishable from a passing run — so the feature-gated fail-closed paths now execute in CI and a broken download, a version bump, or a misspelled variable fails the job instead of skipping it. Local runs keep skipping without the variable; the model-backed E2E tests (which also need a real export) moved their setup check into `tests/common` and now treat a model directory without a runtime as a failure.

- Strict private local audit logging (`crates/audit-file`): `--audit-file <path>`, `DO_CONTEXT_SHIELD_AUDIT_FILE`, or `[audit] audit_file` records structure-only operational events (`sanitize`, `restore`, `forget`, and policy blocks) to an explicit, private, append-only JSONL destination with operator-controlled retention. Original values, minted tokens, vault mappings, and free-form purpose text are strictly excluded. The sink enforces Unix-only filesystem safety at startup and on every write (regular file, owner-only permissions `0600`, no hardlinks/symlinks/FIFOs, exclusive advisory file locking, and conflict checks against vault/key paths), and fails closed before input processing on invalid or insecure destinations.

- Initial privacy boundary: regex detector, default policy, pseudonymize transformer, memory/JSON vaults.
- CLI (`sanitize`, `restore`, `inspect`, `forget`, `mcp-stdio`) and MCP JSON-RPC stdio adapter.
- Agent skills (`.agents/skills/private-data`, `.agents/skills/plugin-development`, indexed in `.agents/SKILLS.md`).
- GitHub best-practice governance: CI, security scan, Dependabot, issue/PR templates.
- Supply-chain policy (`deny.toml`: advisories, exact license allow-list, wildcard bans, crates.io-only sources) enforced by a CI dependency-policy job; Conventional Commits enforced on PR titles.
- Release readiness: per-crate descriptions and `include` whitelists, CI publish-surface check, ordered publish script (`scripts/publish-crates.sh`), automated release-note drafts.
- PR auto-labeling by changed paths (feeds release-drafter categories); label definitions in `.github/labels.yml`.
- GLiNER2 detector plugin (`detector-gliner2`): Rust-only local NER behind the `Detector` trait, 42-type PII taxonomy, fail-closed without a model, ONNX backend behind the `gliner2` Cargo feature; selectable via `--detector gliner2 --model-dir <dir>` and registry name `gliner2`.
- Process plugins (`plugin-process`): a user-configured local executable implements detection, policy, transformation, or storage over a newline-delimited JSON protocol, with fail-closed validation (spans and value equality, plan coverage, text/mapping consistency per action, vault resolvability of every emitted placeholder, exit status), an 8 MiB response cap, and `--process-timeout-ms` (default 30 000); selectable via `--detector`/`--policy`/`--transformer`/`--vault process` with the matching `--*-command` flag, MCP `ServerConfig`, and registry name `process` (`docs/process-plugin.md`).
- Harness wiring: `harness` agent skill (sensor map, response protocol), `.githooks/pre-commit` hook matching `do-harness.toml` sensors, structure validation enforced in CI, expanded `AGENTS.md`/`CONTRIBUTING.md` setup and workflow docs.
- Harness workflow adaptation (do-hub/do-harness model): machine-readable `plans/methods.json` (vertical-plugin-slice, spike-and-resolve, decision) and `plans/invariants.json` decision headers seeded with `do-harness seed`; development-methodology skills `htn-planner`, `spike-runner`, `skill-distiller`, and `skill-creator` (dependency-free structure gate at `.agents/skills/skill-creator/scripts/quick_validate.py`, no PyYAML); graded eval fixtures with hermetic walkthroughs for all seven skills (`do-harness eval --strict-fixtures` is green); new `skills` sensor (`scripts/check-skills.sh`) validating skill structure, fixture shape, method-to-sensor wiring, and repo paths named by skills, wired into the `verification`/`release` signal sets; `AGENTS.md` now carries the 6-phase workflow, fail-fast, steering loop, and evidence gates.

- Client integration docs: client-agnostic MCP stdio registration with verified configs for OpenCode 1.18.31 (`opencode.json`, `opencode run`) and omp 18.2.4 (`.omp/mcp.json`, `xd://mcp__…` tool devices, `omp -p --mode=json`), plus the Claude Code and Codex shapes; shared session/`--vault-file` notes and per-client tool naming.

- CI harness job: pinned `do-harness` v0.1.1 runs the new `ci` signal set (`verification` minus `commitlint`, because pull-request checkouts are merge refs while this repository enforces conventional PR titles) with `--format json --strict`, checks `do-harness status --set ci` evidence freshness, and runs `do-harness eval --strict-fixtures`; the job is required by `ci-success`.

- Semantic judge stage: an optional `SemanticJudge` (plugin-api) between detection and policy classifies candidates as personal/business/test/secret or abstains — it returns labels and confidence, never spans or text, and can never weaken secret redaction. Selected with `--judge heuristics` (new `judge-heuristics` crate: reserved-domain and role-address rules) or `--judge process --judge-command "…"` (new `judge` method in the process protocol, `docs/process-plugin.md`); the default policy keeps values labeled `test`/`business` at ≥ 0.90 confidence and pseudonymizes everything else, and judge failures, out-of-range or duplicated indices, and confidences outside `0..=1` fail the call closed.

- `ProcessingContext` and recipient-aware policy: `ProcessingContext` (purpose, `RecipientClass`: `Local`/`Trusted`/`External`/`Unknown`, jurisdiction, `DataCategory`: `NonPersonal`/`Personal`/`SpecialCategory`) is threaded through `Policy::plan` and `PrivacyPipeline::sanitize`. `DefaultPolicy` blocks special-category data to external or unknown recipients and blocks personal data to unknown recipients, while local recipients keep non-secret values.
- Policy `Action::Block` and `Action::Review`: pipeline fails closed (`PipelineError::Policy`) when policy returns either action, before transformation. Process policy and transformer plugins support wire actions `block` and `review`.
- Central span validation: `PrivacyPipeline::sanitize` validates detector spans (character boundaries, bounds, input value matching, longest-span-wins overlap resolution) before judging and planning.
- Vault lifecycle and locking: `Vault::delete_scope` and `Vault::expire` trait methods with default no-ops; `MemoryVault` supports configurable TTL expiry (`with_ttl`), eager/lazy expiration, and scope deletion; `JsonVault` serializes concurrent multi-process writers via advisory file locking (`fs2`) over `<path>.lock` and supports `delete_scope`.
- Client-facing enforcement context: MCP `context.sanitize` accepts optional `recipient`, `data_category`, `purpose`, and `jurisdiction` arguments, and CLI `sanitize` gains `--recipient`, `--data-category`, `--purpose`, and `--jurisdiction` flags. Omitted fields keep the conservative `external`/`personal` defaults; unknown enum names or wrong JSON types are rejected instead of silently downgraded. MCP tests moved to `crates/mcp-server/src/handle/tests.rs`.
- Vault lifecycle surfaces: `PrivacyPipeline::forget`/`expire_vault`, an MCP `context.forget` tool (explicit session required) and CLI `forget` subcommand delete every mapping for a session; `mcp-stdio --vault-ttl-seconds` bounds in-process memory-vault mapping lifetime and the server drops expired mappings before each sanitize. The process-vault protocol gains `vault_delete_scope`, which must be confirmed with `{"deleted":true}` or the call fails closed, and a refusal (`{"deleted":false}`) is an error.
- Configuration file: `do-context-shield.toml` (working directory, then `$HOME/.config/do-context-shield/config.toml`, or an explicit `--config <path>`) supplies defaults for plugin selection (`[plugins]`), vault (`[vault]`), enforcement context (`[context]`), and the process timeout (`[process]`). A CLI flag beats the file value, which beats the built-in default; unknown fields and unknown plugin or context names fail startup instead of silently selecting a different plugin. Every subcommand merges the file (including `restore`/`inspect`/`forget`), `mcp-stdio` builds its `ServerConfig` from the merged values, and `do-context-shield.toml.example` documents the schema.
- Configuration reference and strict vault validation: `docs/configuration.md` documents search order, precedence, per-command applicability, and the fail-closed rules; contradictory `[vault]` combinations (`json` without `vault_file`, a `vault_file` with `memory`/`process`, a `vault_ttl_seconds` with anything but the memory vault) now fail at load, and the runtime vault errors name both the config key and the CLI flag.
- `detector-regex` coverage: credit-card numbers (Luhn-checked 13-19 digit runs, spaces and hyphens allowed), US SSNs (`NNN-NN-NNNN`), IPv6 addresses (full, `::`-compressed, and v4-mapped forms), AWS access key IDs (`AKIA`/`ABIA`/`ACCA`/`ASIA` + 16 chars), and JWT tokens. Equal-span overlaps resolve by pattern order, so `ssn` and `credit_card` win over the looser `phone` shape, and `jwt` joins the secret kinds that always redact instead of pseudonymize.
- `detector-regex` coverage expansion: eight new kinds — `date_of_birth` (`MM/DD/YYYY`, years 1900–2099), `passport` (1-2 uppercase letters + 6-9 digits), `us_drivers_license` (`X1234-56789-01234` shape), `us_bank_routing` (9 digits accepted only when the ABA checksum passes), `slack_token` (`xox[bpras]-…`), `private_key` (full PEM and OpenPGP private key blocks, including PKCS#8 `ENCRYPTED` keys, with a header-only fallback for unterminated keys), `google_api_key` (`AIza` + 35 chars), and `generic_secret` (`password=…`, `secret: …`, `Bearer …`, and underscore-prefixed keys such as `DB_PASSWORD=…`). `slack_token` joins `is_secret_kind`, so it redacts instead of pseudonymizing; the other new credential kinds already matched via their `key`/`secret` substrings.

- Local-model judge example: `examples/laya-judge.py` implements the process-protocol `judge` method over a local Laya checkpoint (one typed `choice` question per candidate, no text generation, fail-closed answer mapping, abstention when a question overflows the model's option budget), with an offline `--stub` agent and a `--self-test` mode so the black-box CLI tests (`cli_judge_laya`) and smoke checks run without the model or the `laya` package; `docs/process-plugin.md` documents the pairing with the GLiNER2 detector, checkpoint download sizes, latency/timeout guidance, and the calibration caveats.

- `detector-gliner2` fragment backend: GLiNER2 span exports (encoder + token_gather + span_rep + schema_gather + count_pred_argmax + count_lstm_fixed + scorer + classifier, flat or under the legacy `fp16_v2/`/`fp32_v2/` subfolders) now run in-process through the new optional `gliner2-rs` dependency, making the GLiNER2-PII family (`fastino/gliner2-privacy-filter-PII-multi`, 42 types, Apache-2.0) usable behind the existing `gliner2` feature alongside the single-file BIO path. The eight ONNX sessions load lazily on a dedicated worker thread (`ort` sessions are not `Send`), cache for the detector's lifetime, and long inputs are chunked by the engine; `GLiNER2.5` boundary exports (`boundary_manifest.json`) and incomplete file sets keep failing closed. `docs/plugins.md` documents both layouts and the recommended models.

- Hybrid detector: `--detector hybrid` (also `[plugins] detector = "hybrid"` and the MCP server's detector field) runs `detector-regex` and the `gliner2` model over the same input and merges their entities — the recommended regex + model stack. When the two disagree, regex wins: any model entity overlapping a regex entity is dropped before the pipeline's longest-span-wins pass, so a noisy model fragment can never displace (or fragment) an authoritative regex span. Either half failing fails the call closed, so an unconfigured or unusable model never degrades silently to regex-only. New generic `detector-hybrid` crate wired through the plugin registry, CLI, and MCP server; `docs/plugins.md`, `docs/configuration.md`, and `docs/client-integration.md` document th…

- MCP tool surface in the configuration file: `[plugins] tools = "sanitize,inspect"` (also `DO_CONTEXT_SHIELD_TOOLS`) pins the exposed MCP tools the same way `--tools` does, so a hardened deployment can record the fail-closed surface in `do-context-shield.toml` instead of a flag list; the list is validated at startup against the same names the flag accepts, and `--tools` still wins.

- `DO_CONTEXT_SHIELD_*` environment overrides for every configurable name (`DETECTOR`, `POLICY`, `TRANSFORMER`, `JUDGE`, `TOOLS`, `VAULT`, `VAULT_FILE`, `VAULT_TTL_SECONDS`, `RECIPIENT`, `DATA_CATEGORY`, `PURPOSE`, `JURISDICTION`), applied over the file and under CLI flags (CLI > environment > file > default). Values are validated like file values, with errors naming the variable; an unset or empty variable keeps the file value. `docs/configuration.md` documents the precedence table.

- Test coverage for previously untested documented rules: the process-plugin 8 MiB response cap (a fixture mode emits one byte past the cap and the call fails closed), `detector-regex` positive detection for `ipv4` and `iban`, vault-TTL rejection for `json`/`process`/`vault_file` selections, config auto-discovery from the working directory and `$HOME/.config/do-context-shield/config.toml`, and an exhaustive check that every GLiNER2-PII credential label is a `is_secret_kind` (with `card_expiry` deliberately excluded).

- Non-reversible transformers: `--transformer generalize` (also `[plugins] transformer`, `DO_CONTEXT_SHIELD_TRANSFORMER`, and the MCP server's transformer field) replaces every pseudonymization target with one kind-only `__DO_PRIVATE_<KIND>__` token, and `--transformer mask` keeps only the last four characters (`*************.com`). Neither writes to the vault nor returns mappings, so `restore` is a no-op on their output and repeated values of one kind become indistinguishable; the kind-only token is shape-checked against the placeholder grammar (invalid kinds fail closed) and is deliberately not the minted shape a vault can resolve. Secrets stay redacted under both. New `transformer-generalize` and `transformer-mask` crates wired through the registry, CLI, config, MCP server, and docs.

- At-rest encryption for the JSON vault: `--vault-key-file`, `DO_CONTEXT_SHIELD_VAULT_KEY_FILE`, or `[vault] vault_key_file` (a 64-hex-character key file, owner-only on Unix) switches every write to an XChaCha20-Poly1305 envelope with a fresh 192-bit nonce and the format marker bound as associated data. A plaintext vault is never rewritten silently — it is migrated once with the new `encrypt-vault` subcommand, which goes through the temporary-file-and-rename path and preserves every mapping. A wrong key, a modified envelope, a plaintext file opened with a key, and an encrypted file opened without one all fail closed with a named reason; `mcp-stdio` and the config/env surfaces accept the same key file.

- `skill-evals` sensor (`scripts/check-skill-evals.sh`, in the `verification`, `release`, and `ci` sets): graded skill-eval success is now part of recorded evidence instead of a separate CI step. The raw `do-harness eval --strict-fixtures` exits 0 on a failed graded assertion (only the pass-rate column drops) and produced no output under `--format json` in 0.1.1, so the sensor wraps the command and fails on any verdict that is not `structure=ok evals=<n>/<n> fixture=ok` (never `--bless` a failure). The `skills` sensor now also checks `.agents/SKILLS.md` against `.agents/skills/` — a missing, unknown, duplicated, or mislinked index row fails instead of steering the next agent to the wrong guide.

- Test coverage for previously untested documented behavior: the `[process] timeout_ms` file value now has a binary-level timeout test (only the flag had one), and the `DO_CONTEXT_SHIELD_*` context/transform/judge overrides gained consumer-visible tests — recipient precedence changes the policy outcome, invalid recipient/data-category/jurisdiction values fail closed with no sanitized output, data-category and transformer/judge selections reach the pipeline, and the MCP server default follows the environment while a per-call argument still overrides it.

- Effective-configuration diagnostics: `do-context-shield config` prints the merged one-shot selection as JSON with the layer that supplied each setting (`cli`, `environment`, `file`, `default`) — the four-layer precedence was previously only inferable by comparing sanitization outcomes. The report is a whitelist: validated plugin and vault names, enforcement-context values, numeric limits, and presence booleans for path- and command-shaped settings; raw process commands, filesystem paths, key material, and the free-form `purpose` value never appear, so the output is safe to paste into an agent context. `effective_vault` and the failure on a contradictory selection come from the same classifier `sanitize` uses (`build_vault` now shares it), so the report cannot drift from the runtime selection.

- Detector quality benchmark for the default regex detector (`crates/detector-regex/tests/quality.rs`, run with `cargo test -p do-context-shield-detector-regex --test quality -- --nocapture`): three in-process corpora — 475 generated values covering every kind the pattern table declares, each with its required shape and checksum (Luhn, ABA, IBAN mod-97, IPv6 forms, PEM blocks, …) and each required to be detected at its exact span; adversarial lookalikes that are invalid by their kind's own rule and must not match; and a benign prose/code corpus that must produce no entities. The kind list is read from `patterns.rs`, so a new spec without a generator fails the benchmark. `docs/plugins.md` documents it, including the word-boundary span rule for credential patterns.
- JSON-vault TTL (the backlog's `vault_ttl_seconds` gap): persisted mappings now carry a Unix timestamp, `vault_ttl_seconds`/`--vault-ttl-seconds` apply to the JSON vault as well as the memory vault (only the process vault still rejects it), and the semantics are documented and tested — reads hide an expired mapping, the next locked write or `expire` purges it, nothing is deleted before a full TTL elapsed, counters are never reset so an expired token is never reissued for a different value, records written before the TTL was configured are stamped at the next locked write instead of being purged or silently ignored, and `forget` stays the immediate eraser. A restarted `mcp-stdio` no longer resolves a placeholder whose persisted mapping outlived its lifetime; `plugin-registry::json_vault` takes the optional TTL (every caller migrated).

### Changed

- **Breaking:** `Action::Review` is removed — human review belongs outside the boundary (a review queue needs an authenticated approver and a durable spool, neither of which fits a local, credential-free process). A plan can now refuse only with `Action::Block`, which keeps its unchanged fail-closed path and `input blocked by policy` error; a process child that still answers `review` fails closed as an unknown action (`process policy returned the unknown action `review``). The enum, the process wire protocol, the policy/transformer guards, docs, guides, invariants, and the backlog entry are updated; map a former review decision to `block` and route the human step in the harness or caller.

- MCP tool namespace rename: tools are now `context.sanitize`, `context.restore`, `context.inspect`, and `context.forget` (formerly `private.*`). `context.restore` strictly requires an explicit `session` parameter with no fallback scope, preventing accidental shared-scope raw value restoration.
- License: changed from MIT to PolyForm Noncommercial 1.0.0; added CLA for contributors and commercial licensing contact.
- MCP 2026-07-28 error handling: failures inside an enabled tool (invalid arguments, policy block, pipeline error) return a `CallToolResult` with `isError: true` and `resultType: "complete"` instead of a JSON-RPC `error`; JSON-RPC errors remain for protocol failures (malformed JSON, invalid request, unknown method or tool, non-object `params`/`arguments`, disabled tool) with the standard codes (`-32700`/`-32600`/`-32601`/`-32602`, replacing the blanket `-32000`). Protocol metadata uses the namespaced `params._meta["io.modelcontextprotocol/protocolVersion"]` / `["io.modelcontextprotocol/clientCapabilities"]` keys; a present-but-unknown version is rejected before dispatch with `-32022` and the supported list, a malformed one with `-32602`, while a request without the version key only warns on stderr and is answered as a pre-2026 client. `server/discover` and `tools/list` answer with `resultType: "complete"` and the private cache hints (`ttlMs: 300000`), `serverInfo.version` follows the crate version, and an id-less message is never dispatched, so a notification can never sanitize, restore, or delete.
- `is_secret_kind` now covers the full credential taxonomy: any kind containing `token` or `password` (plus `card_cvv` and `recovery_code`) joins the existing `key`/`secret` substrings, so GLiNER2 labels like `access_token` redact instead of entering a reversible vault mapping; `card_expiry` stays pseudonymizable as PII.
- MCP configuration is opt-in: `mcp-stdio` reads `do-context-shield.toml` only when `--config <path>` names it (auto-discovery stays for the one-shot commands). An MCP client spawns the server with the project as its working directory, so a repository shipping that file could otherwise select `process` plugins, loosen `[context]`, or expose `context.restore` merely by being the server's cwd; without `--config` the server starts from built-in defaults (trusted `DO_CONTEXT_SHIELD_*` environment overrides still apply). The registration example and the configuration/plugin docs now carry the explicit absolute path.
- Enforcement-context semantics: `DefaultPolicy` fails closed on an unknown jurisdiction — special-category data to a trusted recipient is blocked while `context.jurisdiction` is unset (external and unknown recipients already blocked), and a declared jurisdiction keeps the previous pseudonymize behavior. `purpose` is documented and pinned as forwarded intent for policy plugins: the built-in default does not read it, and it can never loosen a decision. Both fields were validated and carried through every adapter and then ignored, so `--jurisdiction`/`--purpose` (and their config/MCP forms) looked enforced when they were not.

- Supply chain: CI and `CONTRIBUTING.md` fetch the `do-harness` installer from the commit the `v0.1.1` tag points at (`32120c3644ac30236970809e2745981657efd5a7`) instead of upstream `main`, so an unrelated upstream change cannot alter the executed script; the binary version pin is unchanged.

- Merge workflow: pull requests are armed with GitHub auto-merge (`gh pr merge --auto --squash --delete-branch`), which merges only when the required checks pass on an up-to-date branch. `AGENTS.md`, the harness guide, and the invariant catalog now state the other half explicitly: auto-merge waits for CI, never for review, so it is armed only while no review comment or review is unanswered, every comment is addressed (fixed or answered, with auto-merge disabled while one is open), and a comment arriving before the merge is handled rather than merged over; pushing new commits to a branch while auto-merge is armed is forbidden because the merge fires on the revision that first passed checks, silently stranding later commits on an orphaned remote ref (push first, arm last, or disable auto-merge before follow-ups).

- `skill-evals` sensor hardening: one local run once produced no per-skill verdict at all (the nested `do-harness eval` aborted before evaluating anything; 11 replays and four CI runs since are green). The wrapper now retries once when — and only when — an attempt prints no verdict line: graded and structural outcomes always carry `evals=<n>/<m>`, so an empty verdict set cannot be a graded failure, and a retry can never turn a graded regression green while a deterministic breakage still fails on the second attempt.

- Restore performance for the JSON vault: `Vault::resolve_many` (new trait method with a per-token default) lets `restore` resolve every placeholder of one call against a single snapshot. The JSON vault re-read and re-parsed its whole file per token before this (measured with 5 000 mappings: ~9 ms per token, 4.5 s for a 500-placeholder document; now ~8 ms total), the memory vault scans its mappings once instead of once per token (17 ms → 1.8 ms for 500 tokens), and third-party vaults keep the default loop. The snapshot is read per call, never cached across calls, so a scope deletion performed by another process stays visible — the previously measured `DefaultPolicy::plan` judgment search (6 µs at 64 entities, 18 ms at a synthetic 8 192) was left unchanged as not warranted.

- Harness guide: recorded the do-harness 0.1.1 freshness trap — `status` compares the uncommitted workspace and config fingerprints rather than HEAD, so evidence recorded at one commit still reported `current` after a source change was committed (reproduced after a pull and after a local commit); the harness gotcha and the verification invariant now require re-running the set after a pull/merge/rebase/commit before quoting freshness. Uncommitted edits are still detected correctly, and CI is unaffected because `verify` and `status` run in the same checkout.

- Sanitize performance for the JSON vault: the pseudonymizing transformer now stores all of a call's mappings with one `Vault::get_or_insert_many` (default: per-item loop, so third-party and process vaults are untouched; `vault-json` overrides it with one lock, one reload, and one persist). Measured with 5 000 mappings: 200 new entities took ~3 s before and ~52 ms after (50 ms of that is the single file write); 200 entities into 1 000 mappings went from 525 ms to 5 ms. A failed batch leaves the stored file unchanged instead of persisting a partial prefix, and the one-snapshot-per-call rule (no cross-call caching, external deletion stays visible) is unchanged and tested.

- Internal decomposition, before the files reached the 500-line ceiling: the MCP request handler is split into `handle/{envelope,protocol,tools,args}.rs` (dispatch stays in `handle.rs`) with its test module split into `handle/tests/pipeline.rs`; `plugin-api`'s stage contracts move to `traits.rs` (public paths unchanged through re-exports); `vault-json`'s `Vault` implementation moves to `vault.rs`; and the detector quality benchmark becomes `tests/quality/{main,corpus}.rs`. No behavior change — `scripts/check-loc.sh` now reports no near-limit files, where five files had crossed the 450-line guide (two pre-existing, three from this cycle's additions).

### Fixed

- Secret tokens ending in `-` are no longer lost by the regex detector (`crates/detector-regex`): the right `\b` anchor could not bind after a trailing hyphen, so a floor-satisfying value (`glpat-` + 20 chars + `-`) was reported one character short and a value one character below the floor plus `-` (`glpat-` + 19 chars + `-`) was missed entirely — raw, across every policy and transformer, because nothing reached the policy stage. The six hyphen-admitting patterns (`api_key`, `slack_token`, `google_api_key`, `pypi_token`, `gitlab_token`, `jwt`) now pin the right edge without lookaround (unsupported by the `regex` crate): a greedy alphabet run keeps the full value, and a recovery alternative restores exactly one trailing `-` at the length floor (`[A-Za-z0-9]{N-1}-`). A floor-satisfying `…-` is now one complete secret span instead of a trimmed one, per the corrected contract in `docs/plugins.md`; the quality benchmark generates hyphen-terminated values for all five token kinds and the detector unit tests pin the full-span and below-floor behavior.

- Release publishing: `scripts/publish-crates.sh` published from a hardcoded `ORDER` that omitted three workspace crates (`detector-hybrid`, `judge-heuristics`, `policy-matrix`) and placed `plugin-registry` before its normal dependency `plugin-process`, so a real `cargo publish` run failed at `plugin-registry` when crates.io could not resolve the missing/unpublished siblings — and the `--dry-run` rehearsal only lists package surfaces over the same array, so it could not catch either defect. The array now follows the `cargo metadata` dependency tiers (plugin-api → the 14 tier-1 plugin crates → plugin-registry → mcp-server → the CLI), and the new `publish-order` sensor pins both properties.

- `RecipientClass` and `DataCategory` serialized as PascalCase (`Personal`, `SpecialCategory`, `Trusted`, ...) under a serde derive, while every documented and user-facing surface uses lowercase (`recipient`/`data_category` in `do-context-shield.toml`, the CLI flags, the MCP arguments, and the process protocol all name `personal`/`special_category`/`trusted`/...). The first serde-visible consumer (the new `[policy_matrix]` `purpose_rules`) surfaced it: a documented lowercase value failed config parsing with `unknown variant \`local\``. Both enums now carry `#[serde(rename_all = "snake_case")]`, matching their `as_str`/`parse` names exactly; no other serialized shape changed.

- `Action::Review` is diagnosable: the pipeline still fails the call (no review flow exists), but the error now reads `input requires review (Action::Review); no review flow is configured, so the call fails closed` instead of collapsing into `input blocked by policy`, so an operator or harness can tell "needs a human" from "denied". `Block` keeps its message and wins when a plan carries both actions.

- Configured audit sinks now record `restore` events without changing `PrivacyPipeline::restore` to a mutable receiver; the optional sink is serialized behind a mutex, and a poisoned lock fails closed.

- `plugin-api::resolve_overlaps` resolved equal-length overlapping spans by position, so the left-most span survived a tie that its own documentation — and three call sites — define as "the detector's order decides": `detector-regex` depends on that order for its SPECS precedence, `privacy-core`'s span validation and `plugin-process`'s decoder document it. The sort now compares length only (stable), so equal-length ties keep the reported order and a detector's specificity is preserved; the new test covers equal-length spans that overlap each other at different positions.

- `detector-gliner2` single-file layout: a `config.json` without a usable `id2label` map, or a missing `config.json`, now fails closed with an explicit error instead of decoding every token as `O` and reporting zero entities — a misconfigured export can no longer look like a clean scan. `Gliner2Config::labels` remains the label schema of the fragment layout (`docs/plugins.md`).
- `plugin-registry` now registers the JSON vault it documents: `vault("json")` no longer reports an unknown plugin (it reports that the vault needs a storage path, the new `RegistryError::NeedsArgument`), and both adapters build it through `plugin_registry::json_vault(path, key_file)` instead of constructing `JsonVault` themselves. The registry gains the `vault-json` dependency while the CLI and MCP server drop theirs, so the documented "selected by logical name" rule holds for every storage implementation.
- `detector-gliner2`: a `GLiNER2.5` boundary export in the `fp32_25/`/`fp16_25/` subfolder layout fell through to the engine and surfaced its generic "fragment not found" error instead of the detector's specific "boundary architecture is not supported" message — the check now probes the same three locations as the pinned `gliner2-rs` 0.9.6. `docs/plugins.md` also states the engine's own two-stage overlap rule (per-label score-descending NMS in `gliner2-rs`, then the detector's longest-span-wins) and the worker-thread hosting of the eight sessions.

- Configuration `[context]` now reaches `mcp-stdio`: the values were validated, resolved, and then dropped, so every `context.sanitize` call on a configured server used `external`/`personal` regardless of the file (the `docs/configuration.md` applicability table had documented that drop while `README.md` and `docs/client-integration.md` promised the defaults — the docs now agree with the code). Per-call arguments still override the configured value field by field, and `plugin-selection`/`vault`/`[process]` behavior is unchanged.
- Overlap resolution now matches the documented longest-span-wins rule everywhere: the shared `plugin-api::resolve_overlaps` helper replaces four hand-rolled sort-and-retain copies (central span validation, `detector-regex`, `detector-gliner2`, `plugin-process`), all of which kept the leftmost span instead — a later span covering more text (for example a credential starting inside a shorter entity) was dropped, so the sanitized output kept the uncovered tail of the value while the pipeline reported the shorter kind. Equal-length ties still follow the detector's returned order, which is what keeps `detector-regex`'s specificity order deciding identical spans.
- `detector-regex` validates its two remaining loose shapes before reporting: an IPv4 quad must have four octets that each fit a byte (`999.999.999.999`, `256.100.100.100` are no longer reported) and an IBAN-shaped string must pass the ISO 13616 mod-97 checksum, mirroring the Luhn and ABA post-filters so a typo-shaped string cannot pollute the vault with a pseudonymized non-identifier.
- Vault token lifecycle: legacy JSON mappings are no longer accepted as guessable aliases, long-lived JSON vaults observe cross-process deletions, process-vault inserts require an exact resolution round-trip, and invalid entity kinds fail closed before emitting unrestorable tokens.
- Raw-value egress: `SanitizeResult` and CLI/MCP `private.inspect` output now report entities as `EntitySummary` (kind, byte span, confidence) instead of `Entity`, so no pipeline result, CLI output, or MCP tool response repeats the matched text back to the caller; `SanitizeResult.mappings` (whose only payload was `Mapping.original`) was removed. The no-raw-values invariant is now machine-checked by the privacy-invariants and MCP tests.
- Policy plan enforcement: `PrivacyPipeline::sanitize` now validates the plan before transforming — exactly one decision per detected entity, on the same kind and span, and a secret-kind entity must be `Redact` (or `Block`/`Review`, which fail the call) — so a policy that drops an entity, substitutes a span, or keeps/pseudonymizes a credential fails closed (`PipelineError::Policy`) instead of leaking the raw value or minting a reversible mapping for it.
- Dependency policy: `cargo-deny` and `cargo-audit` now pass on the all-features graph — the reviewed `paste` exception (RUSTSEC-2024-0436, via `tokenizers` behind the `gliner2` feature) is documented in `deny.toml` and `.cargo/audit.toml`, and ISC joins the license allow-list for `libloading` (`ort` load-dynamic).
- `--vault-file` combined with `--vault memory` or `--vault process` is rejected instead of silently ignored, and a process transformer's text-consistency errors (leftover or dropped values) are reported ahead of vault lookup failures.
- Vault kind-aliasing: dedup keys now include entity kind, so the same value under different kinds yields distinct kind-tagged tokens (memory and JSON vaults).
- `detector-regex` compiles patterns once per process (`OnceLock`) instead of per call; added longest-span-wins regression coverage.
- Transformer rejects non-char-boundary ranges instead of panicking; `restore` skips malformed placeholders and keeps scanning (recovers nested valid tokens) instead of aborting.
- Configuration discovery: a candidate that exists but is not a regular file (a directory named `do-context-shield.toml`, a dangling symlink) was silently skipped in favour of the next candidate; it is now a read error, so a broken setup cannot look like an absent one. `[context] jurisdiction` is validated as a two-letter ISO 3166-1 alpha-2 code at load time — it was forwarded to policies as written, so a typo (`Germany`, `de-DE`) reached policy decisions unchecked. Both are documented, and discovery now has the tests it lacked: working-directory candidate, `$HOME` candidate, cwd shadowing `$HOME`, missing explicit `--config`, unparsable file, non-UTF-8 file, and the non-file candidate.
- JSON vault: owner-only file permissions on Unix plus reload-on-insert so sequential CLI processes share counters and mappings.
- MCP 2026-07-28 compliance: `cacheScope` uses the spec `private` value, `session` is schema-required for `sanitize`/`restore` (server keeps a `default` fallback for older clients), detector selectable via `mcp-stdio --detector`, and the previously untested server now has JSON-RPC coverage (discover, list, round-trip, scope isolation, error paths).
- Detector overlap resolution: longest-span-wins dedup so `api_key` matches are no longer double-counted as `phone`.
- Zero clippy warnings under `-D warnings` (error docs, lint migration, envelope construction without macro-hidden moves).
- Wired root `tests/` invariants into `crates/privacy-core/tests/privacy_invariants.rs` as real end-to-end tests (PII absence, stable placeholders, secret redaction, scope-limited restore).
- CLI configuration scope: `restore`, `inspect`, and `forget` used to build the whole pipeline from the merged configuration, so a plugin that only `sanitize` runs could fail them — `inspect` exited 1 on a config whose `[vault]` had no command, `forget` on a config whose `policy`/`transformer`/`detector` could not be constructed. They now build only the stage they run (the vault, the detector, the vault) and leave the rest at their built-in defaults, which is what `docs/configuration.md`'s applicability table says; `crates/do-context-shield-cli/tests/cli_config_scope.rs` pins the matrix.
- Pre-commit hook: the formatting sensor now runs the do-harness command (`cargo fmt --all -- --check`) instead of bare `rustfmt --check`, which cannot resolve `edition.workspace = true` and false-failed on edition-2024 files. The hook also refuses commits while `HEAD` is `main` (branch protection only accepts pull requests) and scans staged content with `gitleaks` when it is installed locally, skipping with a note otherwise.
- CI/CD: `actions/labeler`, `amannn/action-semantic-pull-request`, `gitleaks/gitleaks-action`, and `release-drafter/release-drafter` updated to their Node 24 releases (GitHub removes the Node 20 runtime from hosted runners on 2026-09-16); the secret-scan workflow grants `pull-requests: write` so gitleaks can post its findings comment instead of warning `Resource not accessible by integration`, and the release-drafter bump also drops its spurious `pull_request_target.<type> is not a known webhook name` warnings. `.github/release-drafter.yml` now uses the v7 category model (`when` conditions and `version-resolver`/`semver-increment` categories) instead of the deprecated `categories[].labels` and top-level `version-resolver` keys, keeping the previous label-to-version mapping (`major`, `feature`/`enhancement` → minor, `bug`/`patch`/`chore` → patch). The release-drafter workflow now dry-runs the same action and config on pull requests under read-only permissions, so action and config warnings appear in the PR check instead of after the merge.
- Skill-eval fixtures: the `fail-closed-boundary` case-1 assertion pointed at a phrase that wraps across lines in `SKILL.md`; the needle now targets the line-stable stage-ownership table text, restoring the skill to 10/10 under `do-harness eval --strict-fixtures`.
- `detector-gliner2` ONNX backend: single-file token-classification exports decode correctly end-to-end — tokenization adds the export's special tokens (without `[CLS]`/`[SEP]` the encoder drifted out of distribution and emitted misaligned spans), a span still open at the last non-special token closes there instead of being dropped by the trailing `[SEP]` row, adjacent same-kind `B-`/`I-` tags merge instead of fragmenting word-level entities, and an `I-` tag that switches kind closes the open span instead of silently losing it. `docs/plugins.md` now documents the supported export layout, the recommended `ettin-32m`/`ettin-68m` Nemotron-PII models, the fail-closed fragment behavior, and the GLiNER2-PII / GLiNER2.5 / Laya status.

- Harness guide drift: the `harness` skill's sensor table claimed the `pre-push` hook for the `skills` sensor (it runs in the `verification`/`ci` sets), and nothing checked the table against `do-harness.toml`. The `skills` sensor now verifies that every sensor in `do-harness.toml` has a row and that a row only claims a stage the sensor is wired into (the tables of CI-only gates stay allowed to claim CI), so a stale row fails the gate instead of steering the next change to the wrong one.

- Jurisdiction shape is enforced at every layer, not only in the config file: `--jurisdiction` rejects a malformed code at argument parsing (exit 2, before stdin is read), `context.sanitize` returns an `isError` result and never falls back to a valid server default, and `DefaultPolicy` treats a missing *or malformed* jurisdiction as unknown — `""`, `Germany`, `DEU`, `de-DE`, `D1`, and `é` can no longer satisfy the trusted-recipient special-category condition through the CLI, MCP, environment, or a direct library call. One shared predicate (`plugin-api::is_valid_jurisdiction`) backs the file, environment, CLI flag, MCP arguments, and policy, and the MCP schema advertises `"pattern":"^[A-Za-z]{2}$"`.

- Detector output contract: `PrivacyPipeline` rejects an empty detector span (`start == end`) before the value-equality check, so the pseudonymizer can no longer mint a token for a value that does not exist, and `inspect` now runs the same validation and overlap resolution as `sanitize` — invalid spans, values, kinds, or confidences fail inspect instead of being disclosed as findings.

- `Vault::delete_scope` no longer defaults to a successful no-op: a vault that cannot delete a scope inherits an unsupported-operation error, so `forget` (CLI and `context.forget`) fails closed instead of acknowledging a revocation while the mapping keeps resolving. The memory, JSON, and process vaults already implemented deletion; the trait documentation and the plugin-development guide now state the requirement.

- CLI command discoverability: root help and every `--help` page show each command's own description (`Sanitize sensitive text from stdin`, `Restore placeholders from stdin within an explicit session`, …) instead of the flattened `Enforcement context for sanitize` / `Timeout shared by every process plugin` argument-group comments that clap had been using as command summaries.
