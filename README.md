# do-context-shield

[![CI](https://github.com/d-oit/do-context-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/d-oit/do-context-shield/actions/workflows/ci.yml)
[![Secret scan](https://github.com/d-oit/do-context-shield/actions/workflows/secret-scan.yml/badge.svg)](https://github.com/d-oit/do-context-shield/actions/workflows/secret-scan.yml)
[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/License-PolyForm_Noncommercial_1.0.0-orange.svg)](LICENSE)

A local privacy engine for coding agents.

`do-context-shield` does **not** own the agent loop and does **not** proxy an LLM provider. It creates a privacy boundary that any coding client can use.

```text
Claude Code / OpenCode / Codex / Gemini CLI / custom agent
                         |
                    agent skill
                         |
                    do-context-shield
                  /      |      \
            detect   transform   vault
                         |
                  sanitized context
                         |
                  original LLM client
```

## Installation and Release Contract

`do-context-shield` supports the following release distribution paths:

1. **Prebuilt binaries via `cargo-binstall`**:
   ```bash
   cargo binstall --only-signed do-context-shield
   ```
   `cargo-binstall` verifies the minisign signature for each release archive.
   The metadata is carried by the published CLI crate, so this applies to
   releases published after the metadata change; existing crate versions are
   immutable. Supported targets:
   - `x86_64-unknown-linux-gnu` (Linux x86_64)
   - `x86_64-apple-darwin` (macOS Intel)
   - `aarch64-apple-darwin` (macOS Apple Silicon)
   - `x86_64-pc-windows-msvc` (Windows x86_64)

2. **Homebrew (macOS)**:
   Install from the public tap:
   ```bash
   brew tap d-oit/do-context-shield
   brew install do-context-shield
   ```
   The tap formula selects the macOS architecture and checks its archive
   against the release's `SHA256SUMS`.

3. **crates.io (source build)**:
   ```bash
   cargo install do-context-shield
   ```

4. **GitHub Releases (pre-compiled archives)**:
   Download archives and `SHA256SUMS` from the
   [GitHub Releases](https://github.com/d-oit/do-context-shield/releases) page.

5. **Build from a checkout**:
   ```bash
   git clone https://github.com/d-oit/do-context-shield.git
   cd do-context-shield
   cargo install --path crates/do-context-shield-cli
   ```

See `docs/releasing.md` for release signing and tap publisher setup.

## First vertical slice

- Regex detector for email, phone, IBAN, IPv4/IPv6, SSN, credit-card and US bank-routing numbers, dates of birth, passports, driver's licenses, database connection URIs (`db_credential`: postgres, mysql, mongodb, redis, etc. with credentials), private-key blocks (PEM/OpenPGP/PKCS#8), AWS/Google/Slack/GitHub tokens (classic and fine-grained `github_pat_`), Stripe keys and webhook secrets, Hugging Face/PyPI/GitLab tokens, JWTs, `password=`/`Bearer` style secrets, and common API-key shapes. Structural candidates are validated before reporting: Luhn plus two distinct digits for cards, ABA for routing numbers, byte-bounded octets for IPv4, ISO 13616 mod-97 for IBAN, a phone-number shape (9 to 15 digits with a leading `+` or a separator) for phone numbers, a nearby passport label for passport numbers, and a nearby birth label for dates of birth.
- Entropy detector (`--detector entropy`): scores Shannon entropy over candidate character runs and reports credential-shaped runs no known pattern matches as `generic_secret` (always redacted), with credential-keyword context heuristics suppressing false positives. Closes part of the glued-only-secret residual risk.
- Decode detector (`--detector decode`): scans selected candidate runs through the wrapped detector after one level of hex, Base64 (standard or URL-safe), or percent decoding, mapping findings back to the original encoded span. This can catch some encoded sensitive values; it does not detect prompt injection.
- Extended detector preset (`--detector extended`): one pass that runs the decode-with-regex detector once (structured identifiers plus single-level hex/Base64/percent encoded forms) and the entropy detector over the same text, then merges both by a fixed precedence: specific secret kinds keep an exact tie with `generic_secret`, and a partly overlapping span is split around the higher-ranked one, so the whole sensitive region stays protected and no secret becomes restorable. It also raises the false-positive risk for generated identifiers; the default stays `regex`.
- Process plugins: local executables implement detection, judging, policy, transformation, or storage over newline-delimited JSON. Select a capability with `--<capability> process`, pass its executable with `--<capability>-program`, and repeat `--<capability>-arg` for each literal argument; see `docs/process-plugin.md`.
- Default policy: pseudonymize personal identifiers; redact secrets. An opt-in `matrix` policy (`--policy matrix`, config `[policy_matrix]`) adds jurisdiction-adequacy pair checks and purpose-conditional rules (`docs/configuration.md`); it is never the default, and secrets stay redacted under every rule.
- Optional semantic judge (`--judge heuristics` or a local process judge) that labels candidates; secrets stay redacted regardless of judge output.
- In-memory vault with session scoping, plus an opt-in JSON vault for cross-process workflows that can be encrypted at rest with a key file (`create-key` generates a restrictive key; `--vault-key-file` selects it; `encrypt-vault` migrates an existing plaintext vault). `create-key --passphrase` derives the key from a passphrase with Argon2id instead of storing raw key material — the file holds public KDF parameters only, and the passphrase is supplied through `DO_CONTEXT_SHIELD_VAULT_PASSPHRASE` (or an echo-disabled prompt at creation).
- CLI over stdin/stdout.
- MCP-style JSON-RPC stdio adapter with `context.sanitize`, `context.sanitize_batch`, `context.restore`, `context.inspect`, `context.forget`, and `context.verify` tools.
- Output-side verification (`verify` CLI subcommand, `context.verify` MCP tool): scans agent or model output with the detector chain, reports kinds/spans/confidence without values, and fails closed on credential-category findings (`--fail-on secrets` default, `any`, `none`). `verify --path <file|dir>` applies the same threshold to a whole tree (bounded walk, per-file counts, secret flags, totals, stable numeric ids, and `--redact-paths` to omit file names from the report and its diagnostics for a shared log); `--summary` omits per-file records and skip entries so the report holds only the threshold, aggregate totals, coverage, and verdict, which keeps a CI report small on a large tree (rerun locally without it to find the failing document); a skipped binary or oversized candidate is incomplete coverage and exits 3, so a partial scan is never reported as clean. The CLI reports a status a CI job can trust: 0 below the threshold, 1 when it is met, 2 for an invalid invocation or configuration, and 3 when the scan or its report could not complete, so a finding is never confused with a failed scan. This is a narrow, caller-enforced check relevant to [OWASP LLM05:2026 Improper Output Handling](docs/owasp-llm-2026.md), not general validation of model output or safe execution.
- Agent skill instructions usable by coding clients that can execute shell tools.

### Batch sanitization

`context.sanitize_batch` takes 1–512 `texts`, an explicit `session`, and the same enforcement context as `context.sanitize`. It returns one text block containing a JSON array of sanitized strings in input order. See [MCP batch sanitization](docs/client-integration.md#batch-sanitization).

## Architecture

All runtime capabilities are traits behind `plugin-api`:

```text
Detector -> Policy -> Transformer -> Vault
```

Each implementation is replaceable by name through `plugin-registry`. The core deliberately contains no provider SDK and no network client.

## Commands

```bash
do-context-shield sanitize --session work-1 < prompt.txt
printf '%s' '__DO_PRIVATE_EMAIL_1_9F3A2C7B5D1E4F08__' | do-context-shield restore --session work-1 --vault-file ~/.local/share/do-context-shield/vault.json
printf '%s' 'contact me at alice@example.com' | do-context-shield inspect
printf '%s' 'key = sk-test-0123456789abcdef' | do-context-shield verify; echo "exit=$?"   # 1: secret finding fails the gate
# verify status: 0 below the threshold (including --fail-on none), 1 met the threshold,
# 2 invalid invocation or configuration, 3 the scan or its report could not complete

do-context-shield verify --path ./generated --ext md,txt --fail-on secrets
# ^ one verdict for a tree: per-file counts and totals, sorted order, 0/1/2/3 above
do-context-shield verify --path ./generated --summary
# ^ aggregate-only report (coverage, totals, verdict; no per-file records) for CI
printf '%s' 'contact me at alice@example.com' | do-context-shield sanitize --session work-1 --vault-file ~/.local/share/do-context-shield/vault.json

# File/directory mode: sanitize the context the agent will actually read.
do-context-shield sanitize --session work-1 --path ./ctx --ext txt,log,md --output ./ctx-clean
do-context-shield sanitize --session work-1 --path ./notes.env --in-place   # explicit opt-in rewrite
do-context-shield sanitize --session work-1 --path ./ctx --check            # per-file findings report with coverage, no writes
do-context-shield inspect --path ./ctx                                      # per-file entities with coverage, no values

do-context-shield mcp-stdio --vault-file ~/.local/share/do-context-shield/vault.json

do-context-shield config   # effective plugin/context selection with its source layer

do-context-shield doctor --detector gliner2 --model-dir ~/.local/share/do-context-shield/gliner2-onnx
# ^ local preflight: configured and loadable, or a stable reason_code (exit 1)

do-context-shield verify-audit --audit-file ~/.local/share/do-context-shield/audit.jsonl
# ^ hash-chain integrity report: record index + safe category only
```

`--path` accepts one file or a directory. A directory walk is deterministic (sorted paths), includes hidden files (`.env` counts), and never follows symlinks. It fails closed at its bounds: binary and oversized files (`--max-file-bytes`, default 1 MiB) are skipped with a warning, while undecodable (non-UTF-8) content, a tree deeper than `--max-depth` (default 8), or more than `--max-files` (default 512) matches abort the command rather than silently scanning a subset. The per-file cap is enforced on the bytes actually read, not only on the metadata length, so a file that grows while it is read is never passed as a truncated document; the binary probe is bounded by the per-file allowance plus one overflow byte, and when both the per-file cap and the remaining `--max-total-bytes` budget are crossed, the per-file cap takes precedence (a tie counts as oversized). All documents of one call share the session scope, so the same value mints the same placeholder across files. When several documents are written to stdout, `sanitize` frames each one with a numbered header (`### do-context-shield: document 1`, ...) instead of its path, so directory and file names in the input never enter the stream; a single document keeps the bare stream, and mirrored `--output` files keep their native paths. Pass `--named-headers` to put the file name in those stdout headers instead: file names can contain personal data, and control characters in them are escaped so a name cannot add a header line. The informational `--path` reports (`inspect --path` and `sanitize --path --check`) include the same `coverage` object (`complete`, `selected`, `scanned`) and `skipped` entries (stable id, optional path, and `binary` or `oversized` reason) as `verify --path`, so a caller can require complete coverage; they keep their warning-only exit behavior and write no vault or audit state, while `verify --path` is the CI gate that exits 3 on incomplete coverage. `inspect --path` and `sanitize --path` accept `--redact-paths` to omit file names from reports, skip warnings, and input/detector diagnostics while keeping stable ids and coverage counts; default local runs keep file names usable. Sources are never modified unless `--in-place` is passed; `--output` mirrors the tree to a destination instead. `--output` is checked before any file is touched: a destination that is the input file itself (or a hard link to it), sits inside the input tree, or maps two documents to one file is rejected, and the diagnostic names `--in-place` for an intentional rewrite. Each committed file is staged next to its target, flushed, and renamed into place, so a failed write leaves the previous file intact with no partial content and no leftover temporary file; a new destination file is created owner-only. A batch commits per file: files already written keep sanitized content, and the sources after a failure stay untouched. `--max-total-bytes <BYTES>` caps the decoded text of one call (stdin or every `--path` document) with checked accounting and a one-byte overflow probe; exceeding it aborts the whole call before any write and before a detector sees a truncated prefix, and an exhausted budget is never reported as a clean scan. Skipped binary and oversized candidates do not count against it. The default is unbounded, and the budget bounds input text rather than total process memory (MCP frames keep their own limit).

`restore` only resolves tokens held by the same local vault/session, and only the exact token the vault minted. The built-in memory and JSON vaults add per-mapping entropy, so a fabricated `__DO_PRIVATE_*__` string does not resolve; process vaults own their token policy and must be trusted local plugins. Nothing leaves the process unless a caller explicitly sends sanitized text onward. The optional JSON vault contains original values by design; protect that local file and use it only when cross-process restoration is required.

A `do-context-shield.toml` in the working directory, `$HOME/.config/do-context-shield/config.toml`, or the path passed with `--config` supplies defaults for plugin selection, vault, enforcement context, and the process timeout; explicitly passed CLI flags override it. The MCP server is the exception: `mcp-stdio` reads a configuration file only when `--config <path>` names it, so the project directory it is spawned in cannot configure it. Unknown fields and unknown plugin names are rejected at startup. See `docs/configuration.md` for the reference and `do-context-shield.toml.example` for a starting point.

## Agent skill

Install `.agents/skills/private-data/SKILL.md` into a coding client skill directory (for example `.agents/skills/private-data/SKILL.md`). The skill tells the agent when to sanitize sensitive context and how to restore placeholders after tool/model output.

MCP registration is verified end-to-end with OpenCode 1.18.31 and omp 18.2.4 (`opencode.json` / `.omp/mcp.json`); see `docs/client-integration.md` for the exact configs and the other clients' shapes.

## Security boundary

This first slice is intentionally conservative:

- No telemetry.
- No network calls.
- No cloud model dependency.
- Secrets are redacted rather than pseudonymized.
- Vault scope is explicit.
- The MCP surface defaults to `sanitize` and `inspect`; `restore` resolves raw values and stays out of the model loop unless `--tools` opts it in.
- Sanitized text is a separate value from the original input.

This is a foundation, not a claim of complete DLP coverage. Name/entity detection should be added through a local detector plugin such as GLiNER2 rather than hard-coded into the core.

### What this does not protect against

- **Prompt injection or hostile instructions.** Sanitization rewrites detected spans; it does not neutralize untrusted instructions, jailbreaks, or hidden directives, and it is not a security boundary for instruction integrity.
- **Downstream tool authorization.** The product does not decide which tools a model may call, or what a tool is allowed to read or do.
- **Model output.** Validating, trusting, or acting on a model reply is the caller/harness responsibility, including placeholder-shaped tokens the model invents.
- **A compromised local account.** A same-user process can read the vault, key file, and audit log; the encrypted vault protects data at rest, not from the account that owns the key. Plugin executables and their code are trusted local software, and process isolation is not sandboxing.
- **Complete detection.** The regex detector covers selected structured formats; semantic NER is model-dependent; free-form names and unknown formats can be missed.

### Current detection limits and open items

- Ambiguous shapes need a label or a checksum: an unseparated digit run is not a
  phone number, a passport code needs a passport label, and a date needs a birth
  label. Each gate is measured on the detection-quality corpus; see the
  [shape-gate trade-offs](docs/decisions/2026-12-14-shape-gate-tradeoffs.md).
- A credential glued to ordinary letters is not detected; see the
  [glued-only decision](docs/decisions/2026-10-20-glued-only-secret-detection.md).
- The Claude Code end-to-end client probe is blocked until local Claude Code
  authentication works; see the [client status](docs/decisions/2026-11-11-client-e2e-status.md).

See the [threat model](docs/architecture.md#threat-model) for assets, trust boundaries, guarantees, and the safe deployment profiles (CLI, MCP stdio, encrypted JSON vault, audit logging, process plugins).
See the [OWASP LLM Top 10 2026 mapping](docs/owasp-llm-2026.md) for a per-risk assessment of narrow controls and explicit gaps.

## License

PolyForm Noncommercial 1.0.0 — see [LICENSE](LICENSE). Commercial licenses available — see [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md).
