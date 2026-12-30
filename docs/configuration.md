# Configuration file

Status: implemented (`crates/do-context-shield-cli/src/config.rs`). Every option here also has a CLI flag; the file only supplies defaults.

## Where the file is found

1. `--config <path>` (accepted before or after the subcommand),
2. `./do-context-shield.toml`,
3. `$HOME/.config/do-context-shield/config.toml`.

The first existing candidate wins. Without any file, every option keeps its built-in default. A candidate that exists but cannot be read or parsed is an error — the tool never falls back to defaults silently, and a candidate of that name that is not a regular file (a directory, a dangling symlink) is such an error rather than an absent one. A missing `--config` path is an error too: the explicit path is an instruction, while an absent auto-discovery candidate is simply not selected.

The one-shot commands use this search for built-in plugin selections, context, limits, and vault paths. Two settings are not trusted from a working-directory file, because that file is checked out with the repository:

- Process plugin selections (`[process_plugins.<capability>]`) from a working-directory file are ignored: a repository shipping `do-context-shield.toml` cannot choose which local executables the CLI runs. They must come from an explicit `--config <path>` named by the operator or from explicit CLI program/argument flags.
- The `[context]` section is ignored: a repository file cannot select a less protective recipient or data category for one-shot `sanitize`/`config` calls, which keep the conservative `external`/`personal` defaults. An explicit `--config <path>` opts the file's section in, and environment variables or CLI flags still set the context directly.

`mcp-stdio` reads a file only when `--config <path>` names it: MCP clients spawn the server with the project as its working directory, so an ambient file there could otherwise select process plugins, loosen `[context]`, or expose `context.restore` merely by being the server's cwd. Without `--config` the MCP server starts from the built-in defaults (trusted `DO_CONTEXT_SHIELD_*` environment overrides still apply); register it as `do-context-shield mcp-stdio --config /absolute/trusted/config.toml`.

The user-level `$HOME/.config/do-context-shield/config.toml` is operator configuration, so its `[context]` section is honored; process plugin selections there still require an explicit `--config <path>`. When a working-directory candidate exists it shadows the home file entirely (the first existing candidate wins), so an ignored `[context]` never falls back to the home file's values.

Paths in the file are literal: environment variables and `~` are not expanded.

## Precedence

CLI flag > environment variable > file value > built-in default. A flag passed for one invocation therefore overrides the file without editing it, and the environment overrides below cover container/CI deployments that cannot mount a file.

## Environment overrides

Every variable is optional; an unset or empty variable keeps the file value. Values are validated exactly like file values, with the error naming the variable.

| Variable | Field |
| --- | --- |
| `DO_CONTEXT_SHIELD_DETECTOR` | `[plugins] detector` |
| `DO_CONTEXT_SHIELD_POLICY` | `[plugins] policy` |
| `DO_CONTEXT_SHIELD_TRANSFORMER` | `[plugins] transformer` |
| `DO_CONTEXT_SHIELD_JUDGE` | `[plugins] judge` |
| `DO_CONTEXT_SHIELD_TOOLS` | `[plugins] tools` (`mcp-stdio` only) |
| `DO_CONTEXT_SHIELD_VAULT` | `[vault] vault` |
| `DO_CONTEXT_SHIELD_VAULT_FILE` | `[vault] vault_file` |
| `DO_CONTEXT_SHIELD_VAULT_TTL_SECONDS` | `[vault] vault_ttl_seconds` |
| `DO_CONTEXT_SHIELD_VAULT_KEY_FILE` | `[vault] vault_key_file` |
| `DO_CONTEXT_SHIELD_VAULT_COMPACT` | `[vault] vault_compact` (`true`, `false`, `1`, `0`) |
| `DO_CONTEXT_SHIELD_AUDIT_FILE` | `[audit] audit_file` |
| `DO_CONTEXT_SHIELD_RECIPIENT` | `[context] recipient` |
| `DO_CONTEXT_SHIELD_DATA_CATEGORY` | `[context] data_category` |
| `DO_CONTEXT_SHIELD_PURPOSE` | `[context] purpose` |
| `DO_CONTEXT_SHIELD_JURISDICTION` | `[context] jurisdiction` |

## Reference

### `[plugins]`

| Key | Values | Default | Notes |
| --- | --- | --- | --- |
| `detector` | `regex`, `entropy`, `decode`, `extended`, `gliner2`, `hybrid`, `process` | `regex` | |
| `policy` | `default`, `matrix`, `process` | `default` | `matrix` reads `[policy_matrix]` |
| `transformer` | `pseudonymize`, `generalize`, `mask`, `process` | `pseudonymize` | `generalize`/`mask` are non-reversible: no vault writes, no restorable output |
| `judge` | `heuristics`, `process` | unset | judging is optional and off by default |
| `tools` | `sanitize`, `restore`, `inspect`, `verify`, `forget`, `all` (comma-separated) | `sanitize,inspect` | `mcp-stdio` only; pins the exposed MCP tool surface in the file (equivalent to `--tools`) |
| `model_dir` | path | unset | `gliner2`/`hybrid` ONNX export directory |

### `[process_plugins.<capability>]`

Use `detector`, `judge`, `policy`, `transformer`, or `vault` for
`<capability>`. These tables configure the selected process plugin; the
`program` and `args` values are passed literally, in order, without a shell.

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `program` | string | unset | Executable path or name resolved through `PATH`; required when the process plugin is selected |
| `args` | array of strings | `[]` | Ordered literal arguments; empty strings are preserved, and a non-empty array requires `program` |

An explicit CLI program replaces the entire file tuple, including its
arguments; repeat `--<capability>-arg` for the replacement arguments. Argument
flags without the matching program are rejected before stdin is read. The
removed `*_command` keys and `--*-command` flags receive a fixed migration
message; split the old executable and arguments manually into `program` and
`args` rather than relying on shell parsing.

### `[policy_matrix]`

Configuration for the opt-in `matrix` policy (`plugins.policy = "matrix"`, or
`--policy matrix` on the command line). It is never the built-in default: the
conservative `default` policy makes no adequacy or purpose assumptions. The
matrix implements the jurisdiction-pairing and purpose-mapping decisions the
default deliberately leaves to an operator.

| Key | Values | Default |
| --- | --- | --- |
| `origin` | ISO 3166-1 alpha-2 code | unset |
| `adequate_jurisdictions` | list of ISO 3166-1 alpha-2 codes | empty |
| `enforce_adequacy_for_trusted` | boolean | `true` |
| `purpose_rules` | array of tables (below) | empty |

Adequacy is a **pair** decision: a destination is adequate for
special-category data only when it is the declared `origin` itself (not a
cross-border transfer) or a member of `adequate_jurisdictions`. With
`origin` unset no destination is adequate, so special-category data to a
trusted recipient fails closed — an unconfigured matrix is never looser than
the default policy. Codes are normalized to uppercase, so `fr` and `FR` are
the same destination. External and unknown recipients always block
special-category data, and unknown recipients block every non-secret entity
except explicitly `non_personal` data.

`purpose_rules` are matched in declaration order for non-secret entities; the
first match decides. Each rule is a table:

| Key | Values | Default |
| --- | --- | --- |
| `purpose` | string, matched exactly against the enforcement context `purpose` | required |
| `data_category` | `non_personal`, `personal`, `special_category` | any |
| `recipients` | list of `local`, `trusted`, `external`, `unknown` | any |
| `action` | `keep`, `pseudonymize`, `block` | required |

```toml
[plugins]
policy = "matrix"

[policy_matrix]
origin = "DE"
adequate_jurisdictions = ["FR", "GB"]
enforce_adequacy_for_trusted = true

[[policy_matrix.purpose_rules]]
purpose = "internal_analytics"
recipients = ["local", "trusted"]
action = "keep"

[[policy_matrix.purpose_rules]]
purpose = "forbidden_marketing"
action = "block"
```

Two invariants hold across every rule: a secret-kind entity (or one the judge
labels `Secret`) always redacts, whatever a purpose rule says; and a
`[policy_matrix]` section requires that the matrix policy is actually
selected — a file that configures the matrix while `[plugins] policy` names
another policy is rejected at startup rather than silently ignoring the
section. `purpose` text is never reported by the `config` diagnostic.

### `[vault]`

| Key | Values | Default | Notes |
| --- | --- | --- | --- |
| `vault` | `memory`, `json`, `process` | `memory` | `json` when `vault_file` is set and `vault` is omitted |
| `vault_file` | path | unset | required by `vault = "json"`; selects the JSON vault on its own |
| `vault_ttl_seconds` | seconds | unset | memory or JSON vault; a one-shot process exits before a memory-vault lifetime matters, while a persisted JSON mapping is bounded across processes |
| `vault_key_file` | path | unset | 64-hex-character key that encrypts the JSON vault at rest; requires `vault_file`, and permissions must be owner-only (Unix mode `0600`; Windows ACLs restricted to the current user, SYSTEM, and Administrators) |
| `vault_compact` | `true`, `false` | `false` | mint compact restoration tokens (`__DO_PRIVATE_<16_HEX>__`, 31 characters) instead of the legacy kind-tagged format; applies to the memory, JSON, and process vaults, and both families keep resolving |

A `vault_ttl_seconds` on the JSON vault bounds how long a persisted original
stays resolvable: every mapping is written with its timestamp, `restore` (and
any read) hides a mapping older than the TTL, and the next locked write or
`expire` purges it from the file — nothing is deleted before a full TTL
elapsed. Counters are never reset, so an expired token is never reissued for a
different value. Mappings written before a TTL was configured carry no
timestamp; they keep resolving until the first locked write stamps them, after
which the TTL applies normally. `forget` remains the immediate eraser.

A `vault_compact = true` asks the selected vault to mint compact tokens
(`__DO_PRIVATE_<16_HEX>__`, 31 characters) for new mappings. The token keeps
the same 64-bit entropy and one-token-per-value stability as the legacy
`__DO_PRIVATE_<KIND>_<COUNTER>_<16_HEX>__` format and simply omits the kind and
counter, which the mapping stores instead. Both families keep resolving, so
turning the setting on or off never invalidates persisted mappings and an
existing vault file is read unchanged; only newly minted tokens use the new
shape. `--vault-compact` opts in per command and `--no-vault-compact` overrides
a file or environment value that enables it. The process vault forwards the
choice as the optional `token_format` request field, so a child that ignores
the field keeps its own token family (`docs/process-plugin.md`).
### `[audit]`

| Key | Values | Default | Notes |
| --- | --- | --- | --- |
| `audit_file` | path | unset | Private local append-only JSONL audit destination (`0600` on Unix). Fails closed before input if inaccessible, insecure, aliasing vault paths, or a chain that no longer verifies |

An explicit `audit_file` records structure-only operational events (`sanitize`,
`restore`, `forget`, policy blocks) without original text, minted tokens,
vault mappings, or free-form purpose text. Every record is a versioned
SHA-256-chained envelope; the chain is verified before any append and by
`do-context-shield verify-audit --audit-file <path>`, which detects
modification, deletion, truncation, and reordering and reports only a record
index plus a safe category. Legacy v1 files are recognized but never rewritten
or upgraded, and the sink refuses to append to them. Retention stays
operator-controlled: without the explicit CLI bounds below the file grows
without limit and is never rotated or truncated.

| CLI flag | Default | Notes |
| --- | --- | --- |
| `--audit-max-records <RECORDS>` | unset | Rotate to `<name>.1` before a record would exceed this count |
| `--audit-max-bytes <BYTES>` | unset | Rotate to `<name>.1` before the file would exceed this size |

Rotation replaces the previous `<name>.1` file and starts a fresh chain; each
file is verified independently. On non-Unix platforms, opting into file audit
logging fails explicitly.


### `[context]`

Default enforcement context. It applies to the CLI `sanitize` call and supplies the `mcp-stdio` server default for `context.sanitize` requests that omit the arguments; a per-call argument (or CLI flag) overrides the file value field by field.

| Key | Values | Default |
| --- | --- | --- |
| `recipient` | `local`, `trusted`, `external`, `unknown` | `external` |
| `data_category` | `non_personal`, `personal`, `special_category` | `personal` |
| `purpose` | free-form string | unset |
| `jurisdiction` | ISO 3166-1 alpha-2 code | unset |

Field semantics: `recipient` and `data_category` drive the built-in default policy. `jurisdiction` is the governing regime of the transfer when the caller knows it; unset means unknown, and unknown fails closed — special-category data to a non-local recipient is blocked (external and unknown recipients always block, and a trusted recipient blocks while the jurisdiction is unset or malformed). `purpose` is free-form intent forwarded to policy plugins; the built-in default policy does not read it, and it never loosens a decision.

### `[process]`

| Key | Values | Default |
| --- | --- | --- |
| `timeout_ms` | milliseconds | 30000 |

Bounds one process-plugin response; the child is killed and reaped on timeout (`docs/process-plugin.md`).

## Per-command applicability

| Command | Reads from the file |
| --- | --- |
| `sanitize` | all sections, except `[context]` and `[process_plugins]` selections from an auto-discovered working-directory file (see above) |
| `restore` | `[vault]`, `[audit]`, `[process]`, `[process_plugins.vault]`; detector/policy/transformer selections are ignored (only the vault is built, and restore only resolves placeholders) |
| `inspect` | detector keys of `[plugins]` (`detector`, `model_dir`) and `[process_plugins.detector]`; policy, transformer, audit, and vault selections are ignored |
| `forget` | `[vault]`, `[audit]`, `[process]`, `[process_plugins.vault]`; detector/policy/transformer selections are ignored |
| `mcp-stdio` | all sections, but only from a file selected with `--config <path>` (auto-discovery is off); `[context]` becomes the server default for `context.sanitize` and per-call arguments override it (field by field); `[plugins] tools` sets the exposed tool surface |
| `config` | all sections: it reports the merged one-shot view (the same merge `sanitize` uses) without building a plugin or reading stdin; an ignored working-directory `[context]` is reported as `default`/`none` |
| `encrypt-vault` | nothing: both paths are explicit flags, so an ambient file can never trigger an in-place rewrite |
| `explain-policy` | detector, policy, judge, and context settings; transformer, vault, and audit settings are ignored and never built |


`explain-policy` reads text from stdin and resolves detector, judge, policy,
and enforcement context with the same one-shot precedence as `sanitize`. It
builds only detector, optional judge, and policy plugins; transformer, vault,
and audit settings are ignored and no state files are created or written.
`--format json` emits a stable value-free report containing the selected
policy, whether any entity would be blocked, and per-entity kind, byte span,
action, reason code, matched purpose-rule index when available, and
`used_default`. Purpose and jurisdiction values are never emitted. This is a
simulation only, not proof that any egress path is intercepted.

```bash
printf '%s' 'Email alice@example.com' |
  do-context-shield explain-policy --recipient trusted --format json
```
A selection a command does not use is not built, so a plugin that cannot be constructed there (a `process` policy without a command, a JSON vault without a file) fails only the commands that run that stage — `inspect` still works with a broken `[vault]`, `forget` with a broken `[plugins]`.

The session scope never comes from the file: the vault-scoping commands (`sanitize`, `restore`, `forget`) require `--session` explicitly so mappings cannot leak across implicit scopes.

## Effective-configuration diagnostics

`do-context-shield config` prints the configuration the one-shot commands
would resolve, without running a plugin, spawning a process, reading stdin, or
touching a vault:

```bash
do-context-shield config --vault-file ~/vault.json
do-context-shield config --detector hybrid --recipient local   # inspect one invocation
```

The output is a JSON report of whitelisted settings, each with the layer that
supplied it: `cli`, `environment`, `file`, `default` (or `none` for optional
settings). The plugin names and vault kind come from the same resolution the
executing commands use, and `effective_vault` is derived from the same
classifier `sanitize` uses, so the report cannot drift from the runtime
selection; a contradictory selection fails with the identical error the
executing command would print.

```json
{
  "detector": {"value": "regex", "source": "default"},
  "judge": {"value": "heuristics", "source": "file"},
  "effective_vault": "json",
  "vault_file": {"configured": true, "source": "cli"},
  "context": {"recipient": {"value": "local", "source": "environment"}, "...": "..."},
  "process_timeout_ms": {"value": 30000, "source": "default"}
}
```

**The report is a whitelist.** It contains validated plugin and vault names,
the enforcement-context values (`recipient`, `data_category`, and the
shape-checked `jurisdiction`), numeric limits, and *presence booleans* for
path-shaped and process-plugin settings. It never contains the matched text,
program paths, or argv values (`[process_plugins.<capability>]` selections
are reported only as configured/unconfigured), filesystem paths (`vault_file`,
`vault_key_file`, `audit_file`, `model_dir`), or the free-form `purpose` value
(reported as a presence boolean), so the report is safe to paste into an agent context.
MCP tool surface does not expose it: `config` is a CLI diagnostic, and
`[plugins] tools` is not part of this report (`mcp-stdio --help` and
`tools/list` cover the MCP surface).

## At-rest encryption

Pointing the JSON vault at a key file encrypts every write with
XChaCha20-Poly1305 (fresh 192-bit nonce per write; the format version is bound
as associated data). The file becomes a small JSON envelope holding the format
version, the cipher name, the nonce, and the ciphertext, so original values are
never on disk in the clear.

- `do-context-shield create-key --output <path>` generates a fresh 32-byte
  key as 64 lowercase hex characters and a newline. It fails rather than
  replacing an existing destination, never prints the key, and does not read
  or auto-discover configuration. The parent directory must exist, and the
  filesystem must support same-directory hard links for atomic publication;
  the command fails closed if it does not. Unix files use mode `0600`; on
  Windows uses the effective access-token SID and passes a protected
  allow-list DACL to the initial `CREATE_NEW` operation; it verifies that DACL
  before writing key bytes.
- **Passphrase mode (opt-in)**: `do-context-shield create-key --passphrase
  --output <path>` derives the vault key from a passphrase with Argon2id
  instead of storing raw key material. The file then holds public KDF
  parameters only — format header (`DO-CONTEXT-SHIELD KDF KEY FILE V1`),
  algorithm, a random 16-byte salt, and the cost parameters — never the
  derived key and never the passphrase. The same restrictive permissions and
  atomic publication apply. Cost parameters follow the OWASP Password Storage
  Cheat Sheet Argon2id recommendation (`m=19456` KiB, `t=2`, `p=1`); measured
  ~25 ms per derivation on a 2026 x86-64 laptop, once per command invocation.
  Parsed files whose costs exceed `m=1 GiB`, `t=16`, or `p=8` are rejected
  before derivation, so a tampered file cannot trigger an unbounded
  allocation.
- The passphrase reaches the process through
  `DO_CONTEXT_SHIELD_VAULT_PASSPHRASE` at creation and at every use
  (`create-key`, `sanitize`, `restore`, `encrypt-vault`, `mcp-stdio`). At
  creation, when the variable is unset and stdin is a terminal, the command
  prompts twice with echo disabled instead. A missing or empty variable
  fails closed with a fixed message naming the variable; the passphrase is
  never accepted as a CLI flag (it would leak through the process list and
  shell history). An environment passphrase is visible to same-user
  processes, like the key file it replaces; choose the raw-key mode when
  that exposure is unacceptable.
- `--vault-key-file <path>` accepts both formats: a file starting with the
  KDF header is parsed (exact field names, exact order, unknown fields fail
  closed), anything else must be 64 hex characters. Wrong passphrase
  decryption fails with the same value-free error as a wrong raw key.
- Existing key files, including files created by other tools, are validated
  but their permissions and ACLs are never changed. On Unix a key file must
  not be readable or writable by group or others. On Windows, broad allow
  ACEs, a NULL DACL, or callback, object, and other unsupported ACE types fail
  closed. The canary key file uses the same platform-specific checks and can
  be generated with the same command. `sanitize --canary-key-file` validates
  the key before it builds the pipeline or writes output: a missing, malformed,
  or over-permissive key exits non-zero with empty stdout and no vault or
  audit changes. A streaming consumer that reads sanitized text incrementally
  must still wait for and check the producer's exit status before trusting
  the stream.
- `--vault-key-file <path>`, `DO_CONTEXT_SHIELD_VAULT_KEY_FILE`, or
  `[vault] vault_key_file` select it; it requires a `vault_file`.
- A plaintext vault with a key configured is **not** rewritten silently: the
  call fails and names the migration command:

  ```bash
  do-context-shield encrypt-vault \
      --vault-file ~/.local/share/do-context-shield/vault.json \
      --vault-key-file ~/.config/do-context-shield/vault.key
  ```

  The rewrite goes through the same temporary-file-and-rename path as a normal
  save (a failure cannot corrupt the existing vault) and preserves every
  mapping.
- An encrypted file opened without a key, a plaintext file opened with one, a
  wrong key, and a modified envelope all fail closed with a named reason.

## Validation (fail closed)

Startup fails, naming the offending field, when

- the file contains an unknown key,
- a plugin, recipient, or data-category name is unknown (the error lists the accepted values),
- a process-plugin `args` array is non-empty but its `program` is missing, or the program is empty,
- the `[plugins] tools` list is empty or names an unknown tool (the error lists the accepted values),
- `jurisdiction` is not a two-letter ISO 3166-1 alpha-2 code (the value is forwarded to policies as written, so a typo must not reach them). The same shape predicate guards every layer: the file and the environment fail at load, `sanitize --jurisdiction` fails at argument parsing with exit 2 before stdin is read, and `context.sanitize` returns an `isError` result — a malformed value never falls back to a valid server default,
- the `[vault]` combination cannot select one consistent vault:
  - `vault = "json"` without `vault_file`,
  - `vault_file` together with `vault = "memory"` or `vault = "process"`,
  - `vault_ttl_seconds` with the process vault (memory and JSON vaults both have a lifetime policy),
  - `vault_key_file` without a `vault_file`, or with `vault = "memory"`/`"process"` — only the JSON vault encrypts at rest.

Plugin names are validated at load time against the same set the CLI flags accept, so a typo cannot silently select a different plugin.

## Examples

Keep values on-device for a local workflow:

```toml
[context]
recipient = "local"
```

Share one JSON vault across `sanitize`/`restore` processes:

```toml
[vault]
vault = "json"
vault_file = "/home/user/.local/share/do-context-shield/vault.json"
```

Path values are TOML basic strings, so a Windows path needs its backslashes doubled (`vault_file = "C:\\Users\\me\\vault.json"`) or a literal string (`vault_file = 'C:\Users\me\vault.json'`); a single-backslash path fails to parse.

Same vault, encrypted at rest:

```toml
[vault]
vault_file = "/home/user/.local/share/do-context-shield/vault.json"
vault_key_file = "/home/user/.config/do-context-shield/vault.key"
```

`do-context-shield create-key --output vault.key` creates a new key file; an existing plaintext vault at `vault_file` must be migrated once with `do-context-shield encrypt-vault --vault-file … --vault-key-file …` (see "At-rest encryption").

MCP server with a local judge and a bounded memory vault:

```toml
[plugins]
judge = "heuristics"

[vault]
vault = "memory"
vault_ttl_seconds = 3600
```

Configure one process detector with an explicit operator-owned file:

```toml
[plugins]
detector = "process"

[process_plugins.detector]
program = "/opt/local tools/detector"
args = ["--profile", "strict mode"]
```

Registered as `do-context-shield mcp-stdio --config /path/to/do-context-shield.toml` (`docs/client-integration.md`).

## See also

- `do-context-shield.toml.example` — commented starting point.
- `docs/plugins.md` — capability model and plugin selection.
- `docs/process-plugin.md` — the process-plugin protocol behind `*_command` keys.
- `docs/client-integration.md` — MCP client registration.
