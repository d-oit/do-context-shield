# Client integration

## MCP

Use `do-context-shield mcp-stdio` as a local MCP server. The server keeps the application mapping vault in the server process and takes an explicit `session` argument, which fits the 2026-07-28 MCP model where protocol sessions were removed but applications may still carry their own handles. The server supports the 2026-07-28 `server/discover` path and a 2025-era `initialize` fallback. The 2026-07-28 revision removed the protocol-level initialize/session handshake, while application state can still be carried explicitly by a tool argument.

Example generic stdio registration:

```json
{
  "mcpServers": {
    "do-context-shield": {
      "command": "do-context-shield",
      "args": ["mcp-stdio", "--config", "/absolute/trusted/config.toml"]
    }
  }
}
```

Modern MCP 2026-07-28 clients discover the server with `server/discover` and then call `tools/list` / `tools/call` without the legacy initialize exchange. Legacy clients can still use `initialize`. See the official MCP release notes for the protocol-era split.

Tool selection and caching contract:

- `tools/list` returns the *enabled* tools in a fixed order (`sanitize`, `sanitize_batch`, `restore`, `inspect`, `forget`, `verify`) with `ttlMs: 300000` and `cacheScope: private` (session-scoped results must not sit in shared caches).
### Batch sanitization

- `context.sanitize_batch` takes `texts`, an array of 1–512 strings, plus the same `session` and enforcement context as a single call. It uses the existing sequential pipeline and one explicit shared session, returning one text block containing a JSON array of sanitized strings in input order. No JSON-RPC batch array is accepted, so a malformed batch executes no member. It is authorization-equivalent to `context.sanitize`, not a substitute for the `forget` permission.
- Batch inputs are bounded by the same MCP transport-byte limit as other requests. An empty or oversized batch executes no member. Sequential handling preserves input order. As with repeated single calls, an in-pipeline failure returns one error for the entire tool call and does not process later items; earlier session mappings remain until ordinary deletion. Invalid text schemas are likewise rejected before any item runs. A successful batch returns an array of sanitized strings. Item indices and submitted text are not echoed.

- `sanitize`, `sanitize_batch`, and `restore` schemas require text input and `session`. `context.sanitize` still accepts a missing `session` as `default` for older clients, but `context.restore` resolves raw values and rejects a call without an explicit `session`. Always send an explicit per-task session.
- **Model visibility (threat model)**: MCP tool results are returned to the *calling model*, so a model-driven `context.restore` hands raw originals into the very context this boundary protects — a prompt-injected model can call it on the sanitized text it holds, or trick a harness into restoring valid session placeholders. `mcp-stdio` therefore exposes only `context.sanitize`, `context.sanitize_batch`, and `context.inspect` by default; enable more with `--tools restore,forget` or `--tools all` when a client explicitly needs it (exposing `restore` requires human-reviewed need). Restore harness-side with `do-context-shield restore --session <id>` (same vault flags as the server) so originals never enter the model loop. `restore` resolves only the exact current token held by the same vault/session; legacy built-in tokens are rejected, so only restore text you sanitized with the current format.
- Tool arguments are enforced, not just declared: a non-object `arguments`, or a missing/non-string `text` for the tools that declare it, is rejected, never a silent empty-input call. Following 2026-07-28 error semantics, protocol failures (malformed JSON-RPC, unknown method or tool, non-object `arguments`, disabled tool) come back as a JSON-RPC `error`, while failures inside an enabled tool (invalid arguments, policy block, pipeline error) come back as a successful result with `isError: true` and the message in `content[0].text`. `context.sanitize` without a `session` argument is the single documented fallback; the CLI requires `--session` on `sanitize`, `restore`, and `forget`.
- Requests may carry the namespaced request metadata `params._meta["io.modelcontextprotocol/protocolVersion"]` and `params._meta["io.modelcontextprotocol/clientCapabilities"]`. When the version key is present it must name `2026-07-28` or `2025-11-25` and come with capabilities; an unknown version is rejected before dispatch with JSON-RPC error `-32022` (carrying the supported list), a malformed value with `-32602`. Without the key the request is answered as a pre-2026 client with one stderr warning, so legacy clients keep working. `server/discover` and `tools/list` answer with `resultType: "complete"` and the private cache hints (`ttlMs: 300000`, `cacheScope: "private"`).
- Wire contract and method schemas are validated before dispatch, and a rejected request never reaches the sanitizer, vault, plugins, or audit sink. `params` must be a JSON object; `params._meta` must be an object. `server/discover`, `tools/list`, and the legacy `initialize` accept only their own fields plus `_meta` (pagination is not implemented, so a `cursor` is rejected rather than silently ignored). `tools/call` requires a non-empty `name` (at most 128 bytes) and an object `arguments` when present; unimplemented task/request fields are rejected. `initialize` is rejected when the request negotiated `2026-07-28` (use `server/discover`) and validates `protocolVersion`, `capabilities`, and `clientInfo` when supplied. Errors never echo submitted arguments.
- `clientInfo` (`params._meta["io.modelcontextprotocol/clientInfo"]` or the legacy `params.clientInfo`) is validated when present — an object with non-empty `name` (≤128 bytes) and `version` (≤64 bytes) strings, unknown sibling keys allowed — but it is **informational metadata only**: the server never uses client identity for authorization, tool selection, or policy.
- Transport limits: each request is one newline-terminated frame of at most `DEFAULT_MAX_REQUEST_BYTES` (4 MiB). A larger frame gets one `null`-id invalid-request error and ends the session; it is never parsed, and an unterminated trailing frame gets one `null`-id parse error at EOF. A complete frame that is not valid UTF-8 gets one `null`-id parse error and is skipped. **JSON-RPC batch arrays are unsupported** in both advertised revisions (batching was removed from MCP after `2025-03-26`): an array is rejected as one invalid request and no member executes, even if a member is a valid mutation.
- `context.forget` deletes every locally stored placeholder for an explicit session (required, no fallback) and answers `{"session":"…","forgotten":true}`; call it when a task's context is done. The CLI equivalent is `do-context-shield forget --session <id>` (same vault flags as `sanitize`/`restore`).
- `context.verify` (opt-in via `--tools verify`/`--tools all`; not model-facing by default) scans agent or model output with the detector chain and answers a value-free report (`entities`, `secrets_present`, `fail_on`, `failed`); it returns an `isError` result when the configured `fail_on` threshold (`secrets` default, `any`, `none`) is met, so callers can gate submission or tool execution. The CLI equivalent is `do-context-shield verify --fail-on <secrets|any|none>`: it exits 0 when the scan completes below the threshold (including `--fail-on none`), 1 when the scan completes and meets the threshold, 2 for an invalid invocation or configuration, and 3 when the scan or its report could not complete — so a CI consumer that reads only the status never treats a failed scan as a clean one. The CLI also verifies a local file tree with `--path`, but MCP stays text-only: a client that wants a directory checked shells out to `verify --path`, which reports per-file counts and totals without values and exits 3 when a skipped candidate makes the coverage incomplete. The MCP tool keeps its `isError` result semantics; this is a narrow sensitive-value check relevant to OWASP LLM05:2026 Improper Output Handling, not general output validation.
- `mcp-stdio --vault-ttl-seconds <SECONDS>` bounds the lifetime of memory-vault mappings and of persisted JSON-vault mappings (combining it with `--vault process` is rejected, because retention stays the child's policy); an expired persisted mapping stays un-resolvable across server restarts (`docs/configuration.md` has the exact semantics). The server also drops expired mappings before every `context.sanitize`, and `resolve`/`get_or_insert` never resurrect an expired mapping. The JSON vault can be encrypted at rest with `--vault-key-file <path>` (or `DO_CONTEXT_SHIELD_VAULT_KEY_FILE`); `restore` and `sanitize` then need the same key.
- `context.sanitize` accepts the optional enforcement-context arguments `recipient` (`local`/`trusted`/`external`/`unknown`, default `external`), `data_category` (`non_personal`/`personal`/`special_category`, default `personal`), `purpose`, and `jurisdiction` (two ASCII letters, advertised as `"pattern":"^[A-Za-z]{2}$"`). An omitted field falls back to the server's configured context (`[context]` in the config file) and otherwise to those conservative defaults; an unknown enum name, a wrong JSON type, or a malformed jurisdiction is an error, never a silent downgrade. The built-in default policy reads `recipient` and `data_category`; special-category data to a non-local recipient is blocked while `jurisdiction` is unset or malformed; `purpose` is forwarded to policy plugins and never loosens a decision. The CLI exposes the same fields on `sanitize` as `--recipient`, `--data-category`, `--purpose`, and `--jurisdiction`, where a malformed jurisdiction fails argument parsing (exit 2).
- Model preflight: run `do-context-shield doctor --detector gliner2|hybrid --model-dir <dir> --format json` before registering a model-backed server. It exits 0 only when the export and ONNX Runtime really load (no network access, no model contents in the report) and otherwise prints a stable `reason_code`; a `hybrid` registration is not ready unless its model half is. `mcp-stdio` accepts `--model-max-tokens <TOKENS>` (default 512) and `--model-threads <THREADS>` (default 2); longer input is scanned in overlapping windows, never truncated.
- Plugin selection: `--detector regex|entropy|decode|gliner2|hybrid|process`, `--judge heuristics|process`, `--policy default|matrix|process`, `--transformer pseudonymize|generalize|mask|process`, `--vault memory|json|process`; for each process capability use `--<capability>-program <PATH>` plus repeatable `--<capability>-arg <ARG>` flags, and `--process-timeout-ms` (`docs/process-plugin.md`). `--detector gliner2` and `--detector hybrid` also need `--model-dir <dir>` and a binary built with `--features gliner2` (`docs/plugins.md`); `--vault json` needs `--vault-file <path>` and cannot be combined with `--vault process`.
- Configuration and loader difference: the one-shot commands (`sanitize`, `restore`, `inspect`, `forget`, `config`) auto-discover `./do-context-shield.toml` in the current working directory or `$HOME/.config/do-context-shield/config.toml` as defaults unless `--config <path>` pins an explicit file. A working-directory file cannot select process plugin executables or a less protective `[context]` unless it is pinned with `--config`; the `$HOME` file's `[context]` is honored, while its process plugin selections still need `--config`. `mcp-stdio` uses an explicit loader that disables working-directory auto-discovery and reads a file *only* when `--config <path>` explicitly names one, ensuring that an ambient project file cannot configure the MCP server. An explicit flag overrides an environment variable, which overrides the file value (`docs/configuration.md`). The MCP tool surface can be pinned in the file with `[plugins] tools = "sanitize,inspect"` instead of repeating `--tools`; for `mcp-stdio` the `[context]` values become the server default of `context.sanitize`, and a per-call argument overrides them field by field.

### Client registration

Any MCP stdio client can register the server — the transport is plain stdio JSON-RPC, so nothing is client-specific beyond the config-file shape. Verified end-to-end in this repository with **OpenCode 1.18.31**, **omp 18.2.4**, and **Codex 0.166.0**. Registration without a model turn is also verified for **Claude Code 2.1.251**; its model turn remains blocked in the verification environment (evidence under "Other clients").

Shared notes for every client:

- **Loader Asymmetry Note**: Direct CLI invocations (`do-context-shield sanitize`) auto-discover `./do-context-shield.toml` in the current repository directory, while registering `mcp-stdio` in the same directory will ignore `./do-context-shield.toml` unless `--config ./do-context-shield.toml` (or an absolute path) is explicitly passed in server `args`. Even for direct CLI invocations, an auto-discovered repository file cannot set `[context]` or process plugin executables: those require `--config`, or an environment variable/CLI flag for the context.
- Keep one stable `session` argument per task. The vault lives in the server process, so a later client run cannot restore an earlier run's placeholders; add `--vault-file <path>` to the server command (JSON vault) when restoration must survive a restart.
- Point the command at the absolute binary path when `do-context-shield` is not on `PATH`.
- **Version Pinning**: To pin a specific release version in harness or template setups, install via `cargo install do-context-shield --version <VERSION>` or download pre-compiled release artifacts attached to the matching tag at `https://github.com/d-oit/do-context-shield/releases/tag/v<VERSION>`.

#### OpenCode

`opencode.json` in the repository root:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "do-context-shield": {
      "type": "local",
      "command": ["do-context-shield", "mcp-stdio"],
      "enabled": true
    }
  }
}
```

- `opencode mcp list` reports `✓ do-context-shield connected` when the registration is healthy.
- Tools surface as `<server>_<tool>` — `do-context-shield_context_inspect`, `do-context-shield_context_sanitize`, `do-context-shield_context_restore`. `opencode run "<prompt>"` drives them non-interactively; tool calls are printed to stderr and the final reply to stdout.

#### OpenCode V2 egress plugin

The optional `adapters/opencode-egress` package registers OpenCode's V2 `context` hook and sanitizes supported agent context before model dispatch. It complements the MCP server registration above; it is a separate local plugin, not an MCP tool. Install dependencies with `bun install --frozen-lockfile` from the package directory, build `do-context-shield`, then load the local package through `plugins` in `opencode.json`/`opencode.jsonc` (OpenCode supports local plugin paths):

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    {
      "package": "/absolute/path/do-context-shield/adapters/opencode-egress",
      "options": {
        "command": "/absolute/path/do-context-shield/target/debug/do-context-shield",
        "recipient": "external",
        "dataCategory": "personal"
      }
    }
  ]
}
```

The plugin uses the OpenCode `sessionID` as the explicit MCP/vault scope, exposes only `context.sanitize` and `context.forget`, and calls `forget` after rejecting new hooks and draining in-flight context processing on `session.deleted`; unload also drains and forgets active sessions. Defaults are `recipient: external` and `dataCategory: personal`; `purpose` and a two-letter `jurisdiction` are optional. It removes inherited `DO_CONTEXT_SHIELD_*` variables from the sanitizer child so omitted fields cannot inherit ambient context values. Invalid options, unsupported message shapes/attachments, oversized context, a failed sanitizer, or failed lifecycle monitoring block the context hook with a generic error. See the [adapter README](../adapters/opencode-egress/README.md), [OpenCode plugin loading docs](https://opencode.ai/docs/build/plugins/), and [V2 server plugin API](https://opencode.ai/docs/build/plugins/server/).

This registers only the `context` hook. It does not cover other OpenCode model calls such as title or compaction generation, direct provider/API calls, other clients, shell/subprocess traffic, or unrelated plugin network requests. Disabling or bypassing the plugin bypasses this boundary; it is not a network filter or universal egress enforcement.

#### omp

`.omp/mcp.json` in the repository root:

```json
{
  "$schema": "https://raw.githubusercontent.com/can1357/oh-my-pi/main/packages/coding-agent/src/config/mcp-schema.json",
  "mcpServers": {
    "do-context-shield": {
      "type": "stdio",
      "command": "do-context-shield",
      "args": ["mcp-stdio"]
    }
  }
}
```

- omp exposes each tool as an `xd://` device — `xd://mcp__do_context_shield_context_inspect`, `xd://mcp__do_context_shield_context_sanitize`, `xd://mcp__do_context_shield_context_restore`.
- `omp -p --no-session --mode=json "<prompt>"` runs a non-interactive turn; the JSON stream carries `tool_execution_start` / `tool_execution_end` events with the tool result.

#### Other clients

- **Claude Code 2.1.251** (registration verified 2026-09-19): `claude mcp add -s project do-context-shield <binary> mcp-stdio` writes a project `.mcp.json` (`type: "stdio"`, `command`, `args`, `env: {}`) and `claude mcp list` reports the server as `⏸ Pending approval (run claude to approve)`; for non-interactive turns, pass a strict one-off config with `--mcp-config <file> --strict-mcp-config --allowedTools mcp__do-context-shield`. A user-approved probe on 2026-12-07 confirmed that configuration connects the local server and exposes only `context.inspect` and `context.sanitize`, but did not reach a model turn: the API returned `authentication_failed` (HTTP 403) on eight retries, with no assistant or MCP tool events; `claude -p` was terminated by a 90-second timeout (exit 124). The model-turn integration remains unverified pending valid local Claude authentication and fresh explicit approval.
- **Codex 0.166.0** (registration and model turn verified 2026-10-30): the table below in the user config `~/.codex/config.toml`, or the same keys passed one-off with `-c` overrides, is accepted and `codex mcp list` reports `do-context-shield … enabled`. Codex reads a project `.codex/config.toml` **only when the project is trusted** (untrusted projects' `.codex/` layers are ignored), so the user config or one-off `-c` overrides are the reliable paths. `codex doctor` reports auth mode `chatgpt` with 0 failures; the usage limit that blocked the 2026-09-19 attempt (`try again at Oct 15th, 2026 10:04 PM`) has expired. With an absolute path to a release binary built from `main`, `codex exec --json` and a prompt asking for the two tools produced:
  - `item.completed` `mcp_tool_call` with `server` = `do-context-shield`, `tool` = `context.inspect`, result `[{"kind":"email","start":8,"end":25,"confidence":0.99}]` (the matched text is not returned);
  - `item.completed` `mcp_tool_call` with `tool` = `context.sanitize`, `session` = `codex-probe-1`, result `Contact __DO_PRIVATE_EMAIL_1_…__`;
  - a final `agent_message` equal to the sanitized text, with no raw address.

```toml
# ~/.codex/config.toml
[mcp_servers.do-context-shield]
command = "/abs/path/do-context-shield"
args = ["mcp-stdio"]
```

```shell
# one-off registration, no config change
codex exec -c 'mcp_servers.do-context-shield.command="/abs/path/do-context-shield"' \
           -c 'mcp_servers.do-context-shield.args=["mcp-stdio"]' "<prompt>"
```

## Skill-only clients

Install `.agents/skills/private-data/SKILL.md` in the client's skills directory. Use the CLI for local sanitization. For reversible cross-process workflows, pass the same explicit `--vault-file` to `sanitize` and `restore`.

## Provider selection

The client still selects Claude, DeepSeek, Qwen, OpenRouter, a local model, or another provider. `do-context-shield` deliberately does not route or own that traffic.
