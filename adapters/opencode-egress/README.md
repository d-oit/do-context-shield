# OpenCode V2 egress adapter

`do-context-shield-opencode-egress` is a private, optional OpenCode V2 server plugin. It sanitizes the supported OpenCode agent context before dispatch through the `context` hook, using the existing `do-context-shield mcp-stdio` pipeline. It is not a provider proxy or a general network-egress control.

## Setup

Build the local sanitizer binary and install the plugin's pinned JavaScript dependencies:

```sh
cargo build -p do-context-shield
cd adapters/opencode-egress
bun install --frozen-lockfile
```

Register the package directory in `opencode.json` or `opencode.jsonc`:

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

`command` is the path to the executable only; the plugin supplies `mcp-stdio` and its fail-closed sanitizer settings. It defaults to `do-context-shield` on `PATH`. `recipient` defaults to `external`; `dataCategory` defaults to `personal`; `detector` defaults to `regex` and accepts only `regex` or the more aggressive `extended` preset. Optional `purpose` and two-letter `jurisdiction` are forwarded as the same enforcement context accepted by `context.sanitize`. Unknown options and malformed values make outbound context processing fail closed. The child removes inherited `DO_CONTEXT_SHIELD_*` environment variables so ambient jurisdiction or policy settings cannot override adapter options.

OpenCode's current plugin guide supports local package directories in `plugins`; V1 plugins do not run under the V2 plugin API. See [OpenCode plugin loading](https://opencode.ai/docs/build/plugins/) and the [V2 server plugin API](https://opencode.ai/docs/build/plugins/server/).

## Boundary and lifecycle

- Uses the OpenCode `sessionID` as the explicit vault scope, so repeated values stay stable within one session and do not share mappings across sessions.
- Uses the memory vault in its local MCP child. Mappings stay on the machine and are forgotten on session deletion/unload; they are lost if the child exits.
- Sanitizes up to 512 unique strings per hook call in ordered chunks through `context.sanitize_batch`. Each string still uses the existing sequential privacy pipeline and shared session scope. No claim of parallel plugin execution is made.
- Uses at most 4096 active and 4096 deleted-session records, retires inactive mappings after 24 hours, and gives confirmed deletions a 24-hour reuse cooldown. Idle/capacity cleanup excludes sessions with in-flight work and completes vault deletion before the identifier can be reused. Explicitly deleted sessions cannot be reused during a 24-hour cooldown after confirmed deletion.
- Unresolved revocations never expire. If deletion fails or the bounded revocation record set overflows, later context calls fail closed. Recovery from a restart is not guaranteed.
- Starts the local MCP server with only `context.sanitize`, `context.sanitize_batch`, and `context.forget`; it never exposes `context.restore` to the model. The binary must support this batch contract.
- Calls `context.forget` after rejecting new hooks and draining in-flight context work on `session.deleted`, and drains then forgets active sessions during plugin unload. Failure of the lifecycle watcher or a forget call blocks later context processing.
- Fails closed on malformed/unknown context shapes, media or file attachments, oversized context, sanitizer errors/timeouts, invalid configuration, or an unavailable/misbehaving MCP child. Errors are generic and do not include submitted text.

## Threat model

### Protected assets

- Raw sensitive values in prompts, file/tool results, tool definitions, and request options.
- Session-scoped vault mappings and their cleanup at session deletion or plugin unload.
- Integrity of model-bound context: a request that cannot be sanitized must not continue.

### Trust boundaries

- For requests that traverse OpenCode's `context` hook, the adapter sanitizes the supported context before OpenCode dispatches it to a provider. The provider is outside the local trust boundary.
- The plugin passes raw text to its local `mcp-stdio` sanitizer child; sanitized text returns to the hook, while mappings remain in the child's local memory vault.
- The OpenCode host, plugin runtime, local executable, and operating system are trusted and assumed uncompromised. This adapter does not intercept traffic outside the registered hook.

### Attacker capabilities and bypasses

Treat prompts and context added by file reads, tools, or MCP results as attacker-controlled: they may contain sensitive values, malformed or unknown structures, media, or oversized content. The adapter rejects unsupported or invalid context and fails closed on sanitizer or lifecycle errors. An attacker or user able to disable or bypass the plugin, invoke a different client or hook, call a provider directly, or use shell/subprocess or unrelated-plugin network traffic can avoid this boundary; those paths are not protected. The regex detector is not exhaustive.

The loopback fake-provider test verifies the supported hook boundary and failure behavior; it is not proof that every outbound path is intercepted or a canary from an external egress control.

## Limits

This plugin registers only OpenCode's `context` hook. It is not a network filter and does not cover other OpenCode hooks such as title or compaction generation, direct provider/API calls, other clients, shell/subprocess traffic, or network requests made by unrelated plugins. Disabling or bypassing the plugin bypasses this boundary.

The adapter defaults to the built-in regex detector; `extended` is available per the configuration above, while hybrid/NER integration remains deferred.

## Check

From the repository root, `bash scripts/check-opencode-egress.sh` builds the real CLI, typechecks the plugin, runs unit tests, and exercises the MCP sanitizer against a loopback-only fake provider. The integration test checks that the fake provider receives a pseudonymized context, that a sanitizer failure sends no provider request, and that session mappings can be forgotten.
