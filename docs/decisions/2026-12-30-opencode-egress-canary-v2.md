# OpenCode egress adapter: canary v2 integration decision

- **Date**: 2026-12-30
- **Issue**: #325
- **Status**: decision — decline keyed implementation for this PR, record rationale

## Context

Issue #325 requests segmented canary support for multi-part outbound
requests. The core v2 canary modules (`canary_v2`, `canary_v2_bound`) are
implemented in `crates/privacy-core`. The OpenCode egress adapter
(`adapters/opencode-egress`) sanitizes multi-part context (system prompts,
messages, tool results, tool calls) through the MCP `sanitize` and
`sanitize_batch` tools.

The issue acceptance criteria state:

> The OpenCode egress adapter can opt into exact segment verification or
> explicitly declines a keyed implementation with its design/avoidance
> reason. It cannot claim a security state verified by detecting an unkeyed
> constant or any existing marker.

## Decision

The OpenCode egress adapter **declines** keyed canary v2 integration in this
PR. The core v2 modules are delivered as a foundation. Adapter integration
is deferred for the reasons below.

### Rationale

1. **No key provisioning path**. The adapter spawns the MCP server as a
   child process and communicates over stdio JSON-RPC. There is no
   configuration surface for distributing an HMAC key to the adapter. Adding
   key provisioning (file path, environment variable, or MCP tool argument)
   would expand the adapter's configuration attack surface and require a
   separate security review.

2. **Segment boundary opacity**. The adapter's `sanitizeContext` function
   traverses an arbitrary JSON tree (system, messages, tools, options) and
   sanitizes individual text strings. The "segments" are individual text
   nodes deep in the tree, not top-level message parts. Retaining exact
   segment partitions (as required by `verify_segments_v2_bound`) would
   require restructuring the traversal to track partition identity through
   the tree — a significant refactor with its own risk profile.

3. **Batch sanitization mismatch**. The adapter's `sanitizeBatch` path
   collects unique strings, sanitizes them in batches of up to 512, and
   caches results by original text. This deduplication means the same
   sanitized output can appear in multiple tree positions. Binding canary
   markers to tree positions (rather than unique strings) would conflict
   with the caching layer.

4. **No verifier deployment**. The adapter is an egress sanitizer, not a
   verifier. It sanitizes outbound context before it leaves the machine.
   There is no in-adapter component that would verify canary markers on
   inbound or outbound text. Adding a verifier would require a separate
   trust boundary analysis.

5. **Fail-closed posture already enforced**. The adapter already fails
   closed on every error path (`failClosed()` throws `AdapterError`). Adding
   canary markers would not change the failure mode — unsanitized text
   already cannot leave the adapter.

### What would change this decision

- A documented key provisioning mechanism for adapter configurations.
- A refactored `sanitizeContext` that retains exact segment partitions
  through the tree traversal.
- A deployed verifier component that consumes canary markers.
- A threat model that requires per-segment attestation for the adapter's
  specific egress path.

## Alternatives considered

### Alternative A: Append v2 markers to each sanitized text node

Rejected. The adapter sanitizes individual text strings within a JSON tree,
not top-level segments. Appending markers to each text node would pollute
the tree structure (markers would appear inside JSON string values, tool
call arguments, etc.) and could break downstream consumers that expect
clean text.

### Alternative B: Unkeyed constant marker

Rejected. The issue explicitly states the adapter "cannot claim a security
state verified by detecting an unkeyed constant or any existing marker." An
unkeyed marker provides zero security value — anyone can forge it.

### Alternative C: Defer entirely without core implementation

Rejected. The core v2 modules provide value for other clients (CLI, MCP)
that have clearer segment boundaries and key provisioning paths. Deferring
the adapter should not block the core implementation.

## Follow-ups

- If adapter integration is revisited, start with the scan-based
  `verify_canary_v2` (simpler integration) before attempting content-bound
  `verify_segments_v2_bound` (requires partition retention).
- Document any future adapter integration in `docs/client-deployment.md`.
