# Residual-disclosure measurement baseline

Issue #294 requires an independent measurement of what remains in public CLI and
MCP output after sanitization. The suite lives in
`crates/do-context-shield-cli/tests/cli_residual_disclosure.rs` and uses
hand-annotated synthetic fixtures (`corpus_revision: residual-disclosure-v1`).
The checker does not use the detector or `verify` as an oracle.

## Command

```bash
cargo test -p do-context-shield --test cli_residual_disclosure -- --nocapture
```

The command fails if a forbidden credential or identifier remains in any public
output channel, if an annotated control text is lost or a JSON document becomes
unparseable, if right-session restoration does not resolve only the allowed
identifier while secrets stay redacted, if an error response echoes a forbidden
value, or if the deliberately leaking and mutated controls are not flagged.

## Measured baseline (2026-12-18, synthetic fixtures)

| Metric | CLI | MCP |
| --- | --- | --- |
| Tested documents | 5 | 5 |
| Affected documents | 0 | 0 |
| Seeded credential checks / leaked | 8 / 0 | 8 / 0 |
| Seeded identifier checks / leaked | 8 / 0 | 8 / 0 |
| Annotated controls / unnecessary edits | 7 / 0 | 7 / 0 |
| JSON parse success | 1 / 1 | 1 / 1 |
| Right-session restore success | 1 / 1 | not exposed on the default MCP tool surface |
| Error documents clean | 2 / 2 | not measured |

The checked channels are CLI stdout, stderr, audit file, and restored output; and
MCP stdio serialized response (including JSON escaping), decoded payload, stderr,
and audit file. The protected vault file is excluded because it stores original
values by design. Reports and failure messages contain case IDs and counts only.

Fixtures cover multiple findings in one document, repeated identifiers, a JSON
payload, Unicode context, an extended-detector Base64 encoded email and
credential, an over-budget error, and an invalid-UTF-8 error. Empty denominators
are serialized as JSON `null` (for example MCP restore, which the default tool
surface does not expose).

## Limits and follow-ups

- These are synthetic fixtures, not a production disclosure measurement.
- Restoration is measured for the CLI vault path; MCP restore requires the
  opt-in `context.restore` tool.
- New confirmed gaps belong in the same suite with separate counts and a linked
  triage item in `plans/backlog.md`.
