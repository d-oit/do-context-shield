# do-context-shield-detector-decode

Decode-then-detect detector plugin for `do-context-shield`.

Encoded sensitive values can evade raw-shape patterns. This wrapper applies
the wrapped detector to selected candidate runs after one decode level (hex,
Base64, or percent-encoding), then maps findings to the original span. It finds
only sensitive-value patterns recognized by the wrapped detector; it does not
detect or neutralize prompt injection, jailbreaks, or encoded instructions.

This plugin is a detector *wrapper*: it runs the wrapped detector over the
original input (authoritative spans), then finds encoded candidate runs,
decodes a single level (hex, then Base64 — standard and URL-safe alphabets,
then percent-encoding), runs the wrapped detector over the decoded view, and
maps any finding back to the **original encoded span**. The reported entity
keeps the decoded finding's kind (so the policy treats an encoded credential
as a credential and an encoded email as an email), the original span and value
(so transformations act on the encoded text), and the decoded finding's
confidence discounted by 10%.

Guard rails, all deterministic:

- Raw detections take precedence: a candidate overlapping a raw span is not
  re-decoded or double-reported.
- Engine-issued placeholder tokens are never treated as encoded candidates, so
  re-sanitizing already-sanitized text leaves restorable mappings intact.
- Candidates shorter than 16 bytes and decodes shorter than 6 bytes are
  ignored.
- Decodes must yield mostly printable UTF-8; binary garbage never reaches the
  wrapped detector.
- One decode level per region: decodes are not applied recursively, so a
  nested encoding layer is bounded work, not an unbounded loop.

Select it with `--detector decode` or `[plugins] detector = "decode"`
(registered over the built-in regex detector); compose it over any other
detector through the process-plugin protocol or `detector-hybrid` when a
custom stack needs it.
