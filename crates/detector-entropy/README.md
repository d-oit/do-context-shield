# do-context-shield-detector-entropy

Entropy-based detector plugin for `do-context-shield`.

The regex detector only reports values that match a known credential shape.
A secret in an unrecognized format never matches a detector boundary and
passes through raw — the documented "glued-only secret" residual risk. This
detector closes part of that gap the way production secret scanners do:
it scores Shannon entropy over candidate character runs and reports
credential-shaped runs (high entropy, mixed letters and digits) as
`generic_secret`, a kind the pipeline always redacts.

Two admission paths, both deterministic:

- **Context path**: a run of at least 20 characters with entropy of at least
  3.5 bits per character, preceded within 48 bytes by a credential keyword
  (`key`, `token`, `secret`, `password`, `passwd`, `pwd`, `credential`,
  `auth`, `bearer`, `private`).
- **Standalone path**: a run of at least 40 characters with entropy of at
  least 4.7 bits per character, no keyword required. Pure-hex runs of 32,
  40, or 64 characters (UUID, SHA-1, SHA-256 hash shapes common in code)
  are excluded from this path only; an explicit credential keyword still
  admits them through the context path.

Engine-issued placeholder tokens are never reported, so re-sanitizing
already-sanitized text does not destroy restorable mappings.

Select it with `--detector entropy` or `[plugins] detector = "entropy"`.
Like every detector, it can be paired with the others through
`detector-hybrid` or replaced over the process-plugin protocol.
