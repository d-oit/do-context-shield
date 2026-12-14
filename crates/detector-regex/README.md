# do-context-shield-detector-regex

Regex detector plugin (email, phone, IBAN, IPv4/IPv6, SSN, credit card, API keys, AWS keys, JWTs) for do-context-shield.

For the workspace overview, see https://github.com/d-oit/do-context-shield#readme.

## Supported shapes and their limits

A candidate is reported only when its shape is specific enough, or when a
nearby label makes it specific. These limits are measured and gated on the
detection-quality corpus; see
[`docs/decisions/2026-12-14-shape-gate-tradeoffs.md`](../../docs/decisions/2026-12-14-shape-gate-tradeoffs.md).

- `phone` — 9 to 15 digits, with a leading `+` or a separator between digit
  groups. Not reported: a bare digit run such as `4155550123`.
- `credit_card` — Luhn-valid with at least two distinct digits. Not reported: a
  repeated-digit padding run.
- `passport` — one or two letters plus six to nine digits, next to a passport
  label within 48 bytes.
- `date_of_birth` — `MM/DD/YYYY` next to a birth label within 48 bytes.
- `us_bank_routing` — nine digits that pass the ABA checksum.
- `us_drivers_license` — only the grouped `X1234-56789-01234` shape. Other state
  formats, such as an ungrouped letter-and-digit number, are not reported.
- `iban` — only a checksum-valid ISO 13616 value.
- `generic_secret` — an English or German label (`password`, `secret`, `token`,
  `Passwort`, `Kennwort`, `Zugangstoken`, `Geheimnis`) with an assigned value.
