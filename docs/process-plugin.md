# Process plugin protocol

Status: implemented for all five capabilities (`crates/plugin-process`, registry name `process` per capability, CLI/MCP flags `--detector process`, `--judge process`, `--policy process`, `--transformer process`, `--vault process`).

Transport: newline-delimited JSON on the child's stdin/stdout. Two execution modes are available:

- **One-shot** (default): one child process is started per operation. The request is written as a single line, exactly one response line is read, and the child is terminated as soon as its answer has been read.
- **Persistent** (opt-in, detector and vault only): one child process is kept alive across many requests. See [Persistent worker mode](#persistent-worker-mode) below.

Every method shares the same driver:

- One response line, capped at 8 MiB.
- `--process-timeout-ms` (default 30 000) bounds the wait for that line. On
  timeout, on every other error path, and after the child has answered, the
  whole **process tree** is terminated: Unix launches each child as its own
  process-group leader and signals the group, Windows assigns it to a Job
  Object configured to kill its members when the host closes the job. Direct
  `Child::kill` is only a fallback when containment cannot be established.
  Reaping is bounded, and a helper thread still blocked on a pipe held by a
  surviving descendant is detached rather than awaited, so the call never
  exceeds `timeout + 500 ms` plus the 100 ms exit grace. After the first
  response line, stdout remains open through the bounded exit decision, but no
  further lines are parsed; this prevents extra output from racing a closed
  pipe while preserving natural non-zero exit failures.
- The writer reports a broken pipe or write failure instead of ignoring it; a call with no usable response line surfaces it as "request could not be delivered".
- A non-zero exit fails even when a response line was printed.
- stderr is discarded and never logged, and error messages never echo input values. The pipeline additionally scrubs the input and detected values from any stage error text before it reaches a caller, so a backend cannot leak a value through an error.
- Process executable selection is structured: pass one `--<capability>-program <PATH>` and repeat `--<capability>-arg <ARG>` once per argument, or configure `program` and an ordered `args` array under `[process_plugins.<capability>]`. Values are passed directly to the executable with no shell, whitespace splitting, quoting rules, or expansion; paths with spaces and empty arguments remain distinct. A missing or blank program fails before input is processed.

## Persistent worker mode

Persistent mode is **opt-in** via `ProcessConfig::with_persistent(true)` (programmatic API; CLI/MCP flags are not yet wired). It is currently implemented for the **detector** and **vault** capabilities. One-shot remains the default for every capability, and there is no silent fallback: if the persistent handshake or any request fails, the operation fails.

### Handshake

On spawn, the host sends a `hello` request (request id `0`):

```json
{"request_id":0,"method":"hello","version":1,"capabilities":["detect"]}
```

The child must respond with the same request id, the same version, and a `capabilities` array containing the requested capability:

```json
{"request_id":0,"version":1,"capabilities":["detect"]}
```

A missing field, wrong request id, unsupported version, or unconfirmed capability fails the spawn. The host never falls back to one-shot mode after a failed handshake.

### Request/response envelope

Every subsequent request adds a monotonic `request_id` (starting at `1`) and a `method` field alongside the capability's ordinary body:

```json
{"request_id":1,"method":"detect","input":"alice@example.com"}
```

The response must echo the same `request_id`:

```json
{"request_id":1,"entities":[{"kind":"email","start":0,"end":17,"confidence":0.99}]}
```

A missing, mismatched, or malformed `request_id` — or any other protocol violation (invalid JSON, oversized line, EOF, timeout) — **permanently fails the worker** and terminates the process tree. All subsequent operations on that adapter fail immediately; the worker never silently recovers.

### Lifecycle

- The worker is spawned lazily on the first operation and owned by the adapter behind a `Mutex` (serializing access, since the plugin traits are `Send + Sync`).
- On adapter drop, the host sends a `close` request and then terminates the process tree regardless of the child's answer.
- A stateful child (for example a vault keeping mappings in memory) preserves state across requests within the worker's lifetime. State does not survive worker termination.
- stderr is discarded exactly as in one-shot mode; stdout carries only protocol data.

### Gravity and limits

The same bounds apply as one-shot mode: 8 MiB maximum response line, configurable timeout per request, process-tree containment on all error paths, and bounded reaping. The reader uses `fill_buf`/`consume` with a hard byte limit so a hostile child cannot force unbounded allocation by omitting newlines.

## Adversarial-response regression matrix

Syntactically valid but hostile responses are pinned by
`crates/plugin-process/tests/adversarial.rs`: a policy that keeps a secret, a
detector reporting a shorter non-secret alias inside a wider secret span, a
transformer that edits text outside the planned spans (documented as trusted,
and verified to stay reversible), a smuggled second response line, and a
failed hostile call followed by a valid one. The transformer/vault protocol
suites cover leftover values, unplanned mappings, duplicate tokens or
mappings, unresolvable or foreign tokens, and unconfirmed deletions; the driver
suite covers oversized, delayed, malformed, multi-line, and non-zero-exit
children.

## Trust and isolation

A process plugin's executable path and code are **trusted local software**, as
trusted as `do-context-shield` itself. The driver validates responses, never uses
a shell, and terminates the child's process tree on timeout or error — but process
isolation is **not sandboxing**: the child runs with the same user's filesystem
and network permissions and can read the vault, the key file, and any other file
that account can read. Install only plugins you would run directly, from paths
only you can write.

A process **transformer** additionally receives text outside the planned entities
as trusted input and may rewrite it (see the transformer checks below). The
pipeline verifies planned values and emitted placeholders, not the rest of the
text, so the transformer is part of the trusted computing base for everything it
returns. The threat model and deployment profiles are in
[`docs/architecture.md`](architecture.md#threat-model).

Common rules:
- `scope` is the caller's session scope string.
- `start` / `end` are UTF-8 byte offsets into the exact input named in the request; `start < end` is required and both offsets must fall on character boundaries.
- Kind labels are trimmed, lowercased, and have spaces replaced by underscores (`API Key` becomes `api_key`); the default policy matches kinds by lowercase substring.
- Placeholders must have the pipeline shape `__DO_PRIVATE_<INNER>__` where `<INNER>` starts and ends with an ASCII alphanumeric and contains only ASCII alphanumerics and single underscores; anything else cannot be resolved by `restore`. The built-in memory and JSON vaults append 16 hex characters of per-mapping entropy (e.g. `__DO_PRIVATE_EMAIL_1_9F3A2C7B5D1E4F08__`), so tokens cannot be guessed from other tokens; their opt-in compact family `__DO_PRIVATE_<16_HEX>__` keeps the same 64-bit entropy while omitting the kind and counter. A process vault owns its token policy: the host verifies the shape and resolution round-trip, but cannot prove that a child used a CSPRNG; configure only a trusted local child.

## detect

Request:

```json
{"method":"detect","input":"email alice@example.com"}
```

Response:

```json
{"entities":[{"kind":"email","start":6,"end":23,"value":"alice@example.com","confidence":0.99}]}
```

- `value` is optional and must equal `input[start..end]`; the pipeline always takes the value from the input, never from the child.
- `confidence` is optional, defaults to `1.0`, and must be within `0..=1`.
- Fails closed on an empty kind, an invalid span, a value mismatch, or an out-of-range confidence.
- To distinguish clean input from a broken or uninitialized detector, a response with zero entities (`"entities": []`) must include an explicit `"text"` field (e.g. `{"entities":[],"text":""}`) as a completion signal; returning `{"entities":[]}` without `"text"` fails closed with a non-zero exit.
- Overlaps are resolved by [`resolve_overlaps`](../crates/plugin-api/src/spans.rs) (longest-span-wins): a later span displaces a shorter one it overlaps, so a nested span never survives its container, and the first reported entity wins on identical spans.
- The pipeline re-validates every report (character boundaries, bounds, value equality, a non-empty kind, confidence in `0..=1`) and resolves overlaps before the judge, policy, and transformer run, so a misbehaving detector fails the call either way.

## judge

Request:

```json
{"method":"judge","input":"email alice@example.com","entities":[{"kind":"email","start":6,"end":23,"value":"alice@example.com","confidence":0.99}]}
```

Response:

```json
{"judgments":[{"index":0,"label":"business","confidence":0.95},{"index":1,"label":null}]}
```

- `label` is `personal`, `business`, `test`, or `secret`; a null or omitted `label` is an abstention, and so is a candidate the child did not mention (`{"judgments":[]}` abstains for every candidate). The policy falls back to the kind rules for abstentions and missing judgments.
- `confidence` must be within `0..=1` for a label and is omitted or ignored for abstentions.
- A judge classifies existing candidates only: it cannot invent spans or rewrite text, and the policy redacts secret-like kinds before any label is consulted, so a `test` label can never weaken redaction.
- Fails closed on an out-of-range or duplicate index, an unknown label name, a missing index, a confidence outside `0..=1`, a malformed response, or a non-zero exit.
- A hosted judge (e.g. TypeSafe) is a local wrapper executable implementing this method; the runtime crates stay network-free.

## plan

Request:

```json
{"method":"plan","recipient":"external","data_category":"personal","entities":[{"kind":"email","start":0,"end":5,"value":"alice","confidence":0.99}],"judgments":[{"index":0,"label":"business","confidence":0.95}]}
```

`recipient` is `local`, `trusted`, `external`, or `unknown`; `data_category` is `non_personal`, `personal`, or `special_category`. `purpose` and `jurisdiction` are top-level fields too and are omitted when unset. The pipeline defaults to `recipient: external` and `data_category: personal`, the same behavior as a policy that ignores the context.

`judgments` carries the semantic judge's decisions (empty when no judge is configured); an abstention appears as `{"index":0,"label":null}`.

Response:

```json
{"plan":[{"index":0,"action":"pseudonymize"}]}
```

- `action` is `keep`, `pseudonymize`, `redact`, or `block`. `pseudonymize` must stay reversible through the vault; `redact` means irreversible removal (a mask or any other literal is a redact); `block` rejects the entire input and the pipeline fails the call (`input blocked by policy`) before any transformation. Any other value fails closed as an unknown action — including `review`, which was removed when human review was decided to live outside the boundary.
- Fails closed on an index that is repeated, out of range, or missing for any entity, and on an unknown action.

## transform

Request:

```json
{"method":"transform","scope":"s1","input":"alice@example.com","plan":[{"index":0,"kind":"email","start":0,"end":17,"value":"alice@example.com","action":"pseudonymize"}]}
```

Response:

```json
{"text":"__DO_PRIVATE_EMAIL_1__","mappings":[{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_1__"}]}
```

The child may rewrite the text, but the pipeline enforces the plan and fails closed on any violation:

- every `keep` value must still appear in the returned `text`;
- every `pseudonymize` value must be gone and covered by exactly one mapping per distinct `(kind, value)`, and the mapping's token must appear in the `text`;
- every `redact` value must be gone and must not have a mapping;
- tokens must be unique and have the placeholder shape;
- every mapping must resolve through the configured vault (`vault_resolve`) to the same kind and original.

Text outside the planned entities is trusted: the checks above cover planned values and emitted placeholders, not the child's other edits. Placeholder tokens are matched by substring, not by offset.

Reversibility therefore depends on the configured vault: a process transformer must be paired with a vault that can resolve the tokens it emits — typically a process vault over the same store. The memory and JSON vaults can only resolve tokens they issued themselves, so those combinations fail with `which the configured vault cannot resolve`. `restore` works exactly for tokens the configured vault resolves.

## vault

Requests and responses:

```json
{"method":"vault_get_or_insert","scope":"s1","kind":"email","original":"alice"}
```

```json
{"token":"__DO_PRIVATE_EMAIL_1__"}
```

```json
{"method":"vault_resolve","scope":"s1","token":"__DO_PRIVATE_EMAIL_1__"}
```

```json
{"mapping":{"kind":"email","original":"alice","token":"__DO_PRIVATE_EMAIL_1__"}}
```

A miss is `{"mapping":null}`.

```json
{"method":"vault_delete_scope","scope":"s1"}
```

```json
{"deleted":true}
```

- The child owns the mapping store. The pipeline keeps no vault state and starts one child per protocol operation; a `vault_get_or_insert` is followed by a separate `vault_resolve` validation request, so token stability across calls is whatever that store provides and a stateless child re-issues tokens per call and breaks `restore`.
- `get_or_insert` must return a token `restore` can resolve. The adapter immediately performs a `vault_resolve` round-trip and rejects a missing or mismatched mapping; `vault_resolve` hits must echo the requested token and carry the exact kind and original.
- Insert requests (`vault_get_or_insert` and `vault_get_or_insert_many`) may carry an optional `"token_format":"compact"` field, sent when the host opts in via `ProcessVault::with_compact(true)` (the CLI does so with `--vault-compact` or `[vault] vault_compact = true`). It asks the child to mint compact tokens (`__DO_PRIVATE_<16_HEX>__`, 31 chars) instead of the legacy kind-tagged format, mirroring the local vaults' opt-in compact minting. The field is omitted entirely by default, so existing children see byte-identical requests. The child owns token policy: a child that honors the field mints compact tokens, a child that ignores it keeps its usual format, and the host verifies the placeholder shape plus the resolve round-trip identically for both families — old children behind new hosts and new children behind old hosts keep working, and a store holding both families resolves either token.
- `vault_delete_scope` backs `forget` (MCP `context.forget`, CLI `forget`) and must answer `{"deleted":true}` after removing every mapping and counter for that scope; any other answer (including `{"deleted":false}`) fails the call closed. `expire` stays a no-op for a process vault — retention is the child's policy.

## Selection

```bash
printf '%s' 'email alice@example.com' \
  | do-context-shield sanitize --session s1 \
      --detector process --detector-program python3 --detector-arg detector.py \
      --judge process --judge-program python3 --judge-arg judge.py \
      --policy process --policy-program python3 --policy-arg policy.py \
      --transformer process --transformer-program python3 --transformer-arg transformer.py \
      --vault process --vault-program python3 --vault-arg vault.py \
      --process-timeout-ms 60000
```

`mcp-stdio` takes the same program/argument options. Each capability is
selected independently, so a process detector can run next to the built-in
policy, transformer, and vault. `restore` accepts the same `--vault-program`
and repeatable `--vault-arg` options as `sanitize`.

The removed `--*-command` options and `*_command` config keys are rejected
with a migration hint rather than split ambiguously. Move the executable to
`program`/`--<capability>-program` and each argument, in order, to `args` or a
repeated `--<capability>-arg`; shell quoting and expansion are not part of the
plugin contract.

The same contract can carry future capabilities. A Python CPU model, a Rust model, or another executable can therefore replace an implementation without changing `do-context-shield-core`.

## Local-model judge example (Laya)

[Laya](https://huggingface.co/convaiinnovations/laya) is a local calibrated decision model: given a state and typed `choice`/`score` questions, it returns answers with probabilities in a single forward pass (33 ms) and never generates text, so nothing needs parsing — exactly the judge contract above. `examples/laya-judge.py` implements the method in one stdlib-only file: one `choice` question per detected candidate with the criteria `personal`/`business`/`test`/`secret`/`none`, answered as one judgment line. Spans, policy, transformation, and restoration stay with the deterministic pipeline; a model failure or malformed answer fails the call closed, and an abstention falls back to the policy's kind rules.

Why this pairing (September 2026): hybrid detection is the converged best practice — the [REDACT benchmark](https://arxiv.org/abs/2606.19881) shows rule-based detectors collapsing on high-sensitivity, non-verbatim PII (Presidio HIGH-sensitivity recall 0.07, macro-F1 0.063) while model detectors hold up, and regex plus model lifts recall over either alone, so `detector-regex` (default) with a GLiNER2 model (opt-in, `docs/plugins.md`) is the recommended detector stack; sending raw PII to a hosted LLM "to redact it" means the provider sees the value before any redaction; and GLiNER2-PII (`fastino/gliner2-privacy-filter-PII-multi`) reports the highest span F1 on the [SPY benchmark](https://aclanthology.org/2025.naacl-srw.23/) (0.477 avg, best recall of the compared systems at 0.718 avg) with the 42-type taxonomy already in `PII_LABELS_42`. Laya is the optional judge on top — zero-shot it is near chance on typed decisions (0.362 accuracy against a 0.461 majority-class baseline; only the fine-tuned `typed-decisions` checkpoint reaches 0.766), so validate a checkpoint on your own data before trusting its keep decisions.

Setup: `pip install laya` (torch/transformers; no TensorFlow). Environment: `LAYA_MODEL` (default `convaiinnovations/laya`) and `LAYA_SUBFOLDER` — recommended `typed-decisions`, which downloads that one checkpoint (~0.8 GB); without a subfolder the whole multi-checkpoint repo is fetched (~2.2 GB: 803 MB root weights + `multilingual/` + `typed-decisions/` + `eval/`). A cold checkpoint build costs seconds (7.4 s median on CPU) and one child is started per operation, so raise the timeout:

```bash
do-context-shield sanitize --session work-1 \
    --detector gliner2 --model-dir <dir> \
    --judge process --judge-program python3 --judge-arg examples/laya-judge.py \
    --process-timeout-ms 120000
```

The `gliner2` pairing needs a binary built with the `gliner2` Cargo feature (`docs/plugins.md`); `--detector regex --judge process --judge-program python3 --judge-arg examples/laya-judge.py` works in every build.

Offline checks need no model: `python3 examples/laya-judge.py --self-test` runs canned assertions, and `--stub` swaps in a deterministic agent (reserved domains → `test`, role addresses → `business`, otherwise abstain) for local smoke tests and CI:

```bash
printf '%s' 'meet alice@personalmail.net' \
  | do-context-shield sanitize --session s1 \
      --judge process --judge-program python3 --judge-arg examples/laya-judge.py --judge-arg=--stub
# -> meet __DO_PRIVATE_EMAIL_1_9F3A2C7B5D1E4F08__
```

Trust and quality notes: the sidecar sees raw candidate values by design (same as `judge-heuristics`), so point `LAYA_MODEL` only at a local, trusted checkpoint — inference is offline CPU. The model card warns that Laya ships over-confident (mean ECE 0.466; refitting temperatures on your own data brings it to 0.081) and that `choice` questions should stay under ~20 options (five criteria here). The policy keeps `test`/`business` values at ≥ 0.90 confidence, so treat keep decisions as provisional until the checkpoint is validated on your data. With an older `transformers` plus TensorFlow installed in the same environment, its import-time probe can deadlock — run with `USE_TF=0` in that case.
