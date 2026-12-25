# OpenCode adapter batch measurements

Measured locally on Windows in the implementation worktree, using the debug
`do-context-shield.exe`, the regular memory-vault/default-policy pipeline, and
Bun 1.5.0. Synthetic inputs were `participant-N@example.test` messages. Each
sample included one MCP client startup, one ordered `context.sanitize_batch`
call or 1/32/128/512 sequential `context.sanitize` calls, remembering one shared
session, then the same `context.forget` and process cleanup for both paths. Five
samples per cell, after one unmeasured warmup, were run alongside compilation
and testing; this is a limited wall-clock recording, not an isolated controlled
benchmark. Detection within an item remains sequential and plugins are not
loaded in parallel.

| Unique strings | Sequential mean (ms) | Batched mean (ms) | Difference in this run |
| ---: | ---: | ---: | ---: |
| 1 | 409.8 | 426.4 | +4.1% |
| 32 | 467.9 | 509.6 | +8.9% |
| 128 | 583.4 | 358.1 | -38.6% |
| 512 | 608.3 | 340.6 | -44.0% |

No claim of a universal speedup is made, especially for small contexts or
model-backed detectors. The numbers are evidence that reducing MCP round-trip
overhead can help large synthetic batches on this setup, not a network egress
measurement or a proof of response-time improvement under load. The measuring
script stays in the uncommitted `target/adapter-batch-benchmark.ts` scratch file;
output is in `target/adapter-batching-measurements.jsonl`.
