# Local Synthetic Performance Regression

Run from the repository root inside the project Python 3.11 environment. Do not target a live service. Tests create temporary workspaces, synthetic accounts, and temporary workers bound only to `127.0.0.1`; they do not touch `.env`, real audit logs, the real desktop screen, or public tunnels. Optional shell probes only execute a fixed `echo` at standard Windows install locations, and any missing binary is reported as skipped.

~~~powershell
python -m pytest -q tests/test_benchmarks_performance.py tests/test_hot_reload_events.py
python -m benchmarks.run --suite all --fail-on-redline --output short.json --markdown short.md
python -m benchmarks.run --suite gateway --samples 5 --reloads 3 --save-baseline gateway.json
python -m benchmarks.run --suite gateway --samples 5 --reloads 3 --compare gateway.json --fail-on-regression
~~~

`all` includes `security`, `agent`, `tools`, `codemode`, `gateway`, and `auth`, excluding `soak`. Standard tests only run a small 8-call mixed stability self-check. The heavy workloads below only run when explicitly requested and may use substantial local CPU, disk, and time:

~~~powershell
python -m benchmarks.run --suite tools --files 5000 --transfer-mib 50 --output-lines 50000 --samples 2 --fail-on-redline
python -m benchmarks.run --suite soak --operations 5000 --reloads 3 --output soak.json --fail-on-redline
~~~

- **tools**: Traversal and search honor tool limits; JSON output records actual scan counts and truncation flags. Write amplification is the logical byte ratio of content to snapshots, not physical disk writes. Chunk verification tracks hash reads vs. effective bytes, and peak memory uses `tracemalloc` rather than RSS. Networking uses `MockTransport`, and images/process tables are synthetic. Search expiration uses a mock clock and does not measure adversarial regex timing. The process-tree stop probe is Windows-only.
- **codemode**: Both read-only entrypoints run the same multi-file aggregation, verify results, and measure timeout reclamation with a bounded slow read. Turn counts reflect logical tool calls, and token counts are offline estimates from request arguments and return values. Syntax negative-case rejection rate does not represent sandbox escape prevention rate; no new escape, OOM, or exploit payloads are included.
- **gateway**: Compares direct and proxied calls (after warm-up), separately recording header gate, summary, audit, and full `ToolGuard` overhead. Normal EOF on finite MCP responses is not treated as a disconnect. Admin `/api/events` must receive both pre-switch events and post-drain file success audit events on the same client connection before closing cleanly; `server_eof`, `http_error`, `timeout`, or missing marker events fail. Upstream re-authenticates only after an explicit generation switch using original subscriptions and credentials; the event source has no durable ID or replay, so lossless delivery across the exact switch instant is not implied. Public internet latency and multi-minute requests are not measured.
- **auth**: Tests only local state machines and synthetic sessions, including concurrent refreshes, family revocation on window expiration and replay limits, rate-limit bucket capacity, and dynamic client registration persistence. Pending approval tickets stay in memory and are excluded from file size metrics.
- **soak**: Mixes read-only MCP calls with multiple generation switches, independently verifying atomic workspace writes and audit rotation. RSS and handle counts sum the parent process and current worker. Per-1k-call slopes are informational only and do not establish leak conclusions from small samples.

Reports retain suite, workload, and platform metadata. Compare runs only on the same machine with matching parameters and similar load; small sample sizes are smoke checks only. `--fail-on-redline` does not fail on latency jitter; `--fail-on-regression` requires `--compare` and evaluates changes using each `METRIC_SPECS` direction and absolute tolerance. A corrupted baseline cannot waive current hard redlines. Existing `baseline.json` files remain compatible (newly added metrics are marked `NEW`); save your own baseline when comparing locally.
