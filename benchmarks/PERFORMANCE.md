# Local benchmarks

Run these commands from the repository root with [the development dependencies](../CONTRIBUTING.md#development-setup). The benchmarks use temporary workspaces, synthetic accounts and loopback workers. They leave your `.env`, audit logs, desktop and public tunnel alone.

```powershell
uv run pytest tests/test_benchmarks.py
uv run pytest -q tests/test_benchmarks_performance.py tests/test_hot_reload_events.py
uv run python -m benchmarks.run --suite all --fail-on-redline --output logs/benchmarks/current.json --markdown logs/benchmarks/current.md
```

The default `all` run covers `security`, `agent`, `tools`, `codemode`, `gateway` and `auth`. Run [soak or Linux sandbox probes](#optional-workloads) separately. The pytest checks also enforce protocol budgets of 3,770 estimated tokens for `tools/list` and 160 for `initialize`.

## Reading the exit code

| Command option | What it checks |
| --- | --- |
| No failure flag | Produces a report. A successful process exit alone does not certify the metrics. |
| `--fail-on-redline` | Fails on a violated or missing required hard limit for the selected suite. Timing variance does not fail this check. |
| `--compare FILE` | Adds a metric-by-metric comparison. New measurements show as `NEW`. |
| `--compare FILE --fail-on-regression` | Checks hard limits and fails on `REGRESSED` or missing prior metrics, with exceptions for explicitly skipped optional probes. |

[Metric definitions](harness.py) specify direction, absolute tolerance and any hard limit. A baseline cannot excuse a hard failure. Check the exit code before using a saved file. The runner writes reports before evaluating the failure flags.

## Results on 2026-12-31

Three consecutive runs on Windows with Python 3.11.2 at `7d2a4ea3` passed **30 of 30 hard limits each**. Each used the default workload of 3 samples, 48 files, a 1 MiB transfer, 1,600 output lines, 4 clients and 1 worker switch. The runner skipped the optional PowerShell probe because `pwsh.exe` was absent from its standard installation path.

The [historical baseline](baseline.json) contains only `security` and `agent`. Its metadata names `61018f9`, and the schema measurements were updated separately in `049bfa0`. Each comparison reported 13 improvements, 16 unchanged metrics, 70 new metrics and 1 regression. The command corpus grew from 98 to 100 cases. These historical differences span multiple revisions.

| Selected metric | Historical baseline | Median of 3 runs |
| --- | ---: | ---: |
| Exact command classification | 91/98 (92.86%) | 95/100 (95.00%) |
| Destructive commands missed by hard block | 4.35% | 0% |
| Critical PIN cases assigned a lower risk | 17.39% | 13.04% |
| Command classification P95 | 371.8 µs | 615.0 µs |
| Combined redaction rate on synthetic secrets | 0% | 100% |
| `tools/list` estimated tokens | 3,717 | 3,633 |
| `initialize` estimated tokens | 146 | 146 |
| Estimated tokens across sample tool responses | 6,784 | 4,524 |
| Estimated tokens across multi-step workflows | 5,632 | 4,310 |
| Tree search P95 | — | 216.92 ms |
| Search throughput | — | 5.92 MiB/s |

**PIN classification remains a concern.** Three of the 23 cases expected to require a PIN were classified as `high_risk`. This metric has no hard limit. A separate case-by-case comparison with `46f926fd` found identical decisions for all 100 commands. See the [approval policy](../README.md#security-model) for the consequences of each risk level.

**Timing varied on the same revision.** The only historical regression was classifier P95, ranging from 546.7 to 676.4 µs. Each run takes the median of three timings per command, then the 95th percentile across commands. Comparing run 2 with run 1 also flagged gateway event-loop lag (24.68 to 186.05 ms). Each tree search run scanned 144 files across three passes without truncation. With only three samples the reported search P95 is the slowest pass. Treat these numbers as observations under load and keep the historical baseline intact.

## Comparing revisions

To reproduce the historical comparison, run the default workload with the original two-suite file.

```powershell
uv run python -m benchmarks.run --suite all --compare benchmarks/baseline.json --fail-on-redline --markdown logs/benchmarks/history.md
```

For a performance decision, run the first command below on the reference revision and the second on the candidate. Use the same machine, Python environment, workload and storage location. Keep the reference JSON available across checkouts. The runner rejects mismatched workload metadata. The example stores local reports under the ignored `logs/` directory.

```powershell
uv run python -m benchmarks.run --suite all --fail-on-redline --save-baseline logs/benchmarks/reference.json
uv run python -m benchmarks.run --suite all --compare logs/benchmarks/reference.json --fail-on-regression --markdown logs/benchmarks/comparison.md
```

Before publishing a new full baseline, repeat the reference run on an idle machine and check how much its measurements vary. Keep separate JSON files for each run. Investigate unexpected changes, verify scan counts, truncation and skipped probes, and record the revision and workload. Keep any reviewed full baseline in a separate file such as `baseline-v2.json`.

## Focused measurements

These separate experiments used different fixtures from the default suites. The linked tests check behavior and work limits. Wall-clock times depend on the host.

### First search and immediate repeat

Compare `2fb13dfe` with `7d2a4ea3` on fresh trees of four directories with 100 small UTF-8 files each. Resolve paths before timing. Search for an absent literal twice in succession. Require 400 scanned files, zero hits and no truncation on both passes. Alternate which revision runs first across three pairs and take each median separately. “First” means the first content scan of a new tree. The OS cache was left enabled.

| 400-file search | Before | With up to 4 concurrent opens | Change |
| --- | ---: | ---: | ---: |
| First scan | 902.34 ms | 254.36 ms | 3.55× faster |
| Immediate repeat | 161.58 ms | 169.85 ms | 5.1% slower |

Reads and matches stay in traversal order. An early match can leave up to three files opened but unread. [Search tests](../tests/test_search_io.py) cover cleanup and budget boundaries.

### Other checks to repeat

| Area | Local observation | Regression check |
| --- | --- | --- |
| Background logs | For 500 GBK lines of 16 KiB each, median detail time fell from 66.138 to 3.338 ms across seven trials (`41333d6d` → `aeb5ef6a`). | [Task detail tests](../tests/test_phase3_resilience.py) check the exact truncated text and at most 16 decoded lines in this fixture. |
| Cancelled requests | For 256 ASCII characters followed by 20,000 Chinese characters, the estimate changed from 20,270 to the measured 60,270 JSON bytes. Median cost rose from 23.97 to 76.22 µs (`a90438c4` → `d2e13af5`). | [Audit tests](../tests/test_security.py) cover JSON escaping, sample bounds and nested data. [Panel tests](../tests/test_desktop_io.py) check the estimate label. Other payloads may still have sampling error. |
| Desktop refresh | During 60 idle seconds on a virtual clock, the panel created no elements, cleared no lists and fetched no additional task logs. | [DOM tests](../tests/test_desktop_dom.py) count updates. [Event tests](../tests/test_desktop_events.py) check refresh ordering under delayed responses. |

## Optional workloads

Larger workloads can use substantial local CPU, disk and time. The regular pytest suite includes a short eight-operation soak check. The Linux sandbox probe needs [Node.js and unkernel](../README.md#prerequisites). If the runtime is unavailable, the probe reports a skip. The sandbox command below exits with code 1 because required isolation measurements are missing.

```powershell
uv run python -m benchmarks.run --suite tools --files 5000 --transfer-mib 50 --output-lines 50000 --samples 2 --fail-on-redline
uv run python -m benchmarks.run --suite soak --operations 5000 --reloads 3 --output logs/benchmarks/soak.json --fail-on-redline
uv run python -m benchmarks.run --suite sandbox --fail-on-redline
```

## Measurement scope

- **Security and agent protocol** use synthetic cases, local RPC calls and offline token estimates. The security suite tests workspace path protections independently of the optional Wasm Linux runtime.
- **Tools** record actual scan counts and truncation. The write ratio is (content bytes + snapshot bytes) divided by content bytes. Transfer probes count hash reads and use `tracemalloc` for peak Python allocations. HTTP uses `MockTransport`. Screens and process tables are synthetic. A mock clock tests search expiry. Shell probes run a fixed `echo` from standard Windows install locations. The process-tree stop test requires Windows.
- **Code Mode** compares both read-only entry points using the same aggregation and tests cleanup after a bounded slow read. Turn counts represent logical tool calls. Syntax rejection measures parser behavior only.
- **Gateway** compares direct and proxied calls after warm-up and measures the header check, summary, audit and full guard separately. Finite requests may end normally. The admin event stream must deliver markers before the switch and after draining on one client connection. The upstream reconnects with the original credentials and subscriptions after a generation switch. Events have no durable ID or replay, so delivery at the exact switch instant remains unverified. These probes exclude internet latency and multi-minute requests.
- **Auth** exercises synthetic OAuth clients, concurrent refreshes, revocation after replay or grace-window expiry, limiter capacity and registration persistence. Pending approvals stay in memory and contribute no bytes to the store file.
- **Soak** combines read-only calls and worker switches with independent atomic-write and audit-rotation checks. RSS and handle counts include the parent and current worker. Short-run slopes alone cannot establish a resource leak.
- **Linux sandbox** checks read-only mounts, workspace boundaries and offline execution. It times both `none` and `alpine` and estimates the tool calls and tokens saved by aggregating files in one command.
