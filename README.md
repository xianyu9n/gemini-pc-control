<img src="assets/app.png" width="52" alt="Gemini PC Control" align="left" />

# Gemini PC Control

Give Gemini direct, auditable access to your Windows PC (files, shells, screenshots, sandboxed Python, and an offline Linux Wasm sandbox) from any browser or mobile chat, without a VPS or custom domain.

[![CI](https://img.shields.io/github/actions/workflow/status/xianyu9n/gemini-pc-control/ci.yml?style=flat-square&label=CI)](https://github.com/xianyu9n/gemini-pc-control/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-22C55E?style=flat-square)](LICENSE)
![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?style=flat-square&logo=python&logoColor=white)
![Windows 10/11](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?style=flat-square&logo=windows&logoColor=white)
![MCP 2.3](https://img.shields.io/badge/Protocol-MCP%202.3-111827?style=flat-square)
![OAuth 2.1](https://img.shields.io/badge/Auth-OAuth%202.1%20%2B%20DCR-0F766E?style=flat-square)

[Why](#why) · [Quick Start](#quick-start) · [Security Model](#security-model) · [Available Tools](#available-mcp-tools) · [Architecture](#architecture) · [Development](#development) · [Benchmarks](benchmarks/PERFORMANCE.md)

## Why

Cloud Gemini cannot read your local repositories, run local tests, or inspect your desktop. On the other hand, exposing a raw local shell to the internet is unsafe, and setting up a VPS, domain, and reverse proxy just to connect one laptop is unnecessary friction.

Gemini PC Control solves both problems by pairing **zero-VPS tunneling** (Tailscale Funnel or ngrok, with periodic watchdog auto-recovery) with a **security-first local MCP runtime**:

- **Zero-VPS OAuth 2.1** — Supports Dynamic Client Registration (DCR), optional static clients, and refresh-token rotation with a configurable replay grace window (`REPLAY_GRACE_SECONDS`).
- **Dual-Port Isolation** — Separates the tunneled public MCP/OAuth endpoint from the local-only Web control panel (protected by bootstrap authentication before minting admin session cookies), so admin controls are never exposed to the internet.
- **Layered Approval & Undo** — Workspace checks restrict file access. Shell calls pass through a command guard and risk classifier. The control panel shows redacted audit records and available undo snapshots.
- **Sandboxed Python Code Mode & Linux Wasm Sandbox** — Code Mode uses AST validation, Windows Job Objects and output limits. Select atomic mode for transactional rollback. `run_linux_sandbox` provides an ephemeral, offline Linux environment with a read-only workspace (BusyBox / Alpine via `unkernel`).
- **Blue-Green Hot Reload** — In desktop and headless watch modes, edits to `src/` start a replacement worker. The gateway switches new requests to the ready worker while the old worker drains.

**Who it is for**: Windows developers and power users who want Gemini to read, edit, test, and orchestrate local workspaces safely.  
**Who it is not for**: macOS/Linux hosts (Code Mode and desktop controls rely on Windows Job Objects and WebView2) or unattended servers that require zero human approval.

## Quick Start

### Prerequisites

- Windows 10/11
- Python `3.11` (`>=3.11,<3.12`) and [`uv`](https://docs.astral.sh/uv/)
- [Tailscale](https://tailscale.com/) (with Funnel enabled) or [ngrok](https://ngrok.com/)
- *(Optional)* PowerShell 7 (`pwsh`) for `run_powershell`, Git for Windows (`C:\Program Files\Git\bin\bash.exe`) for `run_bash`, and Node.js `>=24.20` for `run_linux_sandbox`

### 1. Clone and install

```powershell
git clone https://github.com/xianyu9n/gemini-pc-control.git
cd gemini-pc-control
uv sync
```

*(Optional)* Install the offline Wasm Linux sandbox runtime if you want to use `run_linux_sandbox` (paths can be overridden via `UNKERNEL_NODE_PATH` and `UNKERNEL_PACKAGE_DIR`):

```powershell
npm install --prefix .runtime/unkernel unkernel
```

### 2. Configure `.env`

```powershell
Copy-Item .env.example .env
```

Set at minimum these three values in `.env`:

```dotenv
PUBLIC_BASE_URL=https://your-machine.your-tailnet.ts.net
TUNNEL_PROVIDER=tailscale
DEFAULT_WORKSPACES=C:\Users\YourName\Workspace
```

> [!NOTE]
> `OWNER_APPROVAL_PASSWORD`, `APPROVAL_PIN`, and `OAUTH_SIGNING_SECRET` are auto-generated with strong random values on first launch if left blank or unchanged from placeholders. Changing `PUBLIC_BASE_URL` later changes the OAuth issuer and invalidates existing tokens.

### 3. Launch and connect

Start the desktop app (WebView2 control panel + `--watch` blue-green hot reload):

```powershell
.\start.bat
```

Or run headless in the background while keeping the browser panel at `http://127.0.0.1:18766/ui`:

```powershell
.\start_headless.bat
```

Stop both the server and tunnel cleanly with `.\stop.bat`. Once running, register your `PUBLIC_BASE_URL` as a custom MCP server in Gemini and finish the OAuth 2.1 consent prompt using your local owner password.

> [!IMPORTANT]
> Default local ports are `18765` (`PUBLIC_PORT`, tunneled for MCP/OAuth) and `18766` (`ADMIN_PORT`, bound to `127.0.0.1` for `/ui` and `/api/ping`, requiring bootstrap authentication for session cookies). Never expose `ADMIN_PORT` through a tunnel or reverse proxy.

### 4. First test in Gemini

- **Read-only check** — Ask Gemini to list files in one of your configured workspaces.
- **Preview a change** — Ask Gemini to use `run_workspace_script` with `access_mode="read_write"` and `dry_run=true`. Review the diff before allowing writes.

## Security Model

The default sandbox limits file access to configured workspaces. Protected paths remain blocked in full-disk mode. For example, the service rejects writes to its own directory unless you enable `ALLOW_SELF_EDIT`. A PIN cannot override a sandbox denial.

The server evaluates each call before choosing an approval path. A single tool can have different risk levels depending on its arguments.

| Effective risk | Examples | What happens |
| :--- | :--- | :--- |
| `read_only` | File searches, read-only scripts, Code Mode dry runs | Runs automatically after the applicable checks. |
| `reversible_write` | Ordinary `write_file` and `edit_file` calls inside a workspace | Runs automatically. Check the result for an `undo_id` when an undo snapshot is available. |
| `high_risk` | Some shell commands and background tasks | Runs automatically by default after local checks. Optional offline review can deny the call or ask for confirmation. |
| `critical` | Writes to critical targets, issuing a work lease | Returns a pending proposal. Execution requires a second call to `confirm_pending_action` with the approval ID and the user's PIN. |

**Scoped leases.** Use `request_work_lease` to request only the capabilities you need for 1–60 minutes. Review the scope before approving with your PIN. Any action that still resolves to `critical` requires its own PIN confirmation.

- To apply Code Mode writes, confirm one run with your PIN or request a lease covering the workspace with `workspace_script`. Ask for this capability explicitly when using `request_work_lease`.
- A screenshot requires a PIN unless a matching lease explicitly includes `screen_capture`. The `all_high_risk` capability excludes screenshots. You can disable `take_screenshot` in `/ui`.

## Available MCP Tools

| Category | Tools |
| :--- | :--- |
| **Filesystem** | `list_directory`, `read_file`, `search_files`, `write_file`, `edit_file` |
| **Shell & Background Tasks** | `run_command`, `run_powershell`, `run_bash`, `start_background_task`, `get_task_status`, `stop_background_task` |
| **Code Mode & Sandbox** | `run_readonly_workspace_script`, `run_workspace_script`, `run_linux_sandbox` (offline Wasm Linux, read-only `/work`) |
| **Binary & Transfer** | `read_binary_file`, `write_binary_file`, `download_url_to_workspace` (SSRF-checked per redirect) |
| **System & Screen** | `get_system_status`, `take_screenshot` |
| **Approvals & Leases** | `confirm_pending_action`, `request_work_lease` |

### Directory listings

The MCP tool `list_directory` groups names under `dirs` by default. The key `""` denotes the root and a trailing `/` marks a directory. Send `include_metadata=true` to receive `entries` with `path`, `type`, `size` (null for directories) and `modified`.

Code Mode keeps the original `ws.list_dir()["entries"]` default. Use `ws.list_dir(include_metadata=False)["dirs"]` to request grouped names.

### Searching in Code Mode

A relative pattern can match a suffix anywhere below the search directory. A leading `/` anchors the pattern to the directory selected by `root` for `ws.glob` or `path` for `ws.grep`. `ws.glob` returns workspace-relative paths. Each `ws.grep` result includes a workspace-relative `path` field.

```python
ws.glob("sub/*.py", root="src")     # Matches src/sub/a.py and src/pkg/sub/b.py
ws.glob("/sub/*.py", root="src")    # Excludes src/pkg/sub/b.py
ws.grep("TODO", path="src", file_glob="/sub/*.py")
```

## Architecture

```mermaid
flowchart LR
    G["Gemini (Cloud)"] -->|"HTTPS + OAuth 2.1"| T["Tailscale Funnel / ngrok"]
    T --> P["Public MCP / OAuth Endpoint"]
    P --> O["OAuth 2.1 Middleware"]
    O --> M["MCP Server (21 Tools)"]
    M --> S["Security Gate (Sandbox · Classifier · Leases · PIN)"]
    S --> Tools["FS · Shell · Tasks · Transfer · Screen"]
    S --> CM["Sandboxed Code Mode (AST + Windows Job Object)"]
    S --> LS["Linux Wasm Sandbox (unkernel · Offline · RO /work)"]
    UI["Local-Only Admin Server (Bootstrap Auth)"] --> Panel["Web Control Panel (/ui) & Health (/api/ping)"]
```

The local panel loads a batch snapshot from `/api/dashboard` on startup and resume. It applies server-sent events from `/api/events`, ignores stale responses and reuses unchanged rows so open task logs stay visible.

For large cancelled calls, the audit log can estimate I/O from a bounded sample. The panel prefixes byte counts that include estimates with **约** (approximately). In audit data, check `io_estimated` for individual calls and `estimated_calls` for totals.

<details>
<summary>Project layout</summary>

```text
src/
├── main_desktop.py      # Desktop WebView2 shell entrypoint
├── main_server.py       # Public MCP/OAuth & local admin server entrypoint
├── hot_reload.py        # Blue-green hot reload switcher
├── config.py            # Environment & runtime configuration loader
├── mcp_server/          # MCP tool registration and background task manager
├── security/            # Path sandbox, command classifier, approvals, leases, audit & undo
├── codemode/            # Restricted Python guest, AST validator, Windows Job Object runner
├── oauth/               # OAuth 2.1 endpoints, middleware, and token store
├── tunnel/              # Tailscale Funnel & ngrok tunnel drivers
└── desktop/             # Local /ui control panel routes & static frontend
tests/                   # Pytest unit & integration suite
benchmarks/              # Security, protocol, and performance benchmarks
```

</details>

## Development

Install Node.js and make sure `node` is on `PATH` for the desktop tests. These tests run with Node.js 22. The optional Linux sandbox requires Node.js `>=24.20` and `unkernel`.

Run the same checks as CI from the repository root.

```powershell
uv sync --group dev
node --version
uv run ruff check src tests
uv run mypy
uv run pytest
```

Run the security and protocol tests, then check the hard limits across the six default benchmark suites. See [Benchmark results and methodology](benchmarks/PERFORMANCE.md) for measured results, comparisons and the optional `soak` and `sandbox` suites.

```powershell
uv run pytest tests/test_benchmarks.py
uv run python -m benchmarks.run --suite all --fail-on-redline
```

## Contributing & Security

- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, CI gates, and security invariants.
- **Security**: Please report vulnerabilities privately per [SECURITY.md](SECURITY.md) rather than opening public issues.

## License

Licensed under the [MIT License](LICENSE).
