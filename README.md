<img src="assets/app.png" width="52" alt="Gemini PC Control" align="left" />

# Gemini PC Control

Give Gemini direct, auditable access to your Windows PC (files, shells, screenshots, sandboxed Python, and an offline Linux Wasm sandbox) from any browser or mobile chat, without a VPS or custom domain.

[![CI](https://img.shields.io/github/actions/workflow/status/xianyu9n/gemini-pc-control/ci.yml?style=flat-square&label=CI)](https://github.com/xianyu9n/gemini-pc-control/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-22C55E?style=flat-square)](LICENSE)
![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?style=flat-square&logo=python&logoColor=white)
![Windows 10/11](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?style=flat-square&logo=windows&logoColor=white)
![MCP 2.3](https://img.shields.io/badge/Protocol-MCP%202.3-111827?style=flat-square)
![OAuth 2.1](https://img.shields.io/badge/Auth-OAuth%202.1%20%2B%20DCR-0F766E?style=flat-square)

[Why](#why) · [Quick Start](#quick-start) · [Security Model](#security-model) · [Available Tools](#available-mcp-tools) · [Architecture](#architecture) · [Development](#development)

## Why

Cloud Gemini cannot read your local repositories, run local tests, or inspect your desktop. On the other hand, exposing a raw local shell to the internet is unsafe, and setting up a VPS, domain, and reverse proxy just to connect one laptop is unnecessary friction.

Gemini PC Control solves both problems by pairing **zero-VPS tunneling** (Tailscale Funnel or ngrok, with periodic watchdog auto-recovery) with a **security-first local MCP runtime**:

- **Zero-VPS OAuth 2.1**: Supports Dynamic Client Registration (DCR), optional static clients, and refresh-token rotation with a configurable replay grace window (`REPLAY_GRACE_SECONDS`).
- **Dual-Port Isolation**: Separates the tunneled public MCP/OAuth endpoint from the local-only Web control panel (protected by bootstrap authentication before minting admin session cookies), so admin controls are never exposed to the internet.
- **Layered Approval & Undo**: Every operation passes through a workspace path sandbox (blocking `.git` writes and symlink escapes), unified lexical command guard and static classifier, desktop/PIN approval gate, JSONL audit log with secret redaction, and tracked file-edit rollback.
- **Sandboxed Python Code Mode & Linux Wasm Sandbox**: Multi-file analysis and batch refactoring run inside a restricted Python guest constrained by AST validation, Windows Job Objects, output guards, and transactional rollback; `run_linux_sandbox` adds an offline, ephemeral, read-only Linux environment (BusyBox / Alpine via `unkernel`).
- **Blue-Green Hot Reload**: Editing `src/` automatically triggers zero-downtime reloads in both desktop and headless watch modes.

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

- **Read-only check (runs immediately)**: Ask Gemini to inspect your system status or list files in one of your allowlisted `DEFAULT_WORKSPACES`.
- **Multi-step write task (leased approval)**: Ask Gemini to request a scoped work lease (`request_work_lease`) for a workspace, approve it once with your PIN, and let it edit files and run tests without repeated prompts.

## Security Model

| Risk Tier | Examples | Enforcement |
| :--- | :--- | :--- |
| **Read-Only** | `list_directory`, `read_file`, `search_files`, `run_readonly_workspace_script`, `run_linux_sandbox` | Path-sandboxed to `DEFAULT_WORKSPACES` (filtering protected files/symlinks, linear-time `google-re2` search, hardened read-only Git); auto-allowed by default. |
| **Reversible Write / Dev** | `write_file`, `edit_file`, `run_workspace_script`, dev shell commands | Requires approval or an active scoped work lease (1-60 min). File writes record undo checkpoints. |
| **Privacy-Sensitive** | `take_screenshot` | Isolated `screen_capture` capability (never included in `all_high_risk`); toggleable in `/ui`. |
| **Critical / High-Risk** | Destructive commands, self-edit (`ALLOW_SELF_EDIT=false` by default), security changes | Always requires explicit two-stage PIN confirmation via `confirm_pending_action`. |

## Available MCP Tools

| Category | Tools |
| :--- | :--- |
| **Filesystem** | `list_directory`, `read_file`, `search_files`, `write_file`, `edit_file` |
| **Shell & Background Tasks** | `run_command`, `run_powershell`, `run_bash`, `start_background_task`, `get_task_status`, `stop_background_task` |
| **Code Mode & Sandbox** | `run_readonly_workspace_script`, `run_workspace_script`, `run_linux_sandbox` (offline Wasm Linux, read-only `/work`) |
| **Binary & Transfer** | `read_binary_file`, `write_binary_file`, `download_url_to_workspace` (SSRF-checked per redirect) |
| **System & Screen** | `get_system_status`, `take_screenshot` |
| **Approvals & Leases** | `confirm_pending_action`, `request_work_lease` |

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

Run the full CI quality gate locally:

```powershell
uv run ruff check src tests
uv run mypy
uv run pytest
```

Run the security and protocol benchmark suite (see [`benchmarks/PERFORMANCE.md`](benchmarks/PERFORMANCE.md) for load suites and regression flags):

```powershell
uv run pytest tests/test_benchmarks.py
uv run python -m benchmarks.run
```

## Contributing & Security

- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, CI gates, and security invariants.
- **Security**: Please report vulnerabilities privately per [SECURITY.md](SECURITY.md) rather than opening public issues.

## License

Licensed under the [MIT License](LICENSE).
