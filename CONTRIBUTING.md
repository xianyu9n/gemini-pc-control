# Contributing to Gemini PC Control

Thanks for your interest in contributing! This project targets Windows 10/11 and Python `3.11` (`>=3.11,<3.12`).

## Development Setup

Install [uv](https://docs.astral.sh/uv/) and put Node.js on `PATH`. The desktop tests run page scripts with `node` and have been verified with Node.js 22.

```powershell
git clone https://github.com/xianyu9n/gemini-pc-control.git
cd gemini-pc-control
uv sync --group dev
node --version
```

*(Optional)* If you work on `run_linux_sandbox`, install Node.js `>=24.20` and run:

```powershell
npm install --prefix .runtime/unkernel unkernel
```

## Quality Gate

Before opening a pull request, run the same checks enforced by CI (`.github/workflows/ci.yml`):

```powershell
uv run ruff check src tests
uv run mypy
uv run pytest
```

For changes to `src/security/`, `src/codemode/`, `src/oauth/`, or MCP tool performance, also check the [benchmark redlines](benchmarks/PERFORMANCE.md).

```powershell
uv run pytest tests/test_benchmarks.py
uv run python -m benchmarks.run --suite all --fail-on-redline
```

## Security & Architecture Guidelines

- **No secrets in code or tests**: Never commit real PINs, OAuth secrets, tokens, or `.env` files.
- **Preserve approval boundaries.** Follow the [risk model](README.md#security-model). Keep every `critical` action behind a proposal and PIN verification via `confirm_pending_action`. The optional offline review applies only to `high_risk` calls. Test that granting a lease cannot override a sandbox denial or waive a remaining `critical` decision.
- **Scope leases explicitly.** Cover both matching and out-of-scope requests. Keep `screen_capture` separate from `all_high_risk` and require a matching lease or a one-time PIN for Code Mode writes.
- **Prove security assumptions with tests**: Any change to path sandboxing, command classification, or Code Mode isolation should include regression tests covering both allowed and blocked cases.
- **Keep `README.md` in sync**: If you add or rename MCP tools, environment variables, or prerequisites, update `README.md` in the same PR.

## Reporting Vulnerabilities

For security issues, please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
