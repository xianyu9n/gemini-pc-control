# Contributing to Gemini PC Control

Thanks for your interest in contributing! This project targets Windows 10/11 and Python `3.11` (`>=3.11,<3.12`).

## Development Setup

```powershell
git clone https://github.com/xianyu9n/gemini-pc-control.git
cd gemini-pc-control
uv sync --group dev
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

If your change touches `src/security/`, `src/codemode/`, `src/oauth/`, or MCP tool performance, also run the benchmark suite:

```powershell
uv run pytest tests/test_benchmarks.py
uv run python -m benchmarks.run
```

## Security & Architecture Guidelines

- **No secrets in code or tests**: Never commit real PINs, OAuth secrets, tokens, or `.env` files.
- **Preserve approval boundaries**: Critical / high-risk operations must always remain behind two-stage PIN confirmation (`confirm_pending_action`). Work leases and `all_high_risk` must never silently include `screen_capture` or bypass critical protections.
- **Prove security assumptions with tests**: Any change to path sandboxing, command classification, or Code Mode isolation should include regression tests covering both allowed and blocked cases.
- **Keep `README.md` in sync**: If you add or rename MCP tools, environment variables, or prerequisites, update `README.md` in the same PR.

## Reporting Vulnerabilities

For security issues, please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
