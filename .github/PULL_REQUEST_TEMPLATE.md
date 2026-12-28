## Summary

<!-- Briefly describe what this PR changes and why. -->

Closes #

## Verification

- [ ] `uv run ruff check src tests`
- [ ] `uv run mypy`
- [ ] `uv run pytest`
- [ ] *(If touching security, codemode, or tool perf)* `uv run pytest tests/test_benchmarks.py` / `uv run python -m benchmarks.run`

## Security & Docs Checklist

- [ ] No secrets, PINs, tokens, or personal paths committed
- [ ] Approval / sandbox / lease invariants preserved (if applicable)
- [ ] `README.md` or `.env.example` updated (if tools, config, or prerequisites changed)
