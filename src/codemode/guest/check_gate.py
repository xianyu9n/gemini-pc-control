"""Trusted one-shot static-check gate. Never loads or runs a workspace module."""
from __future__ import annotations

import sys


def main() -> int:
    # The parent sends nothing until our Job Object assignment and lease checks pass.
    line = sys.stdin.buffer.readline()
    if not line or not sys.flags.isolated or not sys.flags.no_site or sys.platform != "win32":
        return 120
    import json
    import re
    from pathlib import Path

    name, install, files = json.loads(line)
    if not Path(install).is_absolute() or not files or not all(
        re.fullmatch(r"source_[0-9]{3}\.pyi?", source) for source in files
    ):
        return 121
    if name == "ruff":
        import subprocess

        if Path(install).name != "ruff.exe":
            return 122
        result = subprocess.run(  # noqa: S603
            [install, "check", "--isolated", "--no-cache", "--no-respect-gitignore", "--", *files],
            stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW, check=False,
        )
        return result.returncode
    if name == "mypy":
        import runpy

        # Append this trusted directory explicitly. Never evaluate .pth files or
        # extend sys.path with cwd, source directories or a user site.
        sys.path.append(install)
        sys.argv = [
            "mypy", "--config-file", "check.ini", "--no-site-packages", "--follow-imports=skip",
            "--no-incremental", "--cache-dir", "cache", "--", *files,
        ]
        runpy.run_module("mypy", run_name="__main__", alter_sys=True)
        return 0
    return 123


if __name__ == "__main__":
    raise SystemExit(main())
