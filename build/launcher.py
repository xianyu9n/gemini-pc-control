"""PyInstaller entry point for the windowed desktop build."""

from __future__ import annotations

import multiprocessing
import sys


def main() -> int:
    from src.main_desktop import main as desktop_main

    return desktop_main()


if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
