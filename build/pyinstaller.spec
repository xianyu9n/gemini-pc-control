# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller one-folder build: dist/GeminiPCControl/GeminiPCControl.exe.

console=False -> no console window; assets/app.ico is both the exe icon and the
pywebview window icon; src/desktop/static/index.html is bundled for the panel.

Usage:
    .venv\Scripts\pyinstaller.exe --noconfirm --clean build\pyinstaller.spec
"""

from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).resolve().parent

# Avoid mcp.cli: it needs the optional 'typer' extra which this project does not use.
hiddenimports = (
    collect_submodules("mcp.server", on_error="ignore")
    + collect_submodules("mcp.shared", on_error="ignore")
    + collect_submodules("mcp_types", on_error="ignore")
    + collect_submodules("webview", on_error="ignore")
    + collect_submodules("clr_loader", on_error="ignore")
    + [
        "pythonnet",
        "uvicorn.logging",
        "uvicorn.loops.auto",
        "uvicorn.loops.asyncio",
        "uvicorn.protocols.http.auto",
        "uvicorn.protocols.http.h11_impl",
        "uvicorn.protocols.websockets.auto",
        "uvicorn.lifespan.on",
        "httpx2",
        "httpcore2",
        "dotenv",
        "psutil",
        "mss",
        "PIL.Image",
        "PIL.JpegImagePlugin",
        "re2",
        "sse_starlette",
    ]
)

a = Analysis(
    [str(ROOT / "build" / "launcher.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[
        (str(ROOT / "assets" / "app.ico"), "assets"),
        (str(ROOT / "src" / "desktop" / "static" / "index.html"), "src/desktop/static"),
        # First launch of the exe generates .env from this template; without it
        # the fallback would be http://127.0.0.1 + TUNNEL_PROVIDER=none.
        (str(ROOT / ".env.example"), "."),
    ],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "pyinstaller", "tkinter", "test"],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure, a.zipped_data)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="GeminiPCControl",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ROOT / "assets" / "app.ico"),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="GeminiPCControl",
)
