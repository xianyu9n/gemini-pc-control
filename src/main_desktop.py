"""pywebview desktop entry point.

Window lifecycle owns everything:

    close window -> stop public tunnel -> stop background tasks / worker
    -> stop proxy / uvicorn -> process exits

In source-run mode (e.g. ``start.bat``), the desktop process acts as a resident
supervisor hosting only the pywebview window, ``TailscaleTunnel``, and a
lightweight loopback reverse proxy on 18765 / 18766; the actual MCP server and
admin API run inside a hot-swappable Worker child process for zero-downtime
blue-green reloads.  Frozen PyInstaller builds (or ``--no-hot-reload``) keep
the single-process path.
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import logging
import logging.handlers
import os
import signal
import sys
import threading
from pathlib import Path
from typing import Any

import httpx

from .config import Settings, StateStore, is_frozen, load_settings, resource_path
from .desktop.ui_routes import build_admin_routes
from .hot_reload import SupervisorRuntime
from .main_server import AdminBootstrapStore, DualPortServer
from .mcp_server.server import MCPService, build_service
from .tunnel.base import TunnelController, build_tunnel

logger = logging.getLogger("src.desktop")

LOG_FILENAME = "desktop.log"
WINDOW_TITLE = "Gemini PC Control"
HEADLESS_STOP_FILENAME = "headless.stop"
# 公网隧道自检：每 30 秒看一眼 Funnel 是否还在，掉了就自动重开（重试退避到 300 秒）。
TUNNEL_WATCH_INTERVAL_SECONDS = 30.0
TUNNEL_WATCH_RETRY_MAX_SECONDS = 300.0


def headless_stop_file(settings: Settings) -> Path:
    """Path of the local sentinel file used by ``stop.bat`` to shut down headless runs."""
    return settings.data_dir.parent / ".runtime" / HEADLESS_STOP_FILENAME

# ---------------------------------------------------------------------------
# Thread-safe window focus (Win32)
# ---------------------------------------------------------------------------
# pywebview's WinForms backend does not marshal calls to the GUI thread:
# winforms.set_on_top assigns BrowserView.TopMost directly, and show()/restore()
# likewise touch the form from the calling thread.  The single-instance focus
# probe invokes this from the asyncio/server thread, which intermittently deadlocks the WinForms message loop: the window stops
# pumping messages and the whole process freezes until Windows reports
# "not responding" (observed AppHangB1 on GeminiPCControl.exe and pythonw.exe).
# Raw Win32 calls are thread-safe, so window activation goes through ctypes and
# never through the pywebview Window object.
_SW_RESTORE = 9
_FLASHW_ALL = 0x00000003
_FLASHW_TIMERNOFG = 0x0000000C
_win32_configured = False


if sys.platform == "win32":  # pragma: no branch - Windows is the supported target
    class _FLASHWINFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.c_uint),
            ("hwnd", ctypes.c_void_p),
            ("dwFlags", ctypes.c_uint),
            ("uCount", ctypes.c_uint),
            ("dwTimeout", ctypes.c_uint),
        ]


def _user32() -> "ctypes.CDLL | None":
    """Return user32 with explicit signatures (no-op off Windows)."""
    if sys.platform != "win32":
        return None
    global _win32_configured
    lib = ctypes.windll.user32
    if not _win32_configured:
        lib.FindWindowW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p]
        lib.FindWindowW.restype = ctypes.c_void_p
        lib.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        lib.GetWindowThreadProcessId.restype = ctypes.c_ulong
        lib.ShowWindowAsync.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.ShowWindowAsync.restype = ctypes.c_bool
        lib.SetForegroundWindow.argtypes = [ctypes.c_void_p]
        lib.SetForegroundWindow.restype = ctypes.c_bool
        lib.FlashWindowEx.argtypes = [ctypes.POINTER(_FLASHWINFO)]
        lib.FlashWindowEx.restype = ctypes.c_bool
        _win32_configured = True
    return lib


def find_app_window(title: str = WINDOW_TITLE, pid: int | None = None) -> int | None:
    """Find the HWND of the app window without touching pywebview objects."""
    user32 = _user32()
    if user32 is None:
        return None
    hwnd = user32.FindWindowW(None, title)
    if not hwnd:
        return None
    if pid is not None:
        owner = ctypes.c_ulong(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if int(owner.value) != int(pid):
            return None
    return int(hwnd)


def activate_window(hwnd: int) -> bool:
    """Restore, foreground and flash *hwnd* from any thread."""
    user32 = _user32()
    if user32 is None or not hwnd:
        return False
    try:
        user32.ShowWindowAsync(hwnd, _SW_RESTORE)
        user32.SetForegroundWindow(hwnd)
        info = _FLASHWINFO()
        info.cbSize = ctypes.sizeof(_FLASHWINFO)
        info.hwnd = ctypes.c_void_p(hwnd)
        info.dwFlags = _FLASHW_ALL | _FLASHW_TIMERNOFG
        info.uCount = 3
        user32.FlashWindowEx(ctypes.byref(info))
        return True
    except (OSError, ValueError):  # pragma: no cover - defensive
        logger.debug("窗口激活失败 hwnd=%s", hwnd, exc_info=True)
        return False


# ---------------------------------------------------------------------------
# Logging (no-console PyInstaller build safe)
# ---------------------------------------------------------------------------
def configure_desktop_logging(log_dir: Path, level: str = "INFO") -> Path:
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / LOG_FILENAME
    had_console = sys.stderr is not None

    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    for handler in list(root.handlers):
        root.removeHandler(handler)
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s", datefmt="%H:%M:%S")
    file_handler = logging.handlers.RotatingFileHandler(
        log_path,
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)
    root.addHandler(file_handler)
    if not had_console:
        # Use a separate file for redirected stdout/stderr in windowed builds so
        # RotatingFileHandler stays the sole handle owner of desktop.log (on Windows
        # a second open handle blocks os.rename during rollover with WinError 32).
        stdio_handle = open(log_dir / "desktop_stdio.log", "a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = stdio_handle
        if sys.stderr is None:
            sys.stderr = stdio_handle
    elif sys.stderr is not None:
        stream_handler = logging.StreamHandler(sys.stderr)
        stream_handler.setFormatter(formatter)
        root.addHandler(stream_handler)
    logging.getLogger("uvicorn.error").setLevel(logging.INFO)
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    return log_path


# ---------------------------------------------------------------------------
# Runtime
# ---------------------------------------------------------------------------
class DesktopRuntime:
    def __init__(
        self,
        settings: Settings,
        store: StateStore,
        *,
        start_tunnel: bool = True,
        auto_stop_seconds: float = 0.0,
        hot_reload: bool = True,
        watch_sources: bool = False,
        log_level: str = "info",
        stop_file: Path | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.start_tunnel = start_tunnel
        self.auto_stop_seconds = auto_stop_seconds
        self.use_supervisor = bool(hot_reload and not is_frozen())
        self.watch_sources = bool(watch_sources and self.use_supervisor)
        self.log_level = log_level
        self.stop_file = stop_file
        self.window: Any = None
        self.thread: threading.Thread | None = None
        self.loop: asyncio.AbstractEventLoop | None = None
        self.stop_event: asyncio.Event | None = None
        self.tunnel: TunnelController = build_tunnel(settings, store)
        self.service: MCPService | None = None if self.use_supervisor else build_service(settings, store)
        self.supervisor: SupervisorRuntime | None = None
        self.server: DualPortServer | None = None
        self.bootstrap_store = AdminBootstrapStore()
        self._stop_requested = threading.Event()

    def issue_bootstrap_url(self) -> str:
        """Issue a single-use bootstrap URL for automatic WebView2 authentication."""
        code = self.bootstrap_store.issue()
        return f"http://127.0.0.1:{self.settings.admin_port}/ui/bootstrap?code={code}"

    # -- lifecycle ---------------------------------------------------------
    async def run(self) -> None:
        self.loop = asyncio.get_running_loop()
        self.stop_event = asyncio.Event()
        if self._stop_requested.is_set():
            return

        if self.use_supervisor:
            self.supervisor = SupervisorRuntime(
                self.settings,
                self.store,
                self.tunnel,
                focus=self.focus_window,
                bootstrap_store=self.bootstrap_store,
                watch_sources=self.watch_sources,
                log_level=self.log_level,
            )
            await self.supervisor.start()
        else:
            if self.service is None:
                raise RuntimeError("service not initialized")
            routes = build_admin_routes(
                self.settings,
                self.store,
                self.service.deps,
                self.tunnel,
                self.service,
                focus=self.focus_window,
            )
            self.server = DualPortServer.from_settings(
                self.settings,
                self.store,
                mcp_app=self.service.mcp_app,
                extra_public_routes=self.service.extra_routes,
                extra_admin_routes=routes,
                public_middleware=self.service.middleware,
                bootstrap_store=self.bootstrap_store,
            )
            await self.server.start()

        tunnel_watcher: asyncio.Task[None] | None = None
        if self.start_tunnel and self.settings.tunnel_provider != "none":
            try:
                await asyncio.wait_for(self.tunnel.start(), timeout=180)
                if self.supervisor is not None:
                    await self.supervisor.sync_tunnel_status(self.store.tunnel_status)
            except Exception:  # noqa: BLE001 - a tunnel failure must not kill the window
                logger.exception("公网隧道启动失败，仍以本地模式运行")
            tunnel_watcher = asyncio.create_task(self._watch_tunnel())
        logger.info("MCP 地址: %s", self.settings.mcp_url)
        if self.auto_stop_seconds > 0:
            logger.info("联调模式：%.0f 秒后自动停止", self.auto_stop_seconds)
            self.loop.call_later(self.auto_stop_seconds, self.stop_event.set)
        stop_watcher: asyncio.Task[None] | None = None
        if self.stop_file is not None:
            try:
                self.stop_file.unlink(missing_ok=True)
            except OSError:
                logger.debug("清理旧停止哨兵文件失败: %s", self.stop_file, exc_info=True)
            stop_watcher = asyncio.create_task(self._watch_stop_file(self.stop_file))
        try:
            await self.stop_event.wait()
        finally:
            if stop_watcher is not None:
                stop_watcher.cancel()
                try:
                    await stop_watcher
                except asyncio.CancelledError:
                    pass
            if tunnel_watcher is not None:
                tunnel_watcher.cancel()
                try:
                    await tunnel_watcher
                except asyncio.CancelledError:
                    pass
            if self.stop_file is not None:
                try:
                    self.stop_file.unlink(missing_ok=True)
                except OSError:
                    logger.debug("删除停止哨兵文件失败: %s", self.stop_file, exc_info=True)
            await self.shutdown()

    async def _watch_stop_file(self, stop_file: Path, interval: float = 0.4) -> None:
        while self.stop_event is not None and not self.stop_event.is_set():
            if stop_file.exists():
                logger.info("检测到停止信号文件 %s，开始优雅退出", stop_file)
                self.stop_event.set()
                return
            await asyncio.sleep(interval)

    async def _watch_tunnel(self, interval: float = TUNNEL_WATCH_INTERVAL_SECONDS) -> None:
        """Keep the public tunnel up: re-check it periodically and re-open it if it dropped.

        Tailscale Funnel config can disappear while the daemon keeps running
        (``tailscale serve reset`` / the admin console turning Funnel off); without
        this check the app keeps reporting a stale "online" while Gemini can no
        longer reach /mcp.  A manual stop from the panel disables auto-recover
        until the tunnel is started again.
        """
        logger.info("隧道看门狗已启动（每 %.0f 秒自检一次）", interval)
        delay = interval
        while self.stop_event is not None and not self.stop_event.is_set():
            try:
                await asyncio.wait_for(self.stop_event.wait(), timeout=delay)
                return
            except asyncio.TimeoutError:
                pass
            if not self.tunnel.auto_recover:
                delay = interval
                continue
            generation = self.tunnel.generation
            try:
                state = await self.tunnel.refresh()
            except Exception:  # noqa: BLE001 - keep watching even if one check fails
                logger.exception("隧道健康检查失败")
                state = self.tunnel.snapshot()
            if not self.tunnel.auto_recover:
                delay = interval
                continue
            if state.get("status") == "online":
                delay = interval
                continue
            logger.warning("公网隧道离线（%s），尝试自动重开", state.get("message") or state.get("status"))
            try:
                state = await self.tunnel.recover(expected_generation=generation)
            except Exception:  # noqa: BLE001
                logger.exception("自动重开隧道失败")
                state = self.tunnel.snapshot()
            if not self.tunnel.auto_recover:
                delay = interval
                continue
            if self.supervisor is not None:
                try:
                    await self.supervisor.sync_tunnel_status(self.store.tunnel_status)
                except Exception:  # noqa: BLE001
                    logger.exception("同步隧道状态到 Worker 失败")
            if state.get("status") == "online":
                logger.info("公网隧道已自动重开: %s", state.get("public_url"))
                delay = interval
            else:
                delay = min(max(delay * 2, interval), TUNNEL_WATCH_RETRY_MAX_SECONDS)
                logger.warning("隧道自动重开未成功，%s 秒后重试: %s", delay, state.get("message") or state.get("status"))

    async def shutdown(self) -> None:
        if self.service is not None:
            try:
                await self.service.deps.approvals.aclose(reason="shutdown")
            except Exception:  # noqa: BLE001
                logger.exception("关闭审批队列时出错")
        try:
            await self.tunnel.stop()
        except Exception:  # noqa: BLE001
            logger.exception("关闭隧道时出错")
        if self.supervisor is not None:
            try:
                await self.supervisor.shutdown()
            except Exception:  # noqa: BLE001
                logger.exception("关闭热更新代理与 Worker 时出错")
            self.supervisor = None
        if self.service is not None:
            try:
                await self.service.deps.tasks.stop_all()
            except Exception:  # noqa: BLE001
                logger.exception("清理后台任务时出错")
        if self.server is not None:
            await self.server.stop()
            self.server = None
        if self.service is not None:
            try:
                self.service.deps.audit.close()
            except Exception:  # noqa: BLE001
                logger.exception("关闭审计日志时出错")
        logger.info("已关闭：隧道已停止 / 后台任务已清理 / 双端口已释放")

    def request_stop(self) -> None:
        self._stop_requested.set()
        loop = self.loop
        event = self.stop_event
        if loop is not None and event is not None and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(event.set)
            except RuntimeError:  # pragma: no cover - loop already closed
                pass

    # -- window focus (single-instance activation only) --------------------
    def focus_window(self) -> bool:
        """Ask Windows to restore/flash the window (safe from any thread).

        Runs on the asyncio/server thread; the pywebview Window object must not
        be touched here (see the Win32 comment above).
        """
        if self.window is None:
            return False
        hwnd = find_app_window(pid=os.getpid())
        if hwnd is None:
            logger.debug("窗口尚未创建，跳过聚焦")
            return False
        return activate_window(hwnd)


def _run_runtime(runtime: DesktopRuntime) -> None:
    runtime.thread = threading.current_thread()
    try:
        asyncio.run(runtime.run())
    except Exception:  # pragma: no cover - fatal GUI thread error
        logger.exception("桌面运行时异常退出")
    finally:
        if sys.stdout is not None:
            try:
                sys.stdout.flush()
            except Exception:  # noqa: S110
                pass


# ---------------------------------------------------------------------------
# Single instance
# ---------------------------------------------------------------------------
async def focus_existing_instance(settings: Settings) -> bool:
    """Probe the admin port; if another instance is alive, ask it to focus."""
    base = "http://127.0.0.1:" + str(settings.admin_port)
    try:
        async with httpx.AsyncClient(timeout=1.5, trust_env=False) as client:
            response = await client.get(base + "/api/ping")
            if response.status_code != 200:
                return False
            await client.post(base + "/api/focus")
            return True
    except (httpx.HTTPError, OSError):
        return False


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------
def _headless(
    settings: Settings,
    store: StateStore,
    *,
    start_tunnel: bool,
    auto_stop_seconds: float = 0.0,
    hot_reload: bool = True,
    watch_sources: bool = False,
    log_level: str = "info",
) -> int:
    runtime = DesktopRuntime(
        settings,
        store,
        start_tunnel=start_tunnel,
        auto_stop_seconds=auto_stop_seconds,
        hot_reload=hot_reload,
        watch_sources=watch_sources,
        log_level=log_level,
        stop_file=headless_stop_file(settings),
    )

    def _stop(*_: object) -> None:
        runtime.request_stop()

    try:
        signal.signal(signal.SIGINT, _stop)
        signal.signal(signal.SIGTERM, _stop)
    except (ValueError, OSError):  # pragma: no cover - non main thread
        pass
    logger.info(
        "无头模式控制面板: http://127.0.0.1:%s/ui（请使用 .env 中的 OWNER_APPROVAL_PASSWORD 登录）",
        settings.admin_port,
    )
    try:
        asyncio.run(runtime.run())
    except KeyboardInterrupt:  # pragma: no cover - interactive
        runtime.request_stop()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m src.main_desktop", description="Gemini PC Control 桌面控制台")
    parser.add_argument("--headless", action="store_true", help="不打开窗口，只跑服务与隧道（用于联调）")
    parser.add_argument("--no-tunnel", action="store_true", help="本次不启动公网隧道")
    parser.add_argument("--no-hot-reload", action="store_true", help="禁用热更新代理/Worker 拆分，改用单进程模式")
    parser.add_argument("--watch", action="store_true", help="监听 src/ 源码变更自动触发蓝绿热更新")
    parser.add_argument("--run-seconds", type=float, default=0.0, help="联调：运行 N 秒后自动干净退出（0=一直运行）")
    parser.add_argument("--log-level", default="info", help="日志级别")
    args = parser.parse_args(argv)

    settings = load_settings()
    log_path = configure_desktop_logging(settings.log_dir, args.log_level)
    hot_reload = not args.no_hot_reload
    watch_sources = bool(args.watch or os.environ.get("HOT_RELOAD_WATCH", "").strip().lower() in {"1", "true", "yes"})
    logger.info(
        "桌面启动 | 配置=%s | hot_reload=%s | watch=%s | 日志=%s",
        settings.public_base_url,
        hot_reload and not is_frozen(),
        watch_sources,
        log_path,
    )
    store = StateStore.create(settings.data_dir / "state.json", settings.default_workspaces)

    if args.headless:
        return _headless(
            settings,
            store,
            start_tunnel=not args.no_tunnel,
            auto_stop_seconds=args.run_seconds,
            hot_reload=hot_reload,
            watch_sources=watch_sources,
            log_level=args.log_level,
        )

    if asyncio.run(focus_existing_instance(settings)):
        logger.info("检测到已运行的实例，已请求聚焦并退出本进程")
        return 0

    try:
        import webview
    except ImportError as exc:  # pragma: no cover - dependency is locked
        logger.error("pywebview 不可用: %s", exc)
        return 2

    runtime = DesktopRuntime(
        settings,
        store,
        start_tunnel=not args.no_tunnel,
        auto_stop_seconds=args.run_seconds,
        hot_reload=hot_reload,
        watch_sources=watch_sources,
        log_level=args.log_level,
    )
    window = webview.create_window(
        WINDOW_TITLE,
        runtime.issue_bootstrap_url(),
        width=1220,
        height=900,
        min_size=(980, 700),
        background_color="#080d16",
    )
    runtime.window = window
    if window is not None:
        window.events.closed += runtime.request_stop
    icon_path = resource_path("assets/app.ico")
    webview.start(
        _run_runtime,
        (runtime,),
        icon=str(icon_path) if icon_path.exists() else None,
        private_mode=False,
    )
    # webview.start() returns as soon as the window closes; the runtime thread
    # still has to stop the tunnel, kill background tasks and close both
    # uvicorns. Without this join the process could exit first and leave the
    # public Funnel running (observed: tunnel still on after closing the window).
    runtime.request_stop()
    thread = runtime.thread
    if thread is not None:
        thread.join(60)
        if thread.is_alive():
            logger.warning("桌面运行时在 60 秒内未完全退出（可能仍在关闭隧道）")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
