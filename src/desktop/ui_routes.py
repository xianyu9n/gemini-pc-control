"""Admin-port management API and SSE feeds (18766 only).

All routes here are mounted behind the loopback Host/Origin guard in
main_server.AdminHostGuard, so nothing on this port is reachable through a
tunnel.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Callable

from pydantic import ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse, StreamingResponse
from starlette.routing import Route

from ..config import Settings, StateStore
from ..main_server import build_state_payload
from ..mcp_server.common import ToolDeps
from ..mcp_server.server import MCPService
from ..mcp_server.tools_system import get_cached_system_status, get_system_status
from ..tunnel.base import TunnelController

logger = logging.getLogger("src.desktop.ui")


def _json(payload: Any, status: int = 200) -> JSONResponse:
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


def _parse_bool_query(value: str | None, *, default: bool = True) -> bool:
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"0", "false", "no", "off"}:
        return False
    if normalized in {"1", "true", "yes", "on"}:
        return True
    return default


def _parse_include_system_query(value: str | None, *, default: str) -> str:
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized == "auto":
        return "auto"
    if normalized in {"0", "false", "no", "off"}:
        return "0"
    if normalized in {"1", "true", "yes", "on"}:
        return "1"
    return default


async def _body(request: Request) -> dict[str, Any]:
    try:
        payload = await request.json()
    except Exception as exc:  # noqa: BLE001 - malformed JSON is a client error
        raise ValueError("请求体必须是 JSON: " + str(exc)) from exc
    if not isinstance(payload, dict):
        raise ValueError("请求体必须是 JSON 对象")
    return payload


def build_admin_routes(
    settings: Settings,
    store: StateStore,
    deps: ToolDeps,
    tunnel: TunnelController,
    service: MCPService,
    *,
    focus: Callable[[], bool] | None = None,
) -> list[Route]:
    # -- batched dashboard snapshot ----------------------------------------
    async def dashboard_snapshot(request: Request) -> JSONResponse:
        mode_raw = (request.query_params.get("mode") or "boot").strip().lower()
        mode = "resume" if mode_raw == "resume" else "boot"
        default_include_system = "1" if mode == "resume" else "auto"
        include_system = _parse_include_system_query(
            request.query_params.get("include_system"),
            default=default_include_system,
        )
        try:
            audit_limit = int(request.query_params.get("audit_limit", "60"))
        except ValueError:
            audit_limit = 60
        try:
            recent = int(request.query_params.get("recent", "40"))
        except ValueError:
            recent = 40

        undo_coro = asyncio.to_thread(deps.undo.list_entries, 8)
        stats_coro = asyncio.to_thread(deps.audit.token_stats, recent_limit=recent)
        system_payload: dict[str, Any] | None = None
        system_pending = False
        if include_system == "1":
            undo_entries, audit_stats_payload, system_payload = await asyncio.gather(
                undo_coro,
                stats_coro,
                asyncio.to_thread(get_system_status, deps, include_policy=False),
            )
        else:
            undo_entries, audit_stats_payload = await asyncio.gather(undo_coro, stats_coro)
            if include_system == "auto":
                system_payload = get_cached_system_status(deps, include_policy=False)
                system_pending = system_payload is None

        payload: dict[str, Any] = {
            "mode": mode,
            "tasks": {"tasks": deps.tasks.list(), "running": deps.tasks.running_count()},
            "leases": {"leases": deps.approvals.list_leases()},
            "undo": {"entries": undo_entries},
            "audit_stats": audit_stats_payload,
            "reload": None,
            "system": system_payload,
            "system_pending": system_pending,
        }
        if mode == "boot":
            payload["state"] = build_state_payload(settings, store)
            payload["tunnel"] = tunnel.snapshot()
            payload["audit"] = {"entries": deps.audit.tail(audit_limit), "path": str(deps.audit.path)}
        return _json(payload)

    # -- runtime state -----------------------------------------------------
    async def update_state(request: Request) -> JSONResponse:
        try:
            payload = await _body(request)
        except ValueError as exc:
            return _json({"detail": str(exc)}, 400)
        try:
            snapshot = store.patch(payload)
        except (ValueError, ValidationError) as exc:
            return _json({"detail": str(exc)}, 400)
        deps.audit.record("state_update", detail={"keys": sorted(payload)})
        return _json({"state": snapshot})

    async def emergency_stop(request: Request) -> JSONResponse:
        try:
            payload = await _body(request)
        except ValueError as exc:
            return _json({"detail": str(exc)}, 400)
        active = bool(payload.get("active", True))
        snapshot = store.set(emergency_stop=active)
        deps.audit.record("emergency_stop", detail={"active": active})
        if active:
            deps.approvals.revoke_session_lease()
            logger.warning("急停已启用：所有 MCP 工具将被拒绝，对话租约已撤销")
        return _json({"state": snapshot, "emergency_stop": active})

    # -- leases & undo -----------------------------------------------------
    async def list_leases(request: Request) -> JSONResponse:
        return _json({"leases": deps.approvals.list_leases()})

    async def revoke_lease(request: Request) -> JSONResponse:
        lease_id = request.path_params["lease_id"]
        ok = deps.approvals.revoke_lease(lease_id)
        if not ok:
            return _json({"detail": "租约不存在或已过期"}, 404)
        deps.audit.record("lease_revoke", detail={"lease_id": lease_id})
        return _json({"ok": True, "lease_id": lease_id})

    async def list_undo(request: Request) -> JSONResponse:
        try:
            limit = int(request.query_params.get("limit", "30"))
        except ValueError:
            limit = 30
        if limit < 1:
            limit = 30
        entries = await asyncio.to_thread(deps.undo.list_entries, limit)
        return _json({"entries": entries})

    async def restore_undo(request: Request) -> JSONResponse:
        entry_id = request.path_params["entry_id"]
        try:
            result = await asyncio.to_thread(deps.undo.restore, entry_id, deps.sandbox)
        except KeyError as exc:
            return _json({"detail": str(exc)}, 404)
        except Exception as exc:  # noqa: BLE001
            return _json({"detail": "撤销失败: " + str(exc)}, 400)
        deps.audit.record("undo_restore", ok=True, detail=result)
        return _json(result)

    # -- audit -------------------------------------------------------------
    async def audit_tail(request: Request) -> JSONResponse:
        try:
            limit = int(request.query_params.get("limit", "200"))
        except ValueError:
            limit = 200
        return _json({"entries": deps.audit.tail(limit), "path": str(deps.audit.path)})

    async def audit_stats(request: Request) -> JSONResponse:
        try:
            recent = int(request.query_params.get("recent", "40"))
        except ValueError:
            recent = 40
        payload = await asyncio.to_thread(deps.audit.token_stats, recent_limit=recent)
        return _json(payload)

    # -- system / tasks ----------------------------------------------------
    async def system_status(request: Request) -> JSONResponse:
        include_policy = _parse_bool_query(request.query_params.get("include_policy"), default=True)
        payload = await asyncio.to_thread(get_system_status, deps, include_policy=include_policy)
        return _json(payload)

    async def tasks(request: Request) -> JSONResponse:
        return _json({"tasks": deps.tasks.list(), "running": deps.tasks.running_count()})

    async def task_detail(request: Request) -> JSONResponse:
        task_id = request.path_params["task_id"]
        try:
            tail_lines = int(request.query_params.get("tail_lines", "80"))
        except ValueError:
            tail_lines = 80
        try:
            payload = await asyncio.to_thread(deps.tasks.status, task_id, tail_lines)
        except Exception as exc:  # ToolError
            return _json({"detail": str(exc)}, 404)
        return _json(payload)

    async def task_stop(request: Request) -> JSONResponse:
        task_id = request.path_params["task_id"]
        try:
            payload = await deps.tasks.stop(task_id)
        except Exception as exc:  # ToolError
            return _json({"detail": str(exc)}, 404)
        deps.audit.record("task_stop", detail={"task_id": task_id})
        return _json(payload)

    # -- tunnel ------------------------------------------------------------
    async def tunnel_status(request: Request) -> JSONResponse:
        return _json({"tunnel": tunnel.snapshot()})

    async def tunnel_start(request: Request) -> JSONResponse:
        try:
            state = await tunnel.start()
        except Exception as exc:  # pragma: no cover - CLI failure path
            logger.exception("启动隧道失败")
            return _json({"detail": "启动隧道失败: " + str(exc)}, 500)
        return _json({"tunnel": state})

    async def tunnel_stop(request: Request) -> JSONResponse:
        try:
            state = await tunnel.stop()
        except Exception as exc:  # pragma: no cover - CLI failure path
            logger.exception("关闭隧道失败")
            return _json({"detail": "关闭隧道失败: " + str(exc)}, 500)
        return _json({"tunnel": state})

    # -- misc --------------------------------------------------------------
    async def clients(request: Request) -> JSONResponse:
        return _json({"clients": service.oauth_store.list_clients()})

    async def focus_window(request: Request) -> JSONResponse:
        ok = bool(focus()) if focus else False
        return _json({"ok": ok})

    # -- SSE ---------------------------------------------------------------
    async def events(request: Request) -> StreamingResponse:
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[tuple[str, dict[str, Any]]] = asyncio.Queue(maxsize=200)

        def push(kind: str) -> Callable[[dict[str, Any]], None]:
            def _try_put(item: tuple[str, dict[str, Any]]) -> None:
                try:
                    queue.put_nowait(item)
                except asyncio.QueueFull:
                    pass

            def _callback(payload: dict[str, Any]) -> None:
                try:
                    loop.call_soon_threadsafe(_try_put, (kind, payload))
                except RuntimeError:
                    pass
            return _callback

        unsubscribers = [
            store.subscribe(push("state")),
            deps.audit.subscribe(push("audit")),
            deps.approvals.subscribe(push("approval")),
        ]

        async def generate():
            yield "retry: 3000\n\n"
            try:
                yield "event: hello\ndata: " + json.dumps({"ok": True}) + "\n\n"
                while True:
                    try:
                        kind, payload = await asyncio.wait_for(queue.get(), timeout=15.0)
                    except asyncio.TimeoutError:
                        yield ": ping\n\n"
                        continue
                    yield "event: " + kind + "\ndata: " + json.dumps(payload, ensure_ascii=False) + "\n\n"
            except asyncio.CancelledError:  # pragma: no cover - client disconnected
                raise
            finally:
                for unsubscribe in unsubscribers:
                    unsubscribe()

        return StreamingResponse(
            generate(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
                "Connection": "keep-alive",
            },
        )

    return [
        Route("/api/dashboard", dashboard_snapshot, methods=["GET"]),
        Route("/api/state", update_state, methods=["PATCH"], max_body_size=65536),
        Route("/api/emergency-stop", emergency_stop, methods=["POST"], max_body_size=8192),
        Route("/api/leases", list_leases, methods=["GET"]),
        Route("/api/leases/{lease_id}/revoke", revoke_lease, methods=["POST"]),
        Route("/api/undo", list_undo, methods=["GET"]),
        Route("/api/undo/{entry_id}", restore_undo, methods=["POST"]),
        Route("/api/audit", audit_tail, methods=["GET"]),
        Route("/api/audit/stats", audit_stats, methods=["GET"]),
        Route("/api/system", system_status, methods=["GET"]),
        Route("/api/tasks", tasks, methods=["GET"]),
        Route("/api/tasks/{task_id}", task_detail, methods=["GET"]),
        Route("/api/tasks/{task_id}/stop", task_stop, methods=["POST"]),
        Route("/api/tunnel", tunnel_status, methods=["GET"]),
        Route("/api/tunnel/start", tunnel_start, methods=["POST"]),
        Route("/api/tunnel/stop", tunnel_stop, methods=["POST"]),
        Route("/api/clients", clients, methods=["GET"]),
        Route("/api/focus", focus_window, methods=["POST"]),
        Route("/api/events", events, methods=["GET"]),
    ]
