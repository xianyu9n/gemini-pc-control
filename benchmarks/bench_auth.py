"""Synthetic local store metrics. No login, network, operator account or password attempt."""
from __future__ import annotations

import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from typing import Any

from mcp.server.auth.provider import AuthorizationParams
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl

from src.oauth.store import MAX_LIMITER_KEYS, AttemptLimiter, LocalOwnerProvider, OAuthStore

from ._perf import Workload, fixture, measured, peak_bytes, timings


def _issue(store: OAuthStore, base: str) -> Any:
    code = store.issue_authorization_code("fixture", ["mcp"], "fixture", base + "/cb", True, base + "/mcp")
    loaded = store.load_authorization_code("fixture", code)
    if loaded is None:
        raise RuntimeError("fixture issuance failed")
    return store.exchange_authorization_code(loaded)


def _store(path: Path, base: str, grace: int = 3600) -> OAuthStore:
    return OAuthStore(path, secrets.token_hex(32), base, replay_grace_seconds=grace)


def _concurrent(store: OAuthStore, base: str) -> float:
    # Bound to the supported number of legitimate simultaneous holders.
    pair = _issue(store, base)
    rendezvous = Barrier(2, timeout=10)

    def refresh() -> bool:
        model = store.load_refresh_token("fixture", pair.refresh_token)
        rendezvous.wait()
        if model is None:
            return False
        access = store.exchange_refresh_token(model, ["mcp"])
        return store.load_access_token(access.access_token) is not None

    with ThreadPoolExecutor(max_workers=2) as executor:
        jobs = [executor.submit(refresh) for _ in range(2)]
        return 100.0 * sum(job.result() for job in jobs) / len(jobs)


def _revocation(root: Path, base: str, *, at_cap: bool) -> float:
    # Same local invariants as the existing replay-grace window/cap unit tests.
    store = _store(root / ("cap.json" if at_cap else "expired.json"), base)
    pair = _issue(store, base)
    model = store.load_refresh_token("fixture", pair.refresh_token)
    if model is None:
        raise RuntimeError("missing synthetic refresh fixture")
    rotated = store.exchange_refresh_token(model, ["mcp"])
    if store.load_access_token(rotated.access_token) is None:
        raise RuntimeError("invalid synthetic family before the negative control")
    previous = store._tokens[store._digest(pair.refresh_token)]
    if at_cap:
        previous.grace_replays = store.max_grace_replays
    else:
        previous.revoked_at = int(time.time()) - store.replay_grace_seconds - 60
    rejected = store.load_refresh_token("fixture", pair.refresh_token) is None
    revoked = store.load_access_token(rotated.access_token) is None
    return 100.0 * int(rejected and revoked)


def _limiter() -> dict[str, int]:
    # Isolated state transitions, not HTTP requests or credential guesses.
    local = AttemptLimiter(max_failures=2, global_max_failures=4)
    first = local.record_failure("a", now=100)
    second = local.record_failure("a", now=100)
    independent = local.remaining_lock("b", now=100)
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda key: local.record_failure(key, now=100), ("b", "c")))
    global_lock = local.remaining_lock("unseen", now=100)
    errors = sum((first != 0, second <= 0, independent != 0, global_lock <= 0))
    capacity = AttemptLimiter(max_failures=MAX_LIMITER_KEYS * 2, global_max_failures=MAX_LIMITER_KEYS * 2)
    for i in range(MAX_LIMITER_KEYS + 8):
        capacity.record_failure(f"fixture-{i}", now=100)
    return {"transition_errors": errors, "tracked_keys": len(capacity._failures),
            "excess_keys": max(0, len(capacity._failures) - MAX_LIMITER_KEYS)}


def run_auth_suite(config: Workload) -> dict[str, Any]:
    with fixture() as (_, deps):
        root, base = deps.settings.data_dir, deps.settings.public_base_url
        store = _store(root / "fixture-store.json", base)
        provider = LocalOwnerProvider(deps.settings, store)
        timings_ms = []
        for i in range(config.clients):
            redirect = AnyUrl(f"{base}/cb/{i}")
            client = OAuthClientInformationFull(
                client_id=f"synthetic-{i}", client_id_issued_at=int(time.time()), redirect_uris=[redirect])
            _, elapsed = measured(lambda client=client: store.register_client_atomic(client))
            timings_ms.append(elapsed)
            # Approval tickets live in memory only; do not count them as disk I/O.
            provider._create_ticket(client, AuthorizationParams(
                state=None, scopes=["mcp"], code_challenge="fixture",
                redirect_uri=redirect, redirect_uri_provided_explicitly=True))
        if len(store.list_clients()) != config.clients or provider.ticket_count() != config.clients:
            raise RuntimeError("unexpected synthetic client/ticket count")
        pair, peak = peak_bytes(lambda: _issue(store, base))
        checks = []
        for _ in range(max(20, config.samples * 10)):
            start = time.perf_counter()
            if store.load_access_token(pair.access_token) is None:
                raise RuntimeError("synthetic read failed")
            checks.append((time.perf_counter() - start) * 1000)
        return {
            "validation": timings(checks),
            "persistence": {**timings(timings_ms), "clients": config.clients, "tickets_in_memory": provider.ticket_count(),
                            "file_bytes": store.path.stat().st_size,
                            "issue_peak_bytes": peak},
            "sessions": {"concurrent_success_pct": _concurrent(store, base),
                         "outside_grace_revoked_pct": _revocation(root, base, at_cap=False),
                         "cap_revoked_pct": _revocation(root, base, at_cap=True)},
            "limiter": _limiter(),
        }
