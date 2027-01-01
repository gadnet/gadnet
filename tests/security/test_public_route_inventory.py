from __future__ import annotations

import asyncio
import re
from threading import Lock
from unittest.mock import patch
from weakref import WeakKeyDictionary

import pytest
from tests.conftest import _InMemoryDb

HOSTS = ("https://admin.gadnet.lan:8443", "https://gadnet.lan:8443")
LAN_CLIENT = ("192.168.1.50", 40000)
DENIED = {401, 403, 404, 405, 410, 429}

EXPECTED_PUBLIC = {
    ("GET", "/hotspot-detect.html"),
    ("GET", "/generate_204"),
    ("GET", "/gen_204"),
    ("GET", "/ncsi.txt"),
    ("GET", "/connecttest.txt"),
    ("GET", "/canonical.html"),
    ("GET", "/redirect"),
    ("GET", "/captive-portal/portal"),
    ("GET", "/.well-known/captive-portal"),
    ("GET", "/favicon.ico"),
    ("GET", "/sw.js"),
    ("GET", "/livez"),
    ("GET", "/readyz"),
    ("GET", "/health"),
    ("GET", "/api/restart-status"),
    ("GET", "/faq"),
    ("GET", "/pki/health"),
    ("GET", "/pki/selftest"),
    ("POST", "/pki/ocsp"),
    ("POST", "/pki/local-certificates/{domain}/sync"),
    ("GET", "/pki/ocsp/{encoded_request:path}"),
    ("GET", "/pki/root_ca.crt"),
    ("GET", "/pki/intermediate_ca.crt"),
    ("GET", "/pki/ca-chain.pem"),
    ("GET", "/pki/ca.crt"),
    ("GET", "/pki/ca.pem"),
    ("GET", "/pki/ca.der"),
    ("GET", "/pki/ca.mobileconfig"),
    ("GET", "/pki/root_ca.crl"),
    ("GET", "/pki/intermediate_ca.crl"),
    ("GET", "/pki/crl/intermediate-pq.crl"),
    ("GET", "/pki/crl/root-pq.crl"),
    ("GET", "/pki/pq/intermediate_ca.crt"),
    ("GET", "/pki/pq/root_ca.crt"),
    ("GET", "/ca.crt"),
    ("GET", "/ca.pem"),
    ("GET", "/ca.der"),
    ("GET", "/ca.cer"),
    ("GET", "/ca.mobileconfig"),
    ("GET", "/ca-pq.crt"),
    ("GET", "/ca-pq.pem"),
    ("GET", "/ca-pq.der"),
    ("GET", "/ca-pq.cer"),
    ("GET", "/.well-known/webauthn"),
    ("GET", "/auth/login"),
    ("GET", "/auth/csrf-token"),
    ("GET", "/auth/admin-status"),
    ("GET", "/auth/session-config"),
    ("POST", "/auth/logout"),
    ("POST", "/auth/webauthn/authenticate/begin"),
    ("POST", "/auth/webauthn/authenticate/complete"),
    ("GET", "/auth/emergency-recovery"),
    ("POST", "/admin/emergency-recovery"),
    ("POST", "/api/v1/push/receipt"),
    ("POST", "/api/v1/push/rekey"),
    ("GET", "/browser-install/"),
    ("GET", "/browser-install/apps/latest.json"),
    ("GET", "/browser-install/apps/{platform}/{filename}"),
    ("GET", "/browser/pair"),
    ("POST", "/browser/pair/approve"),
    ("POST", "/browser/pair/cancel"),
    ("POST", "/browser/pair/cert-pin"),
    ("POST", "/browser/pair/challenge"),
    ("POST", "/browser/pair/complete"),
    ("POST", "/browser/pair/native/challenge"),
    ("POST", "/browser/pair/native/complete"),
    ("POST", "/browser/pair/redeem"),
    ("POST", "/internal/dhcp/event"),
    ("GET", "/registration/admin/install-ca"),
    ("GET", "/registration/admin/session-status/{setup_id}"),
    ("POST", "/registration/admin/validate-pin"),
    ("POST", "/registration/admin/webauthn/begin"),
    ("POST", "/registration/admin/webauthn/complete"),
    ("GET", "/registration/certificate"),
    ("GET", "/registration/certificate/verify-pin"),
    ("POST", "/registration/certificate/verify-pin"),
    ("POST", "/registration/certificate/direct-passkey/client-error"),
    ("POST", "/registration/certificate/direct-passkey/register-options"),
    ("POST", "/registration/certificate/direct-passkey/verify"),
    ("POST", "/registration/certificate/export/client-error"),
    ("POST", "/registration/certificate/generate"),
    ("POST", "/registration/certificate/generate-mobile-qr"),
    ("GET", "/registration/certificate/mdm/signing-status"),
    ("POST", "/registration/certificate/mobile/{mobile_setup_id}/complete"),
    (
        "POST",
        "/registration/certificate/mobile/{mobile_setup_id}/generate-certificate",
    ),
    ("GET", "/registration/certificate/mobile/{mobile_setup_id}/status"),
    ("POST", "/registration/certificate/mobile/{mobile_setup_id}/webauthn/verify"),
    ("GET", "/registration/certificate/network-status/{device_uuid}"),
    ("POST", "/registration/certificate/scep-profile"),
    ("GET", "/registration/certificate/service-restarting"),
    ("GET", "/registration/certificate/setup-ready"),
    ("POST", "/registration/certificate/tpm-keygen/challenge"),
    ("POST", "/registration/certificate/tpm-keygen/generate"),
    ("GET", "/registration/certificate/transition-status/{device_uuid}"),
    ("POST", "/registration/certificate/verify-assertion-options"),
    ("POST", "/registration/certificate/verify-installation"),
    ("POST", "/registration/certificate/verify-passkey"),
    ("POST", "/registration/certificate/installation-challenge"),
}


class _InventoryDb(_InMemoryDb):

    def __init__(self) -> None:
        super().__init__()
        self._loop_locks: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
            WeakKeyDictionary()
        )
        self._loop_locks_guard = Lock()
        self._sorted_sets: dict[str, dict[str, float]] = {}

    def _get_operation_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        with self._loop_locks_guard:
            if loop not in self._loop_locks:
                self._loop_locks[loop] = asyncio.Lock()
            return self._loop_locks[loop]

    async def zadd(self, key: str, member: str, score: float) -> int:
        scores = self._sorted_sets.setdefault(key, {})
        added = member not in scores
        scores[member] = score
        return int(added)

    async def zremrangebyscore(self, key: str, minimum: float, maximum: float) -> int:
        scores = self._sorted_sets.get(key, {})
        removed = [
            member for member, score in scores.items() if minimum <= score <= maximum
        ]
        for member in removed:
            del scores[member]
        return len(removed)

    async def zcard(self, key: str) -> int:
        return len(self._sorted_sets.get(key, {}))

    async def expire(self, key: str, ttl: int) -> bool:
        return key in self._sorted_sets or await super().expire(key, ttl)

    async def ping(self) -> bool:
        return True


@pytest.fixture(scope="module")
def app():
    from api.core.startup_state import StartupPhase, get_startup_state_manager

    manager = get_startup_state_manager()
    for phase in (
        StartupPhase.ENV_LOADING,
        StartupPhase.ENV_LOADED,
        StartupPhase.CONFIG_INITIALIZING,
        StartupPhase.CONFIG_READY,
    ):
        try:
            manager.set_phase(phase)
        except Exception:
            pass

    from api.app_factory import create_app

    return create_app()


def _routes(app) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []

    def walk(route, context) -> None:
        inner = getattr(route, "original_router", None)
        if inner is not None:
            child = route.include_context
            if context is not None:
                child = context.combine(child)
            for sub in inner.routes:
                walk(sub, child)
            return
        path = getattr(route, "path", None)
        if not path:
            return
        full = context.path_for(route) if context is not None else path
        for method in sorted(getattr(route, "methods", None) or {"GET"}):
            if method not in ("HEAD", "OPTIONS"):
                found.append((method, full))

    for route in app.routes:
        walk(route, None)
    return found


def _reached(response) -> bool:
    status = response.status_code
    if status in DENIED or status in (301, 308):
        return False
    if status in (302, 303, 307):
        location = response.headers.get("location", "")
        return not ("/auth/login" in location or "/member" in location)
    return True


def test_no_route_is_public_without_review(app, tmp_path, record_property, monkeypatch):
    import json

    from fastapi.testclient import TestClient

    from api.core import database as _database

    monkeypatch.setattr(_database, "_db_instance", _InventoryDb())
    asyncio.run(_database._db_instance.set("system:admin_configured", True))
    routes = _routes(app)
    record_property("effective_http_routes", len(set(routes)))
    matrix = []
    reached: set[tuple[str, str]] = set()
    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.admin_state.household_surface_active", return_value=True),
    ):
        for host in HOSTS:
            client = TestClient(
                app,
                base_url=host,
                raise_server_exceptions=False,
                follow_redirects=False,
                client=LAN_CLIENT,
            )
            token = client.get("/auth/csrf-token").json().get("csrf_token", "")
            for method, path in routes:
                url = re.sub(r"\{[^}]+\}", "probe0123456789abcdef", path)
                response = client.request(
                    method,
                    url,
                    headers={
                        "Origin": host,
                        "Sec-Fetch-Site": "same-origin",
                        "X-CSRF-Token": token,
                        "Content-Type": "application/json",
                    },
                    cookies={"__Host-csrf_token": token},
                    content=None if method == "GET" else b"{}",
                )
                matrix.append(
                    {
                        "host": host,
                        "method": method,
                        "path": path,
                        "status": response.status_code,
                    }
                )
                if _reached(response):
                    reached.add((method, path))

    matrix_path = tmp_path / "route-guard-matrix.json"
    matrix_path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")
    record_property("guard_matrix_path", str(matrix_path))
    record_property("guard_requests", len(matrix))
    unreviewed = sorted(reached - EXPECTED_PUBLIC)
    assert not unreviewed, f"public without review: {unreviewed}"
    stale = sorted(EXPECTED_PUBLIC - set(routes))
    assert not stale, f"listed but no longer a route: {stale}"
