from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from starlette.routing import compile_path

from api.admin.routes import tls_fingerprint as routes
from api.auth.models import User
from api.network.tls_fingerprint.models import ZoneTLSFingerprintPolicy

JS = (
    Path(__file__).resolve().parents[3]
    / "router/api"
    / "static"
    / "js"
    / "tls-fingerprint.js"
)


def _called_paths() -> set[str]:
    source = JS.read_text(encoding="utf-8")
    paths = set()
    for match in re.finditer(r"\$\{this\.API_BASE\}([^`?'\"]*)", source):
        suffix = re.sub(r"\$\{[^}]+\}", "x", match.group(1))
        paths.add("/tls-fingerprint" + suffix)
    return paths


def test_every_called_path_has_a_route() -> None:
    patterns = [
        compile_path(route.path)[0]
        for route in routes.tls_fingerprint_router.routes
        if hasattr(route, "path")
    ]
    called = _called_paths()
    assert "/tls-fingerprint/zones" in called
    assert "/tls-fingerprint/blocked-log" in called
    missing = sorted(p for p in called if not any(rx.match(p) for rx in patterns))
    assert missing == []


@pytest.mark.asyncio
async def test_zone_list_returns_a_policy_for_every_zone(monkeypatch) -> None:
    import api.network.zones.manager as zones_module

    class _Zones:
        async def list_zones(self):
            return [
                SimpleNamespace(zone_id="trusted"),
                SimpleNamespace(zone_id="guest"),
            ]

    monkeypatch.setattr(zones_module, "zone_manager", _Zones())

    stored = {"guest": ZoneTLSFingerprintPolicy(zone_id="guest", enabled=True)}

    async def _get(zone_id: str):
        return stored.get(zone_id) or ZoneTLSFingerprintPolicy(zone_id=zone_id)

    monkeypatch.setattr(routes.tls_fingerprint_manager, "get_zone_policy", _get)

    admin = User(
        username="admin",
        full_name="Admin",
        email="admin@example.invalid",
        hashed_password="x",
        roles=["admin"],
    )
    response = await routes.list_zone_policies(current_user=admin)
    body = response if isinstance(response, dict) else response.model_dump()
    rows = {row["zone_id"]: row for row in body["data"]}
    assert set(rows) == {"trusted", "guest"}
    assert rows["guest"]["enabled"] is True
    assert rows["trusted"]["enabled"] is False
    assert body["total"] == 2
