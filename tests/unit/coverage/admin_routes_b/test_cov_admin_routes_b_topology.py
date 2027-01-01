from __future__ import annotations

import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_admin_routes_b_helpers import MemoryDb, admin_user, module, patch_audit
from fastapi import HTTPException
from pydantic import ValidationError

import api.admin.routes.topology as tp
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus
from api.network.zones import NetworkTopology
from api.network.zones.manager import TopologyModeConflictError


class FakeZM:
    def __init__(self):
        self.topology = NetworkTopology.FLAT_NETWORK
        self.assigned = []

    async def apply_topology_mode(self, mode, *, expected_current_mode):
        if self.topology.value != expected_current_mode:
            raise TopologyModeConflictError(self.topology.value)
        return {"previous_mode": self.topology.value, "new_mode": mode}

    async def get_zone_info(self, zone_id):
        return {"zone_id": zone_id} if zone_id == "iot" else None

    async def assign_device_to_zone(
        self, device_mac, device_name, zone_id, assigned_by
    ):
        self.assigned.append((device_mac, device_name, zone_id, assigned_by))
        return SimpleNamespace(assignment_id="as-9")


@pytest.fixture
def env(monkeypatch):
    zm = FakeZM()
    monkeypatch.setattr(tp, "zone_manager", zm)
    db = MemoryDb()
    monkeypatch.setattr(tp, "db", db)
    statuses: list = []

    async def check(identifier, max_requests, window_seconds):
        return statuses.pop(0) if statuses else (RateLimitStatus.ALLOWED, {})

    monkeypatch.setattr(tp.redis_rate_limiter, "check_rate_limit", check)
    info = {"value": {"mode": "flat", "detected_at": "t", "reason": "config_override"}}

    async def get_info():
        return info["value"]

    async def redetect():
        return NetworkTopology.VLAN_MANAGED

    monkeypatch.setattr(
        tp.TopologyDetector, "get_topology_info", staticmethod(get_info)
    )
    monkeypatch.setattr(tp.TopologyDetector, "redetect", staticmethod(redetect))
    patch_audit(monkeypatch)
    return SimpleNamespace(zm=zm, db=db, statuses=statuses, info=info, u=admin_user())


async def test_get_topology(env, monkeypatch):
    await env.db.set("system:topology_upgrade_available", {"switch": "x"})
    out = await tp.get_topology(current_user=env.u)
    assert out["data"]["mode"] == "flat"
    assert out["data"]["override"] is True
    assert out["data"]["upgrade_available"] == {"switch": "x"}

    async def broken(key, default=None):
        raise ConnectionError("redis")

    monkeypatch.setattr(env.db, "get", broken)
    out = await tp.get_topology(current_user=env.u)
    assert out["data"]["upgrade_available"] is None


async def test_redetect(env):
    out = await tp.redetect_topology(current_user=env.u)
    assert out["data"] == {
        "detected_mode": "vlan",
        "current_mode": "flat",
        "mode_changed": True,
    }


async def test_get_topology_omits_stale_metadata_for_another_mode(env):
    env.zm.topology = NetworkTopology.VLAN_MANAGED
    await env.db.set("system:topology_upgrade_available", {"suggested_mode": "vlan"})

    result = await tp.get_topology(current_user=env.u)
    assert result["data"] == {
        "mode": "vlan",
        "detected_at": None,
        "reason": "unknown",
        "override": False,
        "upgrade_available": None,
        "switches": [],
    }


def test_mode_request_requires_confirm():
    with pytest.raises(ValidationError):
        tp.TopologyModeRequest(mode="vlan", confirm=False, expected_current_mode="flat")


def _apply_req(expected="flat"):
    return tp.TopologyModeRequest(
        mode="vlan", confirm=True, expected_current_mode=expected
    )


async def test_apply_requires_step_up(env):
    with pytest.raises(HTTPException) as exc:
        await tp.apply_topology_mode(
            request=_apply_req(), http_request=SimpleNamespace(), current_user=env.u
        )
    assert exc.value.status_code == 401
    assert exc.value.detail["step_up_required"] is True
    assert exc.value.detail["username"] == env.u.username
    await env.db.set("webauthn:recent:admin", "garbage")
    with pytest.raises(HTTPException):
        await tp.apply_topology_mode(
            request=_apply_req(), http_request=SimpleNamespace(), current_user=env.u
        )


async def test_apply_with_fresh_assertion(env, monkeypatch):
    monkeypatch.setattr(
        "api.auth.fresh_proof.has_fresh_proof", AsyncMock(return_value=True)
    )
    await env.db.set("webauthn:recent:admin", str(int(time.time())))
    out = await tp.apply_topology_mode(
        request=_apply_req(), http_request=SimpleNamespace(), current_user=env.u
    )
    assert out["data"] == {"previous_mode": "flat", "new_mode": "vlan"}
    with pytest.raises(HTTPException) as exc:
        await tp.apply_topology_mode(
            request=_apply_req("vlan"),
            http_request=SimpleNamespace(),
            current_user=env.u,
        )
    assert exc.value.status_code == 409
    env.statuses.append((RateLimitStatus.LIMITED, {"reset_at": time.time() + 30}))
    with pytest.raises(HTTPException) as exc:
        await tp.apply_topology_mode(
            request=_apply_req(), http_request=SimpleNamespace(), current_user=env.u
        )
    assert exc.value.status_code == 429


async def test_step_up_read_failure_fails_closed(env, monkeypatch):
    async def broken(key, default=None):
        raise ConnectionError("redis")

    monkeypatch.setattr(env.db, "get", broken)
    with pytest.raises(HTTPException) as exc:
        await tp._enforce_topology_step_up("admin")
    assert exc.value.status_code == 401


async def test_assign_device_zone(env, monkeypatch):
    async def resolve(mac):
        return SimpleNamespace(name="Printer")

    monkeypatch.setattr(module("api.devices.identity"), "resolve_identity", resolve)
    req = tp.DeviceZoneRequest(zone="iot")
    out = await tp.assign_device_zone(
        mac="AA-BB-CC-DD-EE-01", request=req, current_user=env.u
    )
    assert out["data"] == {
        "mac": "aa:bb:cc:dd:ee:01",
        "zone": "iot",
        "assignment_id": "as-9",
    }
    assert env.zm.assigned[-1][1] == "Printer"

    async def broken(mac):
        raise RuntimeError("identity down")

    monkeypatch.setattr(module("api.devices.identity"), "resolve_identity", broken)
    await tp.assign_device_zone(
        mac="aa:bb:cc:dd:ee:02", request=req, current_user=env.u
    )
    assert env.zm.assigned[-1][1] == "aa:bb:cc:dd:ee:02"

    with pytest.raises(HTTPException) as exc:
        await tp.assign_device_zone(mac="bad", request=req, current_user=env.u)
    assert exc.value.status_code == 422
    with pytest.raises(HTTPException) as exc:
        await tp.assign_device_zone(
            mac="aa:bb:cc:dd:ee:02",
            request=tp.DeviceZoneRequest(zone="ghost"),
            current_user=env.u,
        )
    assert exc.value.status_code == 404
