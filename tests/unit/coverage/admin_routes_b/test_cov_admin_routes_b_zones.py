from __future__ import annotations

import time
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_admin_routes_b_helpers import MemoryDb, admin_user, module, patch_audit
from fastapi import HTTPException, Response

import api.admin.routes.zones as zn
from api.admin.models.requests import ZoneCreateRequest
from api.core.exceptions import NetworkError, ValidationError
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus
from api.network.zones import NetworkTopology, ZoneUpdateRequest


class Zone(SimpleNamespace):
    def to_api_dict(self):
        return {"zone_id": self.zone_id, "vlan_id": self.vlan_id}


def _zone(zid, vlan, access=None):
    return Zone(zone_id=zid, vlan_id=vlan, inter_zone_access=access or {})


def _assignment(mac, name="snap"):
    return SimpleNamespace(
        device_mac=mac,
        device_name=name,
        current_ip=None,
        ip_address="10.0.1.5",
        assigned_by="dhcp",
        assigned_at=datetime(2026, 1, 1, tzinfo=UTC),
    )


class FakeZoneManager:
    DEFAULT_ZONE_IDS = {"trusted", "iot", "isolation"}

    def __init__(self):
        self.zone_map = {
            "trusted": _zone("trusted", 10, {"iot": True}),
            "iot": _zone("iot", 20),
        }
        self.extra = {"dup": _zone("dup", 99)}
        self.topology = NetworkTopology.VLAN_MANAGED
        self.create_result: object = True
        self.update_error: Exception | None = None
        self.vanish_after_update = False
        self.created = []
        self.updated = []
        self.move_error: Exception | None = None
        self.delete_result: object = (True, "deleted")

    @property
    def zones(self):
        return self.zone_map

    async def get_zone_info(self, zid):
        if self.vanish_after_update and self.updated:
            return None
        return self.zone_map.get(zid) or self.extra.get(zid)

    async def list_zones(self):
        return list(self.zone_map.values())

    async def create_zone(self, zone, check_subnet_overlap=False):
        self.created.append(zone)
        if isinstance(self.create_result, Exception):
            raise self.create_result
        return self.create_result

    async def get_zone_statistics(self):
        return {"total": len(self.zone_map)}

    async def get_zone_devices(self, zid):
        return [_assignment("aa:bb:cc:00:00:01"), _assignment("")]

    async def update_zone(self, zid, updates):
        if self.update_error:
            raise self.update_error
        self.updated.append((zid, updates))

    async def move_device_to_zone(self, device_id, target_zone_id, admin_username):
        if self.move_error:
            raise self.move_error
        return {"device_name": "Phone", "from_zone": "iot"}

    async def delete_zone(self, zone_id, target_zone_id, force, admin_username):
        if isinstance(self.delete_result, Exception):
            raise self.delete_result
        return self.delete_result


@pytest.fixture
def env(monkeypatch):
    zm = FakeZoneManager()
    monkeypatch.setattr(zn, "zone_manager", zm)
    db = MemoryDb()
    monkeypatch.setattr(zn, "db", db)
    patch_audit(monkeypatch)
    monkeypatch.setattr(
        zn,
        "get_config",
        lambda: SimpleNamespace(
            network=SimpleNamespace(
                ROUTER_INTERFACE="br-lan", VLAN_BASE_INTERFACE="eth0"
            )
        ),
    )
    statuses: list = []

    async def check_rate_limit(identifier, max_requests, window_seconds):
        return statuses.pop(0) if statuses else (RateLimitStatus.ALLOWED, {})

    monkeypatch.setattr(zn.redis_rate_limiter, "check_rate_limit", check_rate_limit)

    async def resolve_identities(macs):
        from api.core.database_keys import DatabaseKeys

        return {
            DatabaseKeys.normalize_mac_for_key(m): SimpleNamespace(name="Live")
            for m in macs
        }

    monkeypatch.setattr(
        module("api.devices.identity"), "resolve_identities", resolve_identities
    )
    return SimpleNamespace(zm=zm, db=db, statuses=statuses, u=admin_user())


FLAT = {"flat_mode_ip_start": "10.50.0.10", "flat_mode_ip_end": "10.50.0.20"}


def _create_req(**kw):
    data = {
        "zone_id": "lab",
        "zone_name": "Lab",
        "vlan_id": 50,
        "subnet": "10.50.0.0/24",
    }
    if kw.get("vlan_id", 50) is None:
        data.update(FLAT)
    data.update(kw)
    return ZoneCreateRequest(**data)


async def test_rate_limit_rejects(env):
    env.statuses.append((RateLimitStatus.LIMITED, {"reset_at": time.time() + 30}))
    with pytest.raises(HTTPException) as exc:
        await zn.create_zone(
            request=_create_req(), accept_ipv6_unprotected=False, current_user=env.u
        )
    assert exc.value.status_code == 429


async def test_create_zone_vlan_mode(env):
    out = await zn.create_zone(
        request=_create_req(zone_type="guest").model_copy(
            update={"zone_type": "bogus"}
        ),
        accept_ipv6_unprotected=False,
        current_user=env.u,
    )
    assert out["zone"]["bridge_name"] == "br-lab"
    created = env.zm.created[0]
    assert created.interface_name == "eth0.50"
    assert created.zone_type.value == "custom"
    assert "ipv6_warning" not in out


async def test_create_zone_flat_mode_auto_vlan_and_ipv6_notice(env):
    env.zm.topology = NetworkTopology.FLAT_NETWORK
    await env.db.set("zone_ipv6_unprotected:lab", {"zone_id": "lab"})
    with pytest.raises(HTTPException) as exc:
        await zn.create_zone(
            request=_create_req(vlan_id=None),
            accept_ipv6_unprotected=False,
            current_user=env.u,
        )
    assert exc.value.status_code == 422
    out = await zn.create_zone(
        request=_create_req(vlan_id=None, subnet_v6="fd00:50::/64"),
        accept_ipv6_unprotected=False,
        current_user=env.u,
    )
    created = env.zm.created[-1]
    assert (created.vlan_id, created.bridge_name, created.interface_name) == (
        2,
        "br-lan",
        "br-lan",
    )
    assert "ipv6_warning" in out


@pytest.mark.parametrize(
    "kwargs,code",
    [
        ({"zone_id": "dup"}, 409),
        ({"vlan_id": 10}, 409),
        ({"inter_zone_access": {"lab": True}}, 422),
        ({"inter_zone_access": {"ghost": True}}, 422),
        ({"vlan_id": None}, 422),
    ],
)
async def test_create_zone_validation(env, kwargs, code):
    with pytest.raises(HTTPException) as exc:
        await zn.create_zone(
            request=_create_req(**kwargs),
            accept_ipv6_unprotected=False,
            current_user=env.u,
        )
    assert exc.value.status_code == code


async def test_create_zone_manager_failures(env):
    env.zm.create_result = ValidationError("subnet overlaps")
    with pytest.raises(HTTPException) as exc:
        await zn.create_zone(
            request=_create_req(), accept_ipv6_unprotected=False, current_user=env.u
        )
    assert exc.value.status_code == 422
    env.zm.create_result = False
    with pytest.raises(HTTPException) as exc:
        await zn.create_zone(
            request=_create_req(), accept_ipv6_unprotected=False, current_user=env.u
        )
    assert exc.value.status_code == 500


async def test_create_zone_no_free_vlan(env):
    env.zm.topology = NetworkTopology.FLAT_NETWORK
    env.zm.zone_map = {f"z{i}": _zone(f"z{i}", i) for i in range(1, 4095)}
    with pytest.raises(HTTPException) as exc:
        await zn.create_zone(
            request=_create_req(vlan_id=None),
            accept_ipv6_unprotected=True,
            current_user=env.u,
        )
    assert exc.value.status_code == 422


def _req(headers=None):
    return SimpleNamespace(headers=headers or {})


async def test_list_zones_etag(env):
    resp = Response()
    out = await zn.list_zones(request=_req(), response=resp, current_user=env.u)
    assert out["total_zones"] == 2 and out["network_mode"] == "vlan"
    etag = resp.headers["etag"]
    again = await zn.list_zones(
        request=_req({"if-none-match": etag}), response=Response(), current_user=env.u
    )
    assert again.status_code == 304


async def test_statistics_and_ipv6_status(env, monkeypatch):
    assert (await zn.get_zone_statistics(current_user=env.u))["statistics"] == {
        "total": 2
    }
    await env.db.sadd("zones:ipv6_unprotected:index", "lab", "old")
    await env.db.set("zone_ipv6_unprotected:lab", {"zone_id": "lab"})
    members = AsyncMock(side_effect=lambda key, **_: env.db.sets.get(key, set()))
    monkeypatch.setattr(env.db, "smembers_confirmed", members, raising=False)
    monkeypatch.setattr(env.db, "mget_primary", env.db.mget, raising=False)
    out = await zn.get_zones_ipv6_status(current_user=env.u)
    assert out["unprotected_zones"] == [{"zone_id": "lab"}]
    assert out["verified"] is True
    members.assert_awaited_once_with("zones:ipv6_unprotected:index", primary_only=True)

    await env.db.set("zone_ipv6_unprotected:old", "garbage")
    out = await zn.get_zones_ipv6_status(current_user=env.u)
    assert out["unprotected_zones"] == [{"zone_id": "lab"}]
    assert out["verified"] is False

    members.side_effect = ConnectionError("down")
    out = await zn.get_zones_ipv6_status(current_user=env.u)
    assert out["count"] == 0
    assert out["verified"] is False


async def test_zone_info(env, monkeypatch):
    out = await zn.get_zone_info(zone_id="trusted", current_user=env.u)
    assert out["devices"][0]["device_name"] == "Live"
    assert out["devices"][0]["ip_address"] == "10.0.1.5"
    assert out["devices"][0]["assigned_at"].startswith("2026-01-01")
    with pytest.raises(HTTPException) as exc:
        await zn.get_zone_info(zone_id="ghost", current_user=env.u)
    assert exc.value.status_code == 404

    async def broken(macs):
        raise RuntimeError("identity down")

    monkeypatch.setattr(module("api.devices.identity"), "resolve_identities", broken)
    out = await zn.get_zone_info(zone_id="trusted", current_user=env.u)
    assert out["devices"][0]["device_name"] == "snap"
    assert await zn._live_device_names([]) == {}


async def test_update_zone_paths(env):
    u = env.u
    with pytest.raises(HTTPException) as exc:
        await zn.update_zone(
            zone_id="iot",
            request=ZoneUpdateRequest(),
            accept_ipv6_unprotected=False,
            current_user=u,
        )
    assert exc.value.status_code == 422
    with pytest.raises(HTTPException) as exc:
        await zn.update_zone(
            zone_id="iot",
            request=ZoneUpdateRequest(inter_zone_access={}),
            accept_ipv6_unprotected=False,
            current_user=u,
        )
    assert exc.value.status_code == 422
    with pytest.raises(HTTPException) as exc:
        await zn.update_zone(
            zone_id="iot",
            request=ZoneUpdateRequest(
                inter_zone_access={"trusted": True, "ghost": False}
            ),
            accept_ipv6_unprotected=False,
            current_user=u,
        )
    assert exc.value.status_code == 422

    env.zm.topology = NetworkTopology.FLAT_NETWORK
    with pytest.raises(HTTPException) as exc:
        await zn.update_zone(
            zone_id="iot",
            request=ZoneUpdateRequest(subnet_v6=None),
            accept_ipv6_unprotected=False,
            current_user=u,
        )
    assert exc.value.status_code == 422

    out = await zn.update_zone(
        zone_id="iot",
        request=ZoneUpdateRequest(internet_access=False),
        accept_ipv6_unprotected=False,
        current_user=u,
    )
    assert out["applied_changes"] == ["internet_access"]
    assert env.zm.updated[-1] == ("iot", {"internet_access": False})


@pytest.mark.parametrize(
    "error,code",
    [(ValidationError("bad subnet"), 422), (NetworkError("ip link failed"), 500)],
)
async def test_update_zone_manager_errors(env, error, code):
    env.zm.update_error = error
    with pytest.raises(HTTPException) as exc:
        await zn.update_zone(
            zone_id="iot",
            request=ZoneUpdateRequest(internet_access=True),
            accept_ipv6_unprotected=False,
            current_user=env.u,
        )
    assert exc.value.status_code == code


async def test_update_zone_vanished(env):
    env.zm.vanish_after_update = True
    with pytest.raises(HTTPException) as exc:
        await zn.update_zone(
            zone_id="iot",
            request=ZoneUpdateRequest(internet_access=True),
            accept_ipv6_unprotected=False,
            current_user=env.u,
        )
    assert exc.value.status_code == 404


async def test_move_device(env):
    out = await zn.move_device_to_zone(
        zone_id="iot", device_id="a1", current_user=env.u
    )
    assert out["device_name"] == "Phone" and "iot" in out["message"]
    for error, code in ((ValidationError("x"), 422), (NetworkError("y"), 500)):
        env.zm.move_error = error
        with pytest.raises(HTTPException) as exc:
            await zn.move_device_to_zone(
                zone_id="iot", device_id="a1", current_user=env.u
            )
        assert exc.value.status_code == code


async def test_delete_zone_dry_run_and_real(env):
    out = await zn.delete_zone(
        zone_id="iot",
        target_zone_id=None,
        force=False,
        dry_run=True,
        current_user=env.u,
    )
    assert out["affected_zones"] == ["trusted"]
    assert out["requires_migration"] is True and out["is_default_zone"] is True
    out = await zn.delete_zone(
        zone_id="lab",
        target_zone_id="iot",
        force=False,
        dry_run=False,
        current_user=env.u,
    )
    assert (out["message"], out["target_zone"]) == ("deleted", "iot")
    for result, code in (
        ((False, "rollback done"), 500),
        (ValidationError("has devices"), 422),
        (NetworkError("bridge busy"), 500),
    ):
        env.zm.delete_result = result
        with pytest.raises(HTTPException) as exc:
            await zn.delete_zone(
                zone_id="lab",
                target_zone_id=None,
                force=False,
                dry_run=False,
                current_user=env.u,
            )
        assert exc.value.status_code == code
