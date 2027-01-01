from __future__ import annotations

import time
from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import (
    MemoryDb,
    admin_user,
    module,
    patch_audit,
    patch_cache,
)
from fastapi import HTTPException

import api.admin.routes.health as hl
from api.network.zones.services.device_service import zone_count_key


class HealthDb(MemoryDb):
    def __init__(self):
        super().__init__()
        self.zcounts = [0, 0]
        self.key_counts = [2, 1]
        self.fail_set = False
        self.fail_mget = False

    async def set(self, key, value, expire=None, *, durable=True):
        if self.fail_set:
            raise ConnectionError("redis down")
        return await super().set(key, value, expire)

    async def zcount(self, key, lo, hi):
        return self.zcounts.pop(0)

    async def count_keys(self, pattern, ttl_seconds=None):
        return self.key_counts.pop(0)

    async def mget(self, keys):
        if self.fail_mget:
            raise ConnectionError("mget")
        return await super().mget(keys)


def _zone(start, end):
    return SimpleNamespace(dhcp_range_start=start, dhcp_range_end=end)


class FakeBinding:
    def __init__(self, warning=False, fail=False):
        self.warning = warning
        self.fail = fail

    async def get_pool_utilization(self):
        if self.fail:
            raise RuntimeError("binding store down")
        return {"warning": self.warning, "used": 1}


@pytest.fixture
def env(monkeypatch):
    db = HealthDb()
    monkeypatch.setattr(hl, "db", db)
    zm = SimpleNamespace(
        zones={
            "trusted": _zone("10.0.1.100", "10.0.1.109"),
            "guest": _zone("10.0.2.100", "10.0.2.199"),
            "iot": _zone(None, None),
            "weird": _zone("bogus", "10.0.4.1"),
        }
    )
    monkeypatch.setattr(hl, "zone_manager", zm)

    class DevMgr:
        stats = {"total": 1}

        async def get_device_stats(self):
            if isinstance(self.stats, Exception):
                raise self.stats
            return self.stats

    devmgr = DevMgr()
    monkeypatch.setattr(hl, "device_manager", devmgr)
    monkeypatch.setattr(hl, "policy_manager", object())
    monkeypatch.setattr(hl, "webauthn_manager", object())
    binding_mod = module("api.certificates.network.ip_binding")
    binding = FakeBinding()
    monkeypatch.setattr(binding_mod, "cert_ip_binding_manager", binding)
    cache = patch_cache(monkeypatch)
    patch_audit(monkeypatch)
    return SimpleNamespace(
        db=db, zm=zm, devmgr=devmgr, binding=binding, cache=cache, mp=monkeypatch
    )


def _request(start_time=None):
    state = SimpleNamespace()
    if start_time is not None:
        state.start_time = start_time
    return SimpleNamespace(app=SimpleNamespace(state=state))


def test_calculate_uptime_formats():
    now = time.time()
    assert hl._calculate_uptime(now - 5).endswith("s")
    assert hl._calculate_uptime(now - 3 * 3600 - 65).startswith("3h 1m")
    assert hl._calculate_uptime(now - 2 * 86400 - 3600).startswith("2d 1h")
    assert hl._calculate_uptime("bad") == "unknown"


async def test_service_health_variants(env, monkeypatch):
    assert await hl._check_service_health("webauthn") == "healthy"
    assert await hl._check_service_health("device_manager") == "healthy"
    assert await hl._check_service_health("policy_manager") == "healthy"
    assert await hl._check_service_health("other") == "unknown"
    monkeypatch.setattr(hl, "webauthn_manager", None)
    monkeypatch.setattr(hl, "policy_manager", None)
    env.devmgr.stats = None
    assert await hl._check_service_health("webauthn") == "degraded"
    assert await hl._check_service_health("policy_manager") == "degraded"
    assert await hl._check_service_health("device_manager") == "degraded"
    env.devmgr.stats = RuntimeError("x")
    assert await hl._check_service_health("device_manager") == "degraded"


async def test_network_status_from_panels(env, monkeypatch):
    pwa = module("api.admin.pwa")

    async def stats_panel():
        return {
            "devices_by_zone": {"trusted": 3},
            "total_devices": 3,
            "active_sessions": 1,
        }

    async def panel(name):
        assert name == "router_status"
        return "online"

    monkeypatch.setattr(pwa, "get_device_stats_panel", stats_panel)
    monkeypatch.setattr(pwa, "get_panel_or_placeholder", panel)

    async def list_zones():
        return [
            SimpleNamespace(zone_id="trusted", zone_name="Home"),
            SimpleNamespace(zone_id="guest", zone_name=None),
        ]

    env.zm.list_zones = list_zones
    out = await hl.get_network_status(current_user=admin_user())
    assert out["router_status"] == "online"
    assert out["zones"]["trusted"] == {
        "name": "Home",
        "device_count": 3,
        "status": "active",
    }
    assert out["zones"]["guest"]["name"] == "Guest"
    assert out["zones"]["guest"]["status"] == "inactive"


async def test_system_health_healthy_from_index(env):
    env.db.zcounts = [2, 3]
    out = await hl.get_system_health(
        request=_request(time.time() - 10), current_user=admin_user()
    )
    assert out["recent_activity"] == 5
    assert out["database"] == "healthy"
    assert out["status"] == "healthy"
    assert out["dhcp_pool"] == {"warning": False, "used": 1}
    assert out["zone_pool_warnings"] is None


async def test_system_health_zone_pool_warning_and_key_scan(env):
    await env.db.set(zone_count_key("trusted"), "9")
    await env.db.set(zone_count_key("guest"), "not-a-number")
    out = await hl.get_system_health(request=_request(), current_user=admin_user())
    assert out["recent_activity"] == 3
    assert out["status"] == "degraded"
    assert out["zone_pool_warnings"] == ["trusted: 90% (9/10)"]


async def test_system_health_pool_warning_and_db_failure(env):
    env.binding.warning = True
    env.db.fail_mget = True
    out = await hl.get_system_health(request=_request(), current_user=admin_user())
    assert out["status"] == "degraded"

    env.db.fail_set = True
    env.db.zcounts = [0, 0]
    env.db.key_counts = [0, 0]
    out = await hl.get_system_health(request=_request(), current_user=admin_user())
    assert (out["database"], out["status"]) == ("unhealthy", "unhealthy")


async def test_system_health_requires_probe_readback(env, monkeypatch):
    async def no_readback(_key):
        return None

    monkeypatch.setattr(env.db, "get", no_readback)
    out = await hl.get_system_health(request=_request(), current_user=admin_user())
    assert out["status"] == out["database"] == "unhealthy"
    assert not any(key.startswith("health_check:") for key in env.db.store)


async def test_system_health_binding_failure(env):
    env.binding.fail = True
    out = await hl.get_system_health(request=_request(), current_user=admin_user())
    assert out["dhcp_pool"] is None
    assert out["zone_pool_warnings"] is None


async def test_pool_utilization(env):
    await env.db.set(zone_count_key("trusted"), "10")
    await env.db.set(zone_count_key("guest"), "oops")
    out = await hl.get_pool_utilization(current_user=admin_user())
    trusted = out["zone_pools"]["trusted"]
    assert (trusted["pool_size"], trusted["utilization_percent"]) == (10, 100.0)
    assert trusted["critical"] is True
    assert out["zone_pools"]["guest"]["active_assignments"] == 0
    assert out["zone_pools"]["iot"]["pool_size"] == 0
    assert out["zone_pools"]["weird"]["pool_size"] == 0
    assert env.cache.keys == ["cache:admin:health:pool_utilization"]
    env.db.fail_mget = True
    out = await hl.get_pool_utilization(current_user=admin_user())
    assert out["zone_pools"]["trusted"]["active_assignments"] == 0


class FakeChecker:
    def __init__(self, ok=True):
        self.ok = ok
        self.saved = None

    async def get_health_check_settings(self):
        return {"bridges": ["br-lan"]}

    async def save_health_check_settings(self, bridges):
        self.saved = bridges
        return self.ok


async def test_health_check_settings(env, monkeypatch):
    checker = FakeChecker()
    monkeypatch.setattr(hl, "dashboard_health_checker", checker)
    assert await hl.get_health_check_settings(current_user=admin_user()) == {
        "bridges": ["br-lan"]
    }
    good = hl.ALL_BRIDGES[0]
    out = await hl.save_health_check_settings(
        request={"bridges": [good, "evil0"]}, current_user=admin_user(), _csrf=True
    )
    assert out["bridges"] == [good]
    assert checker.saved == [good]
    with pytest.raises(HTTPException) as exc:
        await hl.save_health_check_settings(
            request={"bridges": "br-lan"}, current_user=admin_user(), _csrf=True
        )
    assert exc.value.status_code == 422
    checker.ok = False
    with pytest.raises(HTTPException) as exc:
        await hl.save_health_check_settings(
            request={"bridges": []}, current_user=admin_user(), _csrf=True
        )
    assert exc.value.status_code == 500
