from __future__ import annotations

import time
from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import admin_user, module, patch_audit
from fastapi import HTTPException

import api.admin.routes.traffic_destinations as td
from api.core.database_keys import DatabaseKeys
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus


class FakeAggregator:
    def __init__(self):
        self.calls = []
        self.fail = False

    async def get_cached(self, device_id, limit, direction, hours, classes):
        self.calls.append((device_id, limit, direction, hours, tuple(classes)))
        if self.fail:
            raise RuntimeError("redis down")
        return {
            "device_id": device_id or "all",
            "items": [{"ip": "1.1.1.1"}],
            "count": 1,
            "summary": {"top_talker": {"device_id": "aa:bb:cc:dd:ee:ff"}},
            "top_talkers": [
                {"device_id": "aa:bb:cc:dd:ee:01"},
                {"device_id": None},
                "x",
            ],
        }

    async def aggregate_flows_for_device(
        self, device_id, since_ts, until_ts, limit, direction
    ):
        self.calls.append(("flows", device_id, since_ts, until_ts, limit))
        if self.fail:
            raise RuntimeError("down")
        return {"device_id": device_id, "count": 2, "items": []}


@pytest.fixture
def env(monkeypatch):
    mon = SimpleNamespace(
        TRAFFIC_ACCT_MODE="per-device",
        TRAFFIC_ACCT_TOP_N=20,
        TRAFFIC_ACCT_VIEW_RATE_PER_MIN=60,
        flow_enabled=True,
    )
    monkeypatch.setattr(td, "get_config", lambda: SimpleNamespace(monitoring=mon))
    config_mod = module("api.core.config")
    monkeypatch.setattr(config_mod, "IS_DEVELOPMENT", False)
    statuses: list = []

    async def check(identifier, max_requests, window_seconds):
        return statuses.pop(0) if statuses else (RateLimitStatus.ALLOWED, {})

    monkeypatch.setattr(td.redis_rate_limiter, "check_rate_limit", check)
    agg = FakeAggregator()
    monkeypatch.setattr(
        module("api.network.traffic_accounting.aggregator"),
        "traffic_destinations_aggregator",
        agg,
    )

    async def resolve(device_id):
        if device_id.endswith("01"):
            return None
        return SimpleNamespace(to_public_dict=lambda: {"name": "Laptop"})

    monkeypatch.setattr(
        module("api.devices.identity"), "resolve_identity_for_device_id", resolve
    )
    warn = {"value": True}

    async def no_acct():
        return warn["value"]

    monkeypatch.setattr(
        module("api.network.traffic_accounting.collector"),
        "no_byte_accounting_reported",
        no_acct,
    )
    audit = patch_audit(monkeypatch, td)
    return SimpleNamespace(
        mon=mon,
        statuses=statuses,
        agg=agg,
        warn=warn,
        audit=audit,
        u=admin_user(),
        mp=monkeypatch,
    )


def _list(env, **kw):
    args = {
        "device_mac": None,
        "direction": "both",
        "limit": 100,
        "hours": None,
        "types": None,
        "source": "devices",
    }
    args.update(kw)
    return td.list_traffic_destinations(current_user=env.u, **args)


async def test_all_devices_view(env):
    out = await _list(env, types="internet")
    assert env.agg.calls[0] == (None, 20, "both", None, ("internet",))
    assert (out["enabled"], out["mode"], out["source"]) == (
        True,
        "per-device",
        "devices",
    )
    assert out["summary"]["top_talker"]["identity"] == {"name": "Laptop"}
    assert "identity" not in out["top_talkers"][0]
    assert out["conntrack_acct_warning"] is True
    ev = env.audit.events("log_security_event")[0]
    assert ev["event_type"] == "security.traffic_destinations_viewed"
    assert ev["details"]["limit"] == 20


async def test_resolves_repeated_talkers_once_without_modifying_cached_data(env):
    device_id = "aa:bb:cc:dd:ee:ff"
    cached = {
        "summary": {"top_talker": {"device_id": device_id}},
        "top_talkers": [{"device_id": device_id}],
    }

    async def get_cached(*args, **kwargs):
        return cached

    calls = []

    async def resolve(identifier):
        calls.append(identifier)
        return SimpleNamespace(to_public_dict=lambda: {"name": "Laptop"})

    env.mp.setattr(env.agg, "get_cached", get_cached)
    env.mp.setattr(
        module("api.devices.identity"), "resolve_identity_for_device_id", resolve
    )

    result = await _list(env)

    assert calls == [device_id]
    assert result["summary"]["top_talker"]["identity"] == {"name": "Laptop"}
    assert result["top_talkers"][0]["identity"] == {"name": "Laptop"}
    assert cached == {
        "summary": {"top_talker": {"device_id": device_id}},
        "top_talkers": [{"device_id": device_id}],
    }


async def test_single_device_router_and_aggregate(env):
    out = await _list(env, device_mac="AA-BB-CC-DD-EE-FF")
    assert env.agg.calls[-1][0] == "aa:bb:cc:dd:ee:ff"
    assert out["source"] == "device"
    with pytest.raises(HTTPException) as exc:
        await _list(env, device_mac="not-a-mac")
    assert exc.value.status_code == 422
    out = await _list(env, source="router")
    assert env.agg.calls[-1][0] == DatabaseKeys.TRAFFIC_ROUTER_DEVICE_ID
    assert out["source"] == "router"
    env.mon.TRAFFIC_ACCT_MODE = "aggregate"
    out = await _list(env, device_mac="aa:bb:cc:dd:ee:ff")
    assert env.agg.calls[-1][0] == DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID
    assert out["source"] == "devices"


async def test_disabled_and_failures(env):
    env.mon.TRAFFIC_ACCT_MODE = "off"
    env.agg.fail = True
    out = await _list(env)
    assert (out["enabled"], out["count"], out["conntrack_acct_warning"]) == (
        False,
        0,
        False,
    )
    env.statuses.append((RateLimitStatus.LIMITED, {"reset_at": time.time() + 8}))
    with pytest.raises(HTTPException) as exc:
        await _list(env)
    assert exc.value.status_code == 429


async def test_dev_seed_reports_enabled(env):
    env.mon.TRAFFIC_ACCT_MODE = "off"
    env.mp.setattr(module("api.core.config"), "IS_DEVELOPMENT", True)
    env.mp.setattr(module("api.dev.seed"), "_seed_is_enabled", lambda: True)
    out = await _list(env)
    assert (out["enabled"], out["mode"]) == (True, "per-device")


async def test_audit_and_label_failures_are_tolerated(env, monkeypatch):
    class BrokenAudit:
        async def log_security_event(self, **kwargs):
            raise RuntimeError("audit down")

    monkeypatch.setattr(td, "audit_logger", BrokenAudit())

    async def broken(device_id):
        raise RuntimeError("identity down")

    monkeypatch.setattr(
        module("api.devices.identity"), "resolve_identity_for_device_id", broken
    )

    async def broken_flag():
        raise RuntimeError("redis")

    monkeypatch.setattr(
        module("api.network.traffic_accounting.collector"),
        "no_byte_accounting_reported",
        broken_flag,
    )
    out = await _list(env)
    assert out["count"] == 1 and out["conntrack_acct_warning"] is False
    flows = await td.list_traffic_flows(
        current_user=env.u,
        device_mac="aa:bb:cc:dd:ee:ff",
        since_ts=1,
        until_ts=2,
        direction="both",
        limit=5,
    )
    assert flows["count"] == 2


async def test_flows(env):
    out = await td.list_traffic_flows(
        current_user=env.u,
        device_mac="aa:bb:cc:dd:ee:ff",
        since_ts=10,
        until_ts=12,
        direction="upload",
        limit=100,
    )
    assert out["count"] == 2
    assert env.agg.calls[-1] == ("flows", "aa:bb:cc:dd:ee:ff", 10, 12, 20)
    assert (
        env.audit.events("log_security_event")[-1]["details"]["forensic_mode"] is True
    )
    for kwargs, code in (
        ({"since_ts": 5, "until_ts": 4}, 422),
        ({"device_mac": "zz"}, 422),
    ):
        args = {
            "device_mac": "aa:bb:cc:dd:ee:ff",
            "since_ts": 1,
            "until_ts": 2,
            "direction": "both",
            "limit": 5,
        }
        args.update(kwargs)
        with pytest.raises(HTTPException) as exc:
            await td.list_traffic_flows(current_user=env.u, **args)
        assert exc.value.status_code == code
    env.agg.fail = True
    with pytest.raises(HTTPException) as exc:
        await td.list_traffic_flows(
            current_user=env.u,
            device_mac="aa:bb:cc:dd:ee:ff",
            since_ts=1,
            until_ts=2,
            direction="both",
            limit=5,
        )
    assert exc.value.status_code == 422
    env.mon.flow_enabled = False
    with pytest.raises(HTTPException) as exc:
        await td.list_traffic_flows(
            current_user=env.u,
            device_mac="aa:bb:cc:dd:ee:ff",
            since_ts=1,
            until_ts=2,
            direction="both",
            limit=5,
        )
    assert exc.value.status_code == 404


class ScanClient:
    def __init__(self, keys, fail=False):
        self.keys = keys
        self.unlinked = []
        self.fail = fail

    async def scan_iter(self, match, count):
        prefix = match.rstrip("*")
        for key in self.keys:
            if key.startswith(prefix):
                if self.fail:
                    raise ConnectionError("scan broke")
                yield key.encode()

    async def unlink(self, *keys):
        self.unlinked.extend(keys)
        return len(keys)


async def test_wipe_flows(env, monkeypatch):
    with pytest.raises(HTTPException) as exc:
        await td.wipe_traffic_flows(current_user=env.u, confirm=False)
    assert exc.value.status_code == 422

    keys = [f"{DatabaseKeys.TRAFFIC_FLOW_PREFIX}{i}" for i in range(501)]
    keys.append(f"{DatabaseKeys.TRAFFIC_FLOW_INDEX_PREFIX}x")
    client = ScanClient(keys)

    async def attempt():
        return True

    fake_db = SimpleNamespace(
        redis_backend=SimpleNamespace(client=client), _should_attempt_redis=attempt
    )
    monkeypatch.setattr(module("api.core.database"), "db", fake_db)
    out = await td.wipe_traffic_flows(current_user=env.u, confirm=True)
    assert out["deleted"] >= 502 and out["scanned"] >= 502
    assert env.audit.event_types() == ["privacy.forensic_active_wipe"]

    fake_db.redis_backend.client = ScanClient(keys, fail=True)
    with pytest.raises(HTTPException) as exc:
        await td.wipe_traffic_flows(current_user=env.u, confirm=True)
    assert exc.value.status_code == 503

    fake_db.redis_backend.client = None
    with pytest.raises(HTTPException) as exc:
        await td.wipe_traffic_flows(current_user=env.u, confirm=True)
    assert exc.value.status_code == 503
    assert env.audit.event_types() == ["privacy.forensic_active_wipe"]
