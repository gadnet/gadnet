from __future__ import annotations

from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import admin_user, module, patch_audit
from fastapi import HTTPException

import api.admin.routes.sni_mode as sm


class Sec(SimpleNamespace):
    pass


async def test_stale_sni_editor_conflicts_without_runtime_change(env, monkeypatch):
    from api.core.config import SystemConfigConflictError

    def conflict(*args, **kwargs):
        assert kwargs["expected_values"] == {"SNI_MODE": "hide"}
        raise SystemConfigConflictError(["SNI_MODE"])

    monkeypatch.setattr(sm, "_set_system_values", conflict)
    with pytest.raises(HTTPException) as exc:
        await sm.update_sni_mode(
            sm.SniModeUpdateRequest(mode="monitor", expected_mode="hide"),
            current_user=env.u,
        )
    assert exc.value.status_code == 409
    assert env.sec.SNI_MODE == "off"
    assert not env.written
    assert not env.published


@pytest.fixture
def env(monkeypatch):
    sec = Sec(
        SNI_MODE="off",
        SNI_MONITOR_RETENTION_HOURS=24,
        SNI_MONITOR_THROTTLE_PER_HOUR=100,
        SNI_HIDE_VERIFY_INTERVAL_HOURS=6,
        SNI_HIDE_VERIFY_PROBE_HOSTNAME="crypto.cloudflare.com",
    )
    monkeypatch.setattr(sm, "get_config", lambda: SimpleNamespace(security=sec))
    written = {}
    fail = {"set": False}

    def set_value(k, v):
        if fail["set"]:
            raise OSError("ro")
        written[k] = v

    monkeypatch.setattr(sm, "_set_system_value", set_value)
    published = []

    async def publish(channel, value):
        published.append((channel, value))

    async def attempt():
        return True

    monkeypatch.setattr(
        sm,
        "db",
        SimpleNamespace(
            redis_backend=SimpleNamespace(client=SimpleNamespace(publish=publish)),
            _should_attempt_redis=attempt,
        ),
    )
    audit = patch_audit(monkeypatch, sm)
    observer = SimpleNamespace()

    async def count():
        return 42

    async def recent(limit):
        return [
            {"ts": "t", "src_ip": "10.0.0.2", "dst_ip": "1.1.1.1", "sni": "example.com"}
        ][:limit]

    observer.count_last_24h = count
    observer.list_recent = recent
    monkeypatch.setattr(
        module("api.network.tls_fingerprint.sni_observer"), "sni_observer", observer
    )

    async def last_check():
        return {"status": "ok"}

    monkeypatch.setattr(
        module("api.network.dns_filter.echconfig_verifier"),
        "get_last_check",
        last_check,
    )
    return SimpleNamespace(
        sec=sec,
        written=written,
        fail=fail,
        published=published,
        audit=audit,
        observer=observer,
        u=admin_user(),
    )


async def test_status_per_mode(env):
    out = await sm.get_sni_mode_status(current_user=env.u)
    assert (
        out["mode"],
        out["last_verification"],
        out["observations_count_recent"],
    ) == ("off", None, 0)
    env.sec.SNI_MODE = "hide"
    assert (await sm.get_sni_mode_status(current_user=env.u))["last_verification"] == {
        "status": "ok"
    }
    env.sec.SNI_MODE = "monitor"
    assert (await sm.get_sni_mode_status(current_user=env.u))[
        "observations_count_recent"
    ] == 42


async def test_status_tolerates_backend_errors(env, monkeypatch):
    async def boom(*a, **k):
        raise RuntimeError("down")

    env.observer.count_last_24h = boom
    monkeypatch.setattr(
        module("api.network.dns_filter.echconfig_verifier"), "get_last_check", boom
    )
    env.sec.SNI_MODE = "monitor"
    assert (await sm.get_sni_mode_status(current_user=env.u))[
        "observations_count_recent"
    ] == 0
    env.sec.SNI_MODE = "hide"
    assert (await sm.get_sni_mode_status(current_user=env.u))[
        "last_verification"
    ] is None


async def test_observations(env, monkeypatch):
    with pytest.raises(HTTPException) as exc:
        await sm.get_sni_observations(current_user=env.u, limit=10)
    assert exc.value.status_code == 422
    env.sec.SNI_MODE = "monitor"
    out = await sm.get_sni_observations(current_user=env.u, limit=1000)
    assert out["count"] == 1
    ev = env.audit.events("log_security_event")[0]
    assert ev["details"] == {"limit": 200, "count_returned": 1}

    async def boom(limit):
        raise RuntimeError("redis")

    env.observer.list_recent = boom

    class BrokenAudit:
        async def log_security_event(self, **kw):
            raise RuntimeError("audit")

    monkeypatch.setattr(sm, "audit_logger", BrokenAudit())
    out = await sm.get_sni_observations(current_user=env.u, limit=0)
    assert out["count"] == 0


async def test_update_mode(env):
    out = await sm.update_sni_mode(
        sm.SniModeUpdateRequest(mode="off"), current_user=env.u
    )
    assert out == {"mode": "off", "previous_mode": "off"}
    assert env.written == {}
    out = await sm.update_sni_mode(
        sm.SniModeUpdateRequest(mode="monitor"), current_user=env.u
    )
    assert out == {"mode": "monitor", "previous_mode": "off"}
    assert env.written == {"SNI_MODE": "monitor"}
    assert env.sec.SNI_MODE == "monitor"
    assert env.published == [("sni:mode_changed", "monitor")]
    assert env.audit.events("log_security_event")[0]["details"]["after"] == "monitor"
    env.fail["set"] = True
    with pytest.raises(HTTPException) as exc:
        await sm.update_sni_mode(
            sm.SniModeUpdateRequest(mode="hide"), current_user=env.u
        )
    assert exc.value.status_code == 500


async def test_update_mode_degraded_paths(env, monkeypatch):
    class FrozenSec:
        SNI_MODE = "off"

        def __setattr__(self, name, value):
            raise TypeError("frozen")

    monkeypatch.setattr(sm, "get_config", lambda: SimpleNamespace(security=FrozenSec()))

    async def publish(channel, value):
        raise ConnectionError("redis")

    sm.db.redis_backend.client.publish = publish

    class BrokenAudit:
        async def log_security_event(self, **kw):
            raise RuntimeError("audit")

    monkeypatch.setattr(sm, "audit_logger", BrokenAudit())
    out = await sm.update_sni_mode(
        sm.SniModeUpdateRequest(mode="hide"), current_user=env.u
    )
    assert out == {"mode": "hide", "previous_mode": "off"}
    assert env.written == {"SNI_MODE": "hide"}
