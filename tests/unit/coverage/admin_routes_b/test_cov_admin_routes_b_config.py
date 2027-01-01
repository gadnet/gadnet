from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_admin_routes_b_helpers import admin_user, module, patch_audit, patch_cache
from fastapi import BackgroundTasks, HTTPException

import api.admin.routes._common as common
import api.admin.routes.config as cfg
from api.admin.models.requests import ConfigUpdateRequest


class FakeStore:
    def __init__(self, ok: bool = True, fail: bool = False) -> None:
        self.ok = ok
        self.fail = fail
        self.calls: list[tuple] = []

    def _maybe_fail(self):
        if self.fail:
            raise RuntimeError("store down")

    async def get_zone_color(self, zone_id):
        return "#112233"

    async def get_ui_options(self):
        self._maybe_fail()
        return {
            "device_types": ["phone"],
            "timezones": ["UTC"],
            "holiday_calendars": [],
            "session_modes": [],
            "timeout_options": [],
            "unauthorized_actions": [],
            "qos_priorities": [],
            "device_tags": [{"value": "kids", "label": "Family", "color": "#119da4"}],
            "zone_labels": {"trusted": "Home"},
            "updated_at": "now",
        }

    async def get_defaults(self):
        self._maybe_fail()
        return {"timezone": "UTC"}

    async def reset_to_defaults(self):
        self._maybe_fail()
        return self.ok

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)

        async def _call(*args):
            self.calls.append((name, args))
            self._maybe_fail()
            return self.ok

        return _call

    async def get_device_tags(self):
        self._maybe_fail()
        return [{"value": "kids"}]

    async def get_wifi_security_modes(self):
        self._maybe_fail()
        return [{"value": "wpa3"}]

    def get_wifi_channels(self, cc):
        self._maybe_fail()
        return {"2ghz": [1, 6], "5ghz": [36]}

    def get_supported_countries(self):
        self._maybe_fail()
        return ["PL"]

    async def get_zone_labels(self):
        self._maybe_fail()
        return {"trusted": "Home"}

    async def get(self, key):
        self._maybe_fail()
        return None if not self.ok else "value"

    async def set(self, key, value):
        self.calls.append(("set", (key, value)))
        self._maybe_fail()
        return self.ok


@pytest.fixture
def env(monkeypatch):
    audit = patch_audit(monkeypatch)
    cache = patch_cache(monkeypatch)

    def install(store):
        monkeypatch.setattr(cfg, "get_config_store", lambda: store)
        return store

    return SimpleNamespace(audit=audit, cache=cache, install=install)


async def test_ui_options_returns_zones_and_store_options(env, monkeypatch):
    env.install(FakeStore())
    zone = SimpleNamespace(
        zone_id="trusted",
        zone_name="Trusted",
        vlan_id=10,
        subnet="10.0.0.0/24",
        internet_access=True,
    )
    monkeypatch.setattr(
        cfg.zone_manager, "list_zones", AsyncMock(return_value=[zone]), raising=False
    )
    out = await cfg.get_ui_options(current_user=admin_user())
    assert out["zones"][0] == {
        "value": "trusted",
        "label": "Trusted",
        "color": "#112233",
        "vlan_id": 10,
        "subnet": "10.0.0.0/24",
        "internet_access": True,
    }
    assert out["device_types"] == ["phone"]
    assert "Europe/Warsaw" in out["all_timezones"]
    assert env.cache.keys == ["cache:admin:config:ui_options:v2"]
    serialized = cfg.UIOptionsResponse(
        device_tags=out["device_tags"], zone_labels=out["zone_labels"]
    ).model_dump()
    assert serialized["device_tags"][0]["label"] == "Family"
    assert serialized["zone_labels"] == {"trusted": "Home"}


async def test_ui_options_failure_is_500(env, monkeypatch):
    env.install(FakeStore(fail=True))
    monkeypatch.setattr(
        cfg.zone_manager, "list_zones", AsyncMock(return_value=[]), raising=False
    )
    with pytest.raises(HTTPException) as exc:
        await cfg.get_ui_options(current_user=admin_user())
    assert exc.value.status_code == 500


async def test_defaults_and_failure(env):
    env.install(FakeStore())
    assert await cfg.get_config_defaults(current_user=admin_user()) == {
        "timezone": "UTC"
    }
    env.install(FakeStore(fail=True))
    with pytest.raises(HTTPException) as exc:
        await cfg.get_config_defaults(current_user=admin_user())
    assert exc.value.status_code == 500


async def test_prewarm_schedules_task(monkeypatch):
    import api.admin.dashboard_prewarm as dp

    seen = []

    async def fake_prewarm(username):
        seen.append(username)

    monkeypatch.setattr(dp, "prewarm_on_login", fake_prewarm)
    out = await cfg.trigger_admin_prewarm(current_user=admin_user("alice"))
    await asyncio.sleep(0)
    assert out["success"] is True
    assert seen == ["alice"]


async def test_reset_defaults_success_audits_critical(env):
    env.install(FakeStore())
    out = await cfg.reset_config_to_defaults(current_user=admin_user())
    assert out["success"] is True
    ev = env.audit.events("log_security_event")[0]
    assert ev["event_type"] == "config_reset_defaults"
    assert ev["severity"] == "critical"


@pytest.mark.parametrize("ok,fail", [(False, False), (True, True)])
async def test_reset_defaults_failures(env, ok, fail):
    env.install(FakeStore(ok=ok, fail=fail))
    with pytest.raises(HTTPException) as exc:
        await cfg.reset_config_to_defaults(current_user=admin_user())
    assert exc.value.status_code == 500


CRUD_CASES = [
    (cfg.add_device_type, {"value": "tv", "label": "TV", "icon": "tv"}, 409),
    (cfg.remove_device_type, {"value": "tv"}, 404),
    (cfg.update_zone_color, {"zone_id": "trusted", "color": "#000000"}, 422),
    (cfg.add_device_tag, {"value": "kids", "label": "Kids", "color": "#000000"}, 409),
    (cfg.remove_device_tag, {"value": "kids"}, 404),
    (cfg.add_wifi_security_mode, {"value": "wpa3", "label": "WPA3"}, 409),
    (cfg.remove_wifi_security_mode, {"value": "wpa3"}, 404),
    (cfg.update_zone_label, {"zone_id": "trusted", "label": "Home"}, 422),
]


@pytest.mark.parametrize("func,kwargs,fail_status", CRUD_CASES)
async def test_crud_success_emits_audit(env, func, kwargs, fail_status):
    store = env.install(FakeStore())
    out = await func(current_user=admin_user(), **kwargs)
    assert out["success"] is True
    assert store.calls, "store mutator was not called"
    ev = env.audit.events("log_security_event")[-1]
    assert ev["username"] == "admin"
    assert ev["event_type"].startswith("config_")


@pytest.mark.parametrize("func,kwargs,fail_status", CRUD_CASES)
async def test_crud_store_refusal_status(env, func, kwargs, fail_status):
    env.install(FakeStore(ok=False))
    with pytest.raises(HTTPException) as exc:
        await func(current_user=admin_user(), **kwargs)
    assert exc.value.status_code == fail_status


@pytest.mark.parametrize("func,kwargs,fail_status", CRUD_CASES)
async def test_crud_store_exception_is_500(env, func, kwargs, fail_status):
    env.install(FakeStore(fail=True))
    with pytest.raises(HTTPException) as exc:
        await func(current_user=admin_user(), **kwargs)
    assert exc.value.status_code == 500


async def test_reads_success(env):
    env.install(FakeStore())
    u = admin_user()
    assert (await cfg.get_device_tags(current_user=u))["tags"] == [{"value": "kids"}]
    modes = await cfg.get_wifi_security_modes(current_user=u)
    assert modes["security_modes"][0]["value"] == "wpa3"
    ch = await cfg.get_wifi_channels("pl", current_user=u)
    assert ch == {"country_code": "PL", "channels_2ghz": [1, 6], "channels_5ghz": [36]}
    assert (await cfg.get_supported_countries(current_user=u))["countries"] == ["PL"]
    assert (await cfg.get_zone_labels(current_user=u))["labels"] == {"trusted": "Home"}


@pytest.mark.parametrize(
    "call",
    [
        lambda u: cfg.get_device_tags(current_user=u),
        lambda u: cfg.get_wifi_security_modes(current_user=u),
        lambda u: cfg.get_wifi_channels("pl", current_user=u),
        lambda u: cfg.get_supported_countries(current_user=u),
        lambda u: cfg.get_zone_labels(current_user=u),
    ],
)
async def test_reads_failure(env, call):
    env.install(FakeStore(fail=True))
    with pytest.raises(HTTPException) as exc:
        await call(admin_user())
    assert exc.value.status_code == 500


async def test_get_config_value_paths(env):
    env.install(FakeStore())
    u = admin_user()
    out = await cfg.get_config_value("ui:device_types", current_user=u)
    assert out == {"key": "ui:device_types", "value": "value"}
    for bad in ("../etc", "a/b", "a\\b"):
        with pytest.raises(HTTPException) as exc:
            await cfg.get_config_value(bad, current_user=u)
        assert exc.value.status_code == 422
    with pytest.raises(HTTPException) as exc:
        await cfg.get_config_value("nope:key", current_user=u)
    assert exc.value.status_code == 422
    env.install(FakeStore(ok=False))
    with pytest.raises(HTTPException) as exc:
        await cfg.get_config_value("ui:device_types", current_user=u)
    assert exc.value.status_code == 404
    env.install(FakeStore(fail=True))
    with pytest.raises(HTTPException) as exc:
        await cfg.get_config_value("ui:device_types", current_user=u)
    assert exc.value.status_code == 500


async def test_update_config_value_paths(env):
    store = env.install(FakeStore())
    u = admin_user()
    req = ConfigUpdateRequest(value="x")
    out = await cfg.update_config_value(
        config_key="ui:device_types", request=req, current_user=u
    )
    assert out["data"] == {"key": "ui:device_types"}
    assert ("set", ("ui:device_types", "x")) in store.calls

    with pytest.raises(HTTPException) as exc:
        await cfg.update_config_value(config_key="a/b", request=req, current_user=u)
    assert exc.value.status_code == 422
    with pytest.raises(HTTPException) as exc:
        await cfg.update_config_value(
            config_key="security:jwt_secret", request=req, current_user=u
        )
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException) as exc:
        await cfg.update_config_value(config_key="zz:zz", request=req, current_user=u)
    assert exc.value.status_code == 422
    env.install(FakeStore(ok=False))
    with pytest.raises(HTTPException) as exc:
        await cfg.update_config_value(
            config_key="ui:device_types", request=req, current_user=u
        )
    assert exc.value.status_code == 500
    env.install(FakeStore(fail=True))
    with pytest.raises(HTTPException) as exc:
        await cfg.update_config_value(
            config_key="ui:device_types", request=req, current_user=u
        )
    assert exc.value.status_code == 500


def test_resolve_severity_floor_and_default():
    assert common._resolve_severity("passkey", "get") == "high"
    assert common._resolve_severity("zone", "delete") == "high"
    assert common._resolve_severity("zone", "weird") == "medium"
    assert common._resolve_severity("CA-backup", "create") == "high"


def test_standard_response_shape():
    assert common.standard_response() == {"success": True, "message": "Success"}
    assert common.standard_response(data=[1], message="ok", count=1) == {
        "success": True,
        "message": "ok",
        "data": [1],
        "count": 1,
    }


async def test_invalidate_cache_dependency_schedules_only_for_writes(env):
    bg = BackgroundTasks()
    await common.invalidate_dns_filter_cache_on_write(SimpleNamespace(method="GET"), bg)
    assert bg.tasks == []
    await common.invalidate_dns_filter_cache_on_write(
        SimpleNamespace(method="POST"), bg
    )
    assert len(bg.tasks) == 1
    await bg()
    assert env.cache.invalidated == [[common.DNS_FILTER_CACHE_TAG]]


async def test_invalidate_cache_failure_is_swallowed(monkeypatch):
    broken = MagicMock()
    broken.invalidate_by_tags = AsyncMock(side_effect=RuntimeError("boom"))
    monkeypatch.setattr(module("api.cache.advanced_cache"), "advanced_cache", broken)
    bg = BackgroundTasks()
    await common.invalidate_dns_filter_cache_on_write(
        SimpleNamespace(method="DELETE"), bg
    )
    await bg()
    broken.invalidate_by_tags.assert_awaited_once_with([common.DNS_FILTER_CACHE_TAG])


async def test_crud_endpoint_audit_failure_and_target_id(monkeypatch):
    broken = MagicMock()
    broken.log_security_event = AsyncMock(side_effect=RuntimeError("down"))
    monkeypatch.setattr(
        module("api.infrastructure.logging.audit_logger"), "audit_logger", broken
    )

    @common.crud_endpoint("zone", "delete")
    async def handler(zone_id, current_user=None):
        return {"deleted": zone_id}

    assert await handler(zone_id="z1", current_user=None) == {"deleted": "z1"}
    kwargs = broken.log_security_event.await_args.kwargs
    assert kwargs["username"] == "system"
    assert kwargs["details"]["target_id"] == "z1"


async def test_crud_endpoint_wraps_unexpected_errors():
    @common.crud_endpoint("zone", "update", audit_log=False)
    async def handler():
        raise ValueError("bad")

    with pytest.raises(HTTPException) as exc:
        await handler()
    assert exc.value.status_code == 500
