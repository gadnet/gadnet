from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_network_ui_helpers import fake_db, make_user  # noqa: F401
from pydantic import ValidationError

from api.core.exceptions import (
    HTTPAuthorizationError,
    HTTPConflictError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPValidationError,
)
from api.network.ui import access

STATIC = ["127.0.0.0/8", "192.168.1.0/24"]


@pytest.fixture
def env(monkeypatch, fake_db):  # noqa: F811
    monkeypatch.setattr(access, "_settings_cache", None)
    monkeypatch.setattr(access, "_cache_timestamp", None)
    cfg = SimpleNamespace(security=SimpleNamespace(ALLOWED_NETWORKS=list(STATIC)))
    monkeypatch.setattr(access, "get_config", lambda: cfg)
    audit = AsyncMock()
    monkeypatch.setattr(access, "audit_logger", audit)
    return SimpleNamespace(db=fake_db, cfg=cfg, audit=audit)


def _stored(env) -> dict:
    return env.db.store[access.NETWORK_ACCESS_KEY]


def _audit_events(env) -> list[str]:
    return [c.kwargs["event_type"] for c in env.audit.log_security_event.call_args_list]


class TestModels:
    def test_cidr_normalised_ipv4_and_ipv6(self):
        v4 = access.AllowedNetwork(cidr="10.1.2.3/8", created_by="a")
        v6 = access.AllowedNetwork(cidr="fd00::1/64", created_by="a")
        assert v4.cidr == "10.0.0.0/8"
        assert v6.cidr == "fd00::/64"

    def test_invalid_cidr_rejected(self):
        with pytest.raises(ValidationError, match="Invalid CIDR notation"):
            access.AllowedNetwork(cidr="not-a-net", created_by="a")


class TestSettingsLoading:
    async def test_defaults_seeded_from_static_config_and_saved(self, env):
        settings = await access.get_network_access_settings()
        assert [n.cidr for n in settings.allowed_networks] == STATIC
        assert all(n.is_system for n in settings.allowed_networks)
        assert settings.modified_by == "system"
        assert [n["cidr"] for n in _stored(env)["allowed_networks"]] == STATIC

    async def test_cache_hit_skips_redis(self, env):
        await access.get_network_access_settings()
        env.db.store[access.NETWORK_ACCESS_KEY] = {
            "allowed_networks": [],
            "use_static_config": False,
        }
        cached = await access.get_network_access_settings()
        assert len(cached.allowed_networks) == 2

    async def test_expired_cache_reloads_from_redis(self, env, monkeypatch):
        await access.get_network_access_settings()
        monkeypatch.setattr(
            access, "_cache_timestamp", datetime.now(UTC) - timedelta(seconds=120)
        )
        env.db.store[access.NETWORK_ACCESS_KEY] = {
            "allowed_networks": [],
            "use_static_config": False,
        }
        fresh = await access.get_network_access_settings()
        assert fresh.allowed_networks == []
        assert fresh.use_static_config is False

    async def test_redis_read_error_falls_back_to_defaults(self, env):
        env.db.fail.add("get")
        assert await access._get_settings_from_redis() is None

    async def test_save_failure_returns_false(self, env):
        env.db.fail.add("set")
        ok = await access._save_settings_to_redis(access.NetworkAccessSettings())
        assert ok is False

    async def test_invalidate_cache_clears_globals(self, env):
        await access.get_network_access_settings()
        assert access._settings_cache is not None
        access.invalidate_cache()
        assert access._settings_cache is None
        assert access._cache_timestamp is None


class TestCheckIpAllowed:
    async def test_invalid_ip(self, env):
        assert await access.check_ip_allowed("nope") == (False, None, None)

    async def test_dynamic_match_first(self, env):
        assert await access.check_ip_allowed("192.168.1.9") == (
            True,
            "192.168.1.0/24",
            "dynamic",
        )

    async def test_disabled_dynamic_falls_back_to_static(self, env):
        env.db.store[access.NETWORK_ACCESS_KEY] = {
            "allowed_networks": [
                {"cidr": "192.168.1.0/24", "enabled": False, "created_by": "a"}
            ],
            "use_static_config": True,
        }
        assert await access.check_ip_allowed("192.168.1.9") == (
            True,
            "192.168.1.0/24",
            "static",
        )

    async def test_static_invalid_entry_skipped_and_no_match(self, env):
        env.cfg.security.ALLOWED_NETWORKS = ["garbage", "10.0.0.0/8"]
        env.db.store[access.NETWORK_ACCESS_KEY] = {
            "allowed_networks": [],
            "use_static_config": True,
        }
        assert await access.check_ip_allowed("172.16.0.1") == (False, None, None)
        assert await access.check_ip_allowed("10.2.3.4") == (
            True,
            "10.0.0.0/8",
            "static",
        )

    async def test_static_ignored_when_disabled(self, env):
        env.db.store[access.NETWORK_ACCESS_KEY] = {
            "allowed_networks": [],
            "use_static_config": False,
        }
        assert await access.check_ip_allowed("192.168.1.9") == (False, None, None)

    async def test_bad_dynamic_cidr_skipped(self, env, monkeypatch):
        settings = access.NetworkAccessSettings(use_static_config=False)
        bogus = access.AllowedNetwork.model_construct(
            cidr="bogus", enabled=True, created_by="a", is_system=False
        )
        settings.allowed_networks = [bogus]
        monkeypatch.setattr(
            access, "get_network_access_settings", AsyncMock(return_value=settings)
        )
        assert await access.check_ip_allowed("10.0.0.1") == (False, None, None)


class TestRoutes:
    async def test_get_settings(self, env):
        settings = await access.get_settings(current_user=make_user())
        assert len(settings.allowed_networks) == 2

    async def test_update_settings_preserves_system_networks(self, env):
        user = make_user()
        req = access.UpdateSettingsRequest(
            use_static_config=False,
            allowed_networks=[
                access.AllowedNetwork(cidr="10.9.0.0/16", created_by="x"),
                access.AllowedNetwork(
                    cidr="10.8.0.0/16", created_by="x", is_system=True
                ),
            ],
        )
        out = await access.update_settings(req, current_user=user)
        assert out == {"success": True, "message": "Settings updated"}
        stored = _stored(env)
        assert stored["use_static_config"] is False
        assert [n["cidr"] for n in stored["allowed_networks"]] == STATIC + [
            "10.9.0.0/16"
        ]
        assert stored["modified_by"] == "admin1"
        assert _audit_events(env) == ["network_access_settings_updated"]

    async def test_update_settings_save_failure(self, env, monkeypatch):
        monkeypatch.setattr(
            access, "_save_settings_to_redis", AsyncMock(return_value=False)
        )
        with pytest.raises(HTTPInternalError):
            await access.update_settings(
                access.UpdateSettingsRequest(), current_user=make_user()
            )

    async def test_add_network_success(self, env):
        out = await access.add_network(
            access.AddNetworkRequest(cidr="10.20.30.40/24", description="lab"),
            current_user=make_user(),
        )
        assert out["network"]["cidr"] == "10.20.30.0/24"
        assert out["network"]["created_by"] == "admin1"
        assert "10.20.30.0/24" in [n["cidr"] for n in _stored(env)["allowed_networks"]]
        env.audit.log_security_event.assert_awaited_with(
            event_type="network_access_network_added",
            username="admin1",
            details={"cidr": "10.20.30.0/24", "enabled": True},
            severity="high",
        )

    async def test_add_network_invalid_cidr(self, env):
        with pytest.raises(HTTPValidationError):
            await access.add_network(
                access.AddNetworkRequest(cidr="300.1.1.1/8"), current_user=make_user()
            )

    async def test_add_network_duplicate(self, env):
        with pytest.raises(HTTPConflictError):
            await access.add_network(
                access.AddNetworkRequest(cidr="192.168.1.5/24"),
                current_user=make_user(),
            )

    async def test_add_network_save_failure(self, env, monkeypatch):
        monkeypatch.setattr(
            access, "_save_settings_to_redis", AsyncMock(return_value=False)
        )
        with pytest.raises(HTTPInternalError):
            await access.add_network(
                access.AddNetworkRequest(cidr="10.0.0.0/8"), current_user=make_user()
            )

    async def _add(self, env, cidr: str):
        await access.add_network(
            access.AddNetworkRequest(cidr=cidr), current_user=make_user()
        )

    async def test_remove_network_url_encoded(self, env):
        await self._add(env, "10.5.0.0/16")
        out = await access.remove_network(
            cidr="10.5.0.0%2F16", current_user=make_user()
        )
        assert out == {"success": True, "message": "Network 10.5.0.0/16 removed"}
        assert "10.5.0.0/16" not in [
            n["cidr"] for n in _stored(env)["allowed_networks"]
        ]
        assert _audit_events(env)[-1] == "network_access_network_removed"

    async def test_remove_network_not_found(self, env):
        with pytest.raises(HTTPNotFoundError):
            await access.remove_network(cidr="10.77.0.0/16", current_user=make_user())

    async def test_remove_system_network_refused(self, env):
        with pytest.raises(HTTPAuthorizationError):
            await access.remove_network(cidr="192.168.1.0/24", current_user=make_user())

    async def test_remove_localhost_network_refused(self, env):
        await self._add(env, "127.0.0.0/30")
        with pytest.raises(HTTPAuthorizationError):
            await access.remove_network(cidr="127.0.0.0/30", current_user=make_user())

    async def test_remove_network_save_failure(self, env, monkeypatch):
        await self._add(env, "10.6.0.0/16")
        monkeypatch.setattr(
            access, "_save_settings_to_redis", AsyncMock(return_value=False)
        )
        with pytest.raises(HTTPInternalError):
            await access.remove_network(cidr="10.6.0.0/16", current_user=make_user())

    async def test_remove_network_unparseable_cidr_still_removed(
        self, env, monkeypatch
    ):
        settings = access.NetworkAccessSettings(use_static_config=False)
        settings.allowed_networks = [
            access.AllowedNetwork.model_construct(
                cidr="weird", enabled=True, created_by="a", is_system=False
            )
        ]
        monkeypatch.setattr(
            access, "get_network_access_settings", AsyncMock(return_value=settings)
        )
        saver = AsyncMock(return_value=True)
        monkeypatch.setattr(access, "_save_settings_to_redis", saver)
        out = await access.remove_network(cidr="weird", current_user=make_user())
        assert out["success"] is True
        assert saver.await_args.args[0].allowed_networks == []

    async def test_test_ip_access(self, env):
        out = await access.test_ip_access(
            access.TestNetworkRequest(ip_address="127.0.0.1"), current_user=make_user()
        )
        assert out.allowed is True
        assert out.matched_network == "127.0.0.0/8"
        assert out.source == "dynamic"

    async def test_toggle_network(self, env):
        out = await access.toggle_network(
            cidr="192.168.1.0%2F24", current_user=make_user()
        )
        assert out["enabled"] is False
        assert "disabled" in out["message"]
        out = await access.toggle_network(
            cidr="192.168.1.0/24", current_user=make_user()
        )
        assert out["enabled"] is True
        assert _audit_events(env) == [
            "network_access_network_toggled",
            "network_access_network_toggled",
        ]

    async def test_toggle_network_not_found(self, env):
        with pytest.raises(HTTPNotFoundError):
            await access.toggle_network(cidr="10.1.0.0/16", current_user=make_user())

    async def test_toggle_network_save_failure(self, env, monkeypatch):
        monkeypatch.setattr(
            access, "_save_settings_to_redis", AsyncMock(return_value=False)
        )
        with pytest.raises(HTTPInternalError):
            await access.toggle_network(cidr="192.168.1.0/24", current_user=make_user())
