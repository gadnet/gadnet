from __future__ import annotations

from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.core.db_utils.constants import mac_cert_binding_key
from api.network.zones.services.dhcp_service import DHCPService

OLD_MAC = "8e:ce:13:00:53:2e"
NEW_MAC = "8e:51:79:aa:bb:cc"
SERIAL = "273868584903047308687103106815307727455824071780"
RESERVED_IP = "192.168.1.8"


@pytest.mark.asyncio
async def test_2fa_complete_response_stamps_2fa_verified_claim():
    from api.registration.certificate._helpers import token_utils

    captured: dict = {}

    async def _create_tokens(user, request=None, extra_claims=None, **kwargs):
        captured.update(extra_claims or {})
        return SimpleNamespace(access_token="a", refresh_token="r", expires_in=28800)

    fake_db = SimpleNamespace(
        get_user_safe=AsyncMock(
            return_value={
                "username": "admin",
                "full_name": "Admin",
                "email": "admin@example.com",
                "hashed_password": "x",
                "roles": ["admin"],
                "is_active": True,
            }
        )
    )
    with (
        patch.object(token_utils, "db", fake_db),
        patch(
            "api.auth.tokens.token_manager",
            SimpleNamespace(create_tokens=_create_tokens),
        ),
    ):
        await token_utils.create_2fa_complete_response(
            username="admin",
            roles=["admin"],
            client_ip="192.168.1.221",
            cert_serial=SERIAL,
            auth_method="certificate_pin",
        )

    assert captured["2fa_verified"] is True
    assert captured["certificate_serial"] == SERIAL


def _pin_store(attempts: int) -> dict:
    import hashlib

    return {
        f"cert_pin:{SERIAL}": {
            "username": "admin",
            "pin_hash": hashlib.sha256(b"123456salt").hexdigest(),
            "pin_salt": "salt",
            "attempts": attempts,
            "two_fa_method": "pin",
        }
    }


def _pin_module():
    import importlib

    return importlib.import_module("api.auth.services.pin_validator")


def _pin_database(store: dict):
    async def set_durable(key, value):
        store[key] = deepcopy(value)
        return store[key] == value

    async def replace_matching_durable(key, expected, value):
        if store.get(key) != expected:
            return False
        return await set_durable(key, value)

    return SimpleNamespace(
        get=AsyncMock(side_effect=lambda key: store.get(key)),
        read_durable_records=AsyncMock(
            side_effect=lambda key: (
                (deepcopy(store[key]), deepcopy(store[key])) if key in store else None
            )
        ),
        confirm_durable_value=AsyncMock(
            side_effect=lambda key, expected: store.get(key) == expected
        ),
        set_durable=AsyncMock(side_effect=set_durable),
        replace_matching_durable=AsyncMock(side_effect=replace_matching_durable),
    )


async def _fail_once(store: dict, caller_bound: bool):
    module = _pin_module()

    fake_db = _pin_database(store)
    with (
        patch.object(module, "db", fake_db),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger",
            SimpleNamespace(log_security_event=AsyncMock()),
        ),
    ):
        return await module.pin_validator.validate_certificate_pin(
            identifier=SERIAL,
            entered_pin="000000",
            client_ip="192.168.1.221",
            caller_bound=caller_bound,
        )


@pytest.mark.asyncio
async def test_tenth_failure_from_unbound_caller_locks_but_does_not_revoke():
    store = _pin_store(attempts=9)
    result = await _fail_once(store, caller_bound=False)

    record = store[f"cert_pin:{SERIAL}"]
    assert result.is_valid is False
    assert result.is_revoked is False
    assert record.get("status") != "revoked"
    assert record["attempts"] == 10
    assert record["locked_until"], "the certificate must still be locked"


@pytest.mark.asyncio
async def test_tenth_failure_from_bound_caller_still_revokes():
    store = _pin_store(attempts=9)
    result = await _fail_once(store, caller_bound=True)

    assert result.is_revoked is True
    assert store[f"cert_pin:{SERIAL}"]["status"] == "revoked"


@pytest.mark.asyncio
async def test_caller_bound_defaults_to_the_old_behaviour():
    module = _pin_module()

    store = _pin_store(attempts=9)
    fake_db = _pin_database(store)
    with (
        patch.object(module, "db", fake_db),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger",
            SimpleNamespace(log_security_event=AsyncMock()),
        ),
    ):
        result = await module.pin_validator.validate_certificate_pin(
            identifier=SERIAL, entered_pin="000000", client_ip="192.168.1.8"
        )

    assert result.is_revoked is True


def test_parse_rate_limit_accepts_numeric_window():
    from api.infrastructure.middleware.rate_limiting.types import parse_rate_limit

    assert parse_rate_limit("20/300") == (20, 300)
    assert parse_rate_limit("5/60") == (5, 60)
    assert parse_rate_limit("1/120") == (1, 120)
    assert parse_rate_limit("5/minute") == (5, 60)
    assert parse_rate_limit("3/h") == (3, 3600)
    assert parse_rate_limit("garbage") == (5, 60)


def test_certificate_tiers_come_from_system_conf():
    from api.infrastructure.middleware.rate_limiting.enhanced import (
        EnhancedAuthRateLimiter,
    )

    values = {
        "CERT_PIN_RATE_NORMAL": "7/90",
        "CERT_PIN_RATE_ELEVATED": "4/90",
        "CERT_PIN_RATE_HIGH": "2/90",
        "CERT_PIN_RATE_CRITICAL": "1/300",
    }

    def _get(key, default=None, *args, **kwargs):
        return values.get(key, default)

    with patch("api.core.config._get_system_value", side_effect=_get):
        limiter = EnhancedAuthRateLimiter()

    assert limiter.auth_limits["certificate"]["normal"] == (7, 90)
    assert limiter.auth_limits["certificate"]["critical"] == (1, 300)


def _hosts_lines_after_rotation(tmp_path, monkeypatch, *, newest: str) -> list[str]:
    monkeypatch.setattr(DHCPService, "DHCP_HOSTS_DIR", str(tmp_path))
    svc = DHCPService.__new__(DHCPService)
    svc._logger = MagicMock()
    older = OLD_MAC if newest == NEW_MAC else NEW_MAC

    store = {
        "network_zone:admin": {
            "flat_mode_ip_start": "192.168.1.2",
            "flat_mode_ip_end": "192.168.1.10",
        },
        f"zone_assignment:{OLD_MAC}_admin": {
            "zone_id": "admin",
            "device_mac": OLD_MAC,
            "device_name": "admin-device",
        },
        f"zone_assignment:{NEW_MAC}_admin": {
            "zone_id": "admin",
            "device_mac": NEW_MAC,
            "device_name": "admin-device",
        },
        mac_cert_binding_key(newest): {
            "certificate_serial": SERIAL,
            "zone": "admin",
            "username": "admin",
            "created_at": "2026-09-20T15:51:40+00:00",
        },
        mac_cert_binding_key(older): {
            "certificate_serial": SERIAL,
            "zone": "admin",
            "username": "admin",
            "created_at": "2026-09-20T15:46:20+00:00",
        },
        f"admin_static_ip:{SERIAL}": {"ip_address": RESERVED_IP},
    }

    async def _get(key, *a, **k):
        return store.get(key)

    async def _keys(pattern, *a, **k):
        prefix = pattern.rstrip("*")
        return [key for key in store if key.startswith(prefix)]

    db = MagicMock()
    db.get = AsyncMock(side_effect=_get)
    db.keys = AsyncMock(side_effect=_keys)
    db.mget = AsyncMock(side_effect=lambda keys: [store.get(key) for key in keys])
    db.smembers = AsyncMock(
        return_value={
            f"zone_assignment:{OLD_MAC}_admin",
            f"zone_assignment:{NEW_MAC}_admin",
        }
    )
    db.sadd = AsyncMock()

    async def go():
        with (
            patch("api.core.database.db", db),
            patch(
                "api.network.zones.services.dhcp_service._execute_validated_command",
                new=AsyncMock(return_value=(0, "", "")),
            ),
            patch.object(
                svc, "_get_lease_time_for_cert", new=AsyncMock(return_value=None)
            ),
        ):
            assert await svc.generate_flat_mode_hosts("admin") is True

    import asyncio

    asyncio.run(go())
    return [
        line
        for line in (tmp_path / "admin.conf").read_text().splitlines()
        if line.startswith("dhcp-host=") or line.startswith("set:")
    ]


@pytest.mark.parametrize("newest", [NEW_MAC, OLD_MAC])
def test_reserved_ip_is_pinned_to_the_newest_mac_only(tmp_path, monkeypatch, newest):
    lines = _hosts_lines_after_rotation(tmp_path, monkeypatch, newest=newest)

    pinned = [line for line in lines if f",{RESERVED_IP}" in line]
    assert len(pinned) == 1, lines
    assert newest in pinned[0]
    other = OLD_MAC if newest == NEW_MAC else NEW_MAC
    assert any(other in line for line in lines)


@pytest.mark.asyncio
async def test_find_mac_for_cert_prefers_the_newest_binding():
    svc = DHCPService.__new__(DHCPService)
    svc._logger = MagicMock()
    store = {
        mac_cert_binding_key(OLD_MAC): {
            "certificate_serial": SERIAL,
            "created_at": "2026-09-20T15:46:20+00:00",
        },
        mac_cert_binding_key(NEW_MAC): {
            "certificate_serial": SERIAL,
            "created_at": "2026-09-20T15:51:40+00:00",
        },
    }
    db = MagicMock()
    db.get = AsyncMock(side_effect=lambda key, *a, **k: store.get(key))
    db.keys = AsyncMock(return_value=list(store))
    db.mget = AsyncMock(side_effect=lambda keys: [store.get(key) for key in keys])
    with patch("api.core.database.db", db):
        assert await svc._find_mac_for_cert(SERIAL) == NEW_MAC


def _rotation_with_lease_state(tmp_path, monkeypatch, *, old_mac_holds: str | None):
    release = AsyncMock(return_value=True)

    async def _lease_ip(mac):
        return old_mac_holds if mac == OLD_MAC else None

    with (
        patch.object(DHCPService, "release_and_remove_lease", release),
        patch.object(DHCPService, "_lease_ip_for_mac", side_effect=_lease_ip),
        patch(
            "api.network.wireless.setup_ap.is_pre_admin_dnsmasq_active",
            return_value=False,
        ),
    ):
        _hosts_lines_after_rotation(tmp_path, monkeypatch, newest=NEW_MAC)
    return release


def test_superseded_mac_lease_on_reserved_ip_is_released(tmp_path, monkeypatch):
    release = _rotation_with_lease_state(
        tmp_path, monkeypatch, old_mac_holds=RESERVED_IP
    )
    release.assert_awaited_once_with(OLD_MAC, lease_ip_hint=RESERVED_IP)


def test_superseded_mac_on_another_ip_is_left_alone(tmp_path, monkeypatch):
    release = _rotation_with_lease_state(
        tmp_path, monkeypatch, old_mac_holds="192.168.1.9"
    )
    release.assert_not_awaited()


def test_superseded_mac_without_a_lease_triggers_nothing(tmp_path, monkeypatch):
    release = _rotation_with_lease_state(tmp_path, monkeypatch, old_mac_holds=None)
    release.assert_not_awaited()
