from __future__ import annotations

import fnmatch
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from tests.passkey_binding_fakes import confirmed_passkey_binding

from api.certificates.network.ip_binding import cert_ip_binding_manager

SERIAL = "201924901223145798886493672590169265955619843909"
USER_UUID = "07b77cd6-0297-47ef-aa4e-871f5c6f336d"
DEVICE_UUID = "4325e825-2531-43e7-b7a5-7e3a91ca2858"
MAC = "c2:a8:21:00:53:c2"


class _FakeDB:
    def __init__(self, values: dict | None = None) -> None:
        self.values = dict(values or {})

    async def get(self, key, *a, **k):
        return self.values.get(key)

    async def set(self, key, value, *a, **k):
        self.values[key] = value
        return True

    async def keys(self, pattern="*", **k):
        return [key for key in self.values if fnmatch.fnmatchcase(key, pattern)]


@pytest.mark.asyncio
async def test_resolver_skips_user_uuid_and_finds_device(monkeypatch):
    db = _FakeDB(
        {
            "mac_cert_binding:ae:6a:67:00:53:42": {
                "certificate_serial": SERIAL,
                "device_uuid": USER_UUID,
                "created_at": "2026-10-01T16:34:51",
            },
            f"mac_cert_binding:{MAC}": {
                "certificate_serial": SERIAL,
                "device_uuid": DEVICE_UUID,
                "created_at": "2026-10-01T16:37:55",
            },
            f"mac_cert_binding:cid:01:{MAC}": {
                "certificate_serial": SERIAL,
                "device_uuid": "not-a-mac-row",
                "created_at": "2026-10-01T23:00:00",
            },
        }
    )
    monkeypatch.setattr("api.core.database.db", db)
    got = await cert_ip_binding_manager.resolve_device_uuid_for_cert(
        SERIAL, exclude={USER_UUID}
    )
    assert got == DEVICE_UUID


@pytest.mark.asyncio
async def test_resolver_prefers_the_cert_device_mapping(monkeypatch):
    db = _FakeDB({f"cert_device_uuid:{SERIAL}": {"device_uuid": DEVICE_UUID}})
    monkeypatch.setattr("api.core.database.db", db)
    assert (
        await cert_ip_binding_manager.resolve_device_uuid_for_cert(SERIAL)
        == DEVICE_UUID
    )


@pytest.mark.asyncio
async def test_resolver_returns_none_rather_than_the_user_uuid(monkeypatch):
    db = _FakeDB(
        {
            f"mac_cert_binding:{MAC}": {
                "certificate_serial": SERIAL,
                "device_uuid": USER_UUID,
            }
        }
    )
    monkeypatch.setattr("api.core.database.db", db)
    assert (
        await cert_ip_binding_manager.resolve_device_uuid_for_cert(
            SERIAL, exclude={USER_UUID}
        )
        is None
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("confirm_write", [True, False])
async def test_finalize_writes_device_uuid_into_mac_cert_binding(
    monkeypatch, confirm_write
):
    from api.admin import setup as setup_mod

    db = _FakeDB({f"cert_device_uuid:{SERIAL}": {"device_uuid": DEVICE_UUID}})
    monkeypatch.setattr("api.core.database.db", db)
    fake_setup_db = SimpleNamespace(
        get_user_safe=AsyncMock(
            return_value={"uuid": USER_UUID, "certificate_serial": SERIAL}
        ),
        set=db.set if confirm_write else AsyncMock(return_value=False),
    )
    monkeypatch.setattr(setup_mod, "db", fake_setup_db)
    monkeypatch.setattr(
        "api.network.infrastructure.lease_lookup.resolve_mac_from_ip",
        AsyncMock(return_value=MAC),
    )
    audit = AsyncMock()
    monkeypatch.setattr(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        audit,
    )

    manager = setup_mod.SetupManager()
    assert (
        await manager._write_admin_mac_cert_binding("admin", "192.0.2.9")
        is confirm_write
    )
    if not confirm_write:
        audit.assert_not_awaited()
        assert f"mac_cert_binding:{MAC}" not in db.values
        return

    audit.assert_awaited_once()
    row = db.values[f"mac_cert_binding:{MAC}"]
    assert row["device_uuid"] == DEVICE_UUID
    assert row["device_uuid"] != USER_UUID


@pytest.mark.asyncio
async def test_passkey_sign_in_keeps_the_certificate_binding_of_its_address():
    from api.auth import endpoints

    user = SimpleNamespace(uuid=USER_UUID, username="admin", registered_devices=[])
    fake_mgr = AsyncMock()
    fake_mgr.get_owned_binding.return_value = None
    fake_mgr.bind.side_effect = confirmed_passkey_binding
    fake_mgr.get_identifiers_for_ip.return_value = {
        "device_uuid": DEVICE_UUID,
        "certificate_serial": SERIAL,
    }
    fake_mgr.get_binding.return_value = SimpleNamespace(username="admin")
    fake_db = AsyncMock()
    fake_db.get.return_value = None
    with (
        patch("api.certificates.network.cert_ip_binding_manager", fake_mgr),
        patch("api.core.database.db", fake_db),
        patch.object(endpoints, "webauthn_manager", AsyncMock()),
    ):
        result = await endpoints._assign_current_webauthn_zone(user, "192.0.2.9")

    assert result is None
    fake_mgr.bind.assert_not_awaited()


@pytest.mark.asyncio
async def test_passkey_sign_in_on_another_users_certificate_address_still_binds():
    from api.auth import endpoints

    user = SimpleNamespace(uuid=USER_UUID, username="admin", registered_devices=[])
    fake_mgr = AsyncMock()
    fake_mgr.get_owned_binding.return_value = None
    fake_mgr.bind.side_effect = confirmed_passkey_binding
    fake_mgr.get_identifiers_for_ip.return_value = {
        "device_uuid": DEVICE_UUID,
        "certificate_serial": SERIAL,
    }
    fake_mgr.get_binding.return_value = SimpleNamespace(username="someone-else")
    fake_db = AsyncMock()
    fake_db.get.return_value = None
    with (
        patch("api.certificates.network.cert_ip_binding_manager", fake_mgr),
        patch("api.core.database.db", fake_db),
        patch.object(endpoints, "webauthn_manager", AsyncMock()),
    ):
        await endpoints._assign_current_webauthn_zone(user, "192.0.2.9")

    fake_mgr.bind.assert_awaited_once()
