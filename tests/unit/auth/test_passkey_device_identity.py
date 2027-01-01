from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from tests.passkey_binding_fakes import confirmed_passkey_binding

from api.auth.services.passkey_device_identity import device_serial_for


@pytest.fixture
def identities(monkeypatch):
    rows = {
        "admin_static_ip:shared-key": {"mac_address": "00:11:22:33:44:55"},
        "cert_pin:shared-key": {
            "username": "admin",
            "two_fa_method": "passkey",
            "status": "active",
        },
    }

    async def get(key):
        return rows.get(key)

    async def set_nx(key, value):
        if key in rows:
            return False
        rows[key] = value
        return True

    db = AsyncMock()
    db.get.side_effect = get
    db.set_nx.side_effect = set_nx
    monkeypatch.setattr("api.core.database.db", db)
    resolve = AsyncMock(return_value="0a:29:bb:00:53:f5")
    monkeypatch.setattr(
        "api.network.infrastructure.lease_lookup.resolve_mac_from_ip", resolve
    )
    return rows, db, resolve


@pytest.mark.asyncio
async def test_two_devices_keep_distinct_stable_identities(identities):
    rows, db, resolve = identities
    phone = await device_serial_for("shared-key", "admin", "192.168.1.35", enroll=True)
    assert phone and phone.startswith("webauthn:")
    assert phone != "shared-key"
    assert rows[f"cert_pin:{phone}"]["parent_credential_id"] == "shared-key"
    assert rows["admin_static_ip:shared-key"]["mac_address"] == "00:11:22:33:44:55"
    assert (
        await device_serial_for("shared-key", "admin", "192.168.1.35", enroll=False)
        == phone
    )
    resolve.return_value = "00:11:22:33:44:55"
    assert (
        await device_serial_for("shared-key", "admin", "192.168.1.3", enroll=True)
        == "shared-key"
    )
    assert db.set_nx.await_count == 1


@pytest.mark.asyncio
async def test_session_cannot_steal_another_devices_reservation(identities):
    _, db, _ = identities
    assert (
        await device_serial_for("shared-key", "admin", "192.168.1.35", enroll=False)
        is None
    )
    db.set_nx.assert_not_awaited()


@pytest.mark.asyncio
async def test_other_user_cannot_create_device_alias(identities):
    _, db, _ = identities
    assert (
        await device_serial_for("shared-key", "other", "192.168.1.35", enroll=True)
        is None
    )
    db.set_nx.assert_not_awaited()


@pytest.mark.asyncio
async def test_revoked_alias_is_not_recreated(identities):
    rows, _, _ = identities
    phone = await device_serial_for("shared-key", "admin", "192.168.1.35", enroll=True)
    rows[f"cert_pin:{phone}"]["status"] = "revoked"
    assert (
        await device_serial_for("shared-key", "admin", "192.168.1.35", enroll=True)
        is None
    )


@pytest.mark.asyncio
async def test_verified_shared_key_provisions_phone_without_moving_laptop(
    identities, monkeypatch
):
    from api.auth import endpoints

    rows, _, _ = identities
    manager = AsyncMock()
    manager.get_owned_binding.return_value = None
    manager.bind.side_effect = confirmed_passkey_binding
    manager.get_identifiers_for_ip.return_value = {}
    manager.get_reserved_static_ip.return_value = None
    monkeypatch.setattr("api.certificates.network.cert_ip_binding_manager", manager)
    monkeypatch.setattr(
        "api.auth.services.passkey_binding.refresh_current_grant",
        AsyncMock(return_value=False),
    )
    out = {}
    user = SimpleNamespace(username="admin", uuid="user-1", registered_devices=[])
    await endpoints._assign_current_webauthn_zone(
        user, "192.168.1.35", out, credential_id="shared-key"
    )
    assert out["cert_serial"].startswith("webauthn:")
    assert out["device_uuid"] == out["cert_serial"]
    assert manager.bind.await_args.kwargs["certificate_serial"] == out["cert_serial"]
    assert rows["admin_static_ip:shared-key"]["mac_address"] == "00:11:22:33:44:55"
