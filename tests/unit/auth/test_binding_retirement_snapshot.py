from copy import deepcopy
from datetime import timedelta
from unittest.mock import AsyncMock

import pytest
from tests.unit.auth.test_transition_token_persistence import (
    native_store as native_store,  # noqa: PLC0414
)

from api.certificates.network import ip_binding
from api.core.exceptions import NetworkError


@pytest.mark.parametrize("entry", ["legacy", "uuid-cert", "uuid-direct"])
@pytest.mark.parametrize("backend_name", ["redis_backend", "file_backend"])
@pytest.mark.parametrize(
    "defect",
    [
        "missing",
        "certificate_serial",
        "username",
        "binding_id",
        "firewall_rule_id",
        "ip_address",
        "last_activity",
        "expires_at",
    ],
)
async def test_unbind_confirms_selected_snapshot_before_any_cleanup(
    native_store, monkeypatch, entry, backend_name, defect
):
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    device_uuid = None if entry == "legacy" else "device-a"
    binding = await manager.bind(
        "OWN",
        "192.168.5.8",
        device_uuid=device_uuid,
        username="alice",
        create_firewall_rule=False,
    )
    binding.firewall_rule_id = "owned-rule"
    key = (
        f"cert_ip_binding:device:{device_uuid}"
        if device_uuid
        else "cert_ip_binding:OWN"
    )
    selected = binding.model_dump(mode="json")
    await native_store.set_durable(key, selected)
    backend = getattr(native_store, backend_name)
    if defect == "missing":
        await backend.delete(key)
    else:
        value = {
            "certificate_serial": "OTHER",
            "username": "bob",
            "binding_id": "new-version",
            "firewall_rule_id": "other-rule",
            "ip_address": "192.168.5.9",
            "last_activity": binding.last_activity + timedelta(seconds=1),
            "expires_at": binding.expires_at + timedelta(seconds=1),
        }[defect]
        await backend.set(
            key, binding.model_copy(update={defect: value}).model_dump(mode="json")
        )
    get = native_store.get

    async def cached_primary(record_key, *args, **kwargs):
        if record_key == key:
            return deepcopy(selected)
        return await get(record_key, *args, **kwargs)

    monkeypatch.setattr(native_store, "get", cached_primary)
    before = [
        deepcopy(b.store)
        for b in (native_store.redis_backend, native_store.file_backend)
    ]
    remove = AsyncMock(return_value=True)
    cleanup = AsyncMock(wraps=manager._delete_binding_data)
    monkeypatch.setattr(manager, "_remove_firewall_rule", remove)
    monkeypatch.setattr(manager, "_delete_binding_data", cleanup)
    with pytest.raises(NetworkError):
        if entry == "uuid-direct":
            await manager.unbind_by_uuid(device_uuid, expected_serial="OWN")
        else:
            await manager.unbind("OWN")
    remove.assert_not_awaited()
    cleanup.assert_not_awaited()
    assert [
        b.store for b in (native_store.redis_backend, native_store.file_backend)
    ] == before


@pytest.mark.parametrize("device_uuid", [None, "device-a"])
async def test_confirmed_primary_can_retire_after_partial_alias_cleanup(
    native_store, monkeypatch, device_uuid
):
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    binding = ip_binding.CertificateIPBinding(
        certificate_serial="OWN",
        device_uuid=device_uuid,
        ip_address="192.168.5.8",
        firewall_rule_id="owned-rule",
    )
    key = (
        f"cert_ip_binding:device:{device_uuid}"
        if device_uuid
        else "cert_ip_binding:OWN"
    )
    await native_store.set_durable(key, binding.model_dump(mode="json"))
    remove = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_remove_firewall_rule", remove)
    result = (
        await manager.unbind_by_uuid(device_uuid, expected_serial="OWN")
        if device_uuid
        else await manager.unbind("OWN")
    )
    assert result is True
    remove.assert_awaited_once_with("owned-rule")
    assert await native_store.confirm_durable_value(key, None) is True
