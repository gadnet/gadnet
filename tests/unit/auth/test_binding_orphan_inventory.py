from copy import deepcopy
from unittest.mock import AsyncMock

import pytest
from tests.unit.auth.test_transition_token_persistence import (
    native_store as native_store,  # noqa: PLC0414
)

from api.certificates.network import ip_binding
from api.core.exceptions import NetworkError


async def _seed_orphan(database, device_uuid="device-a", serial="ORPHAN"):
    binding = ip_binding.CertificateIPBinding(
        certificate_serial=serial,
        device_uuid=device_uuid,
        username="alice",
        ip_address="192.168.5.8",
        zone="admin",
        firewall_rule_id=f"fw-{device_uuid}",
    )
    key = f"cert_ip_binding:device:{device_uuid}"
    await database.set_durable(key, binding.model_dump(mode="json"))
    return key, binding


@pytest.mark.parametrize("operation", ["lookup", "unbind"])
@pytest.mark.parametrize(
    "defect",
    ["duplicate", "file-owner", "file-version", "hidden-serial", "late-version"],
)
async def test_orphan_lookup_refuses_ambiguous_or_unconfirmed_primary(
    native_store, monkeypatch, operation, defect
):
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    key, binding = await _seed_orphan(native_store)
    if defect == "duplicate":
        await _seed_orphan(native_store, "device-b")
    if defect.startswith("file-"):
        field = "username" if defect == "file-owner" else "binding_id"
        await native_store.file_backend.set(
            key, binding.model_copy(update={field: "changed"}).model_dump(mode="json")
        )
    if defect == "hidden-serial":
        await native_store.redis_backend.set(
            key,
            binding.model_copy(update={"certificate_serial": "OTHER"}).model_dump(
                mode="json"
            ),
        )
    if defect == "late-version":
        confirm = native_store.confirm_durable_keyset
        calls = 0

        async def change_after_inventory(*args, **kwargs):
            nonlocal calls
            calls += 1
            result = await confirm(*args, **kwargs)
            if calls == 2:
                await native_store.set_durable(
                    key,
                    binding.model_copy(update={"binding_id": "new-version"}).model_dump(
                        mode="json"
                    ),
                )
            return result

        monkeypatch.setattr(
            native_store, "confirm_durable_keyset", change_after_inventory
        )
    before = [
        deepcopy(b.store)
        for b in (native_store.redis_backend, native_store.file_backend)
    ]
    remove = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_remove_firewall_rule", remove)
    with pytest.raises(NetworkError):
        if operation == "unbind":
            await manager.unbind("ORPHAN")
        else:
            await manager.get_binding("ORPHAN", identifier_type="cert", strict=True)
    remove.assert_not_awaited()
    if defect != "late-version":
        assert [
            b.store for b in (native_store.redis_backend, native_store.file_backend)
        ] == before
    else:
        assert (
            await native_store.confirm_durable_value(
                key,
                binding.model_copy(update={"binding_id": "new-version"}).model_dump(
                    mode="json"
                ),
            )
            is True
        )


async def test_unique_confirmed_orphan_is_found_among_other_certificates(
    native_store, monkeypatch
):
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    _, binding = await _seed_orphan(native_store)
    await _seed_orphan(native_store, "other-device", "OTHER")
    found = await manager.get_binding("ORPHAN", identifier_type="cert", strict=True)
    assert found == binding


async def test_confirmed_inventory_without_matching_orphan_is_absent(
    native_store, monkeypatch
):
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    await _seed_orphan(native_store, "other-device", "OTHER")
    manager = ip_binding.CertificateIPBindingManager()
    assert (
        await manager.get_binding("ORPHAN", identifier_type="cert", strict=True) is None
    )


async def test_unique_confirmed_orphan_can_be_unbound(native_store, monkeypatch):
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    key, binding = await _seed_orphan(native_store)
    other_key, other = await _seed_orphan(native_store, "other-device", "OTHER")
    remove = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_remove_firewall_rule", remove)
    assert await manager.unbind("ORPHAN") is True
    remove.assert_awaited_once_with(binding.firewall_rule_id)
    assert await native_store.confirm_durable_value(key, None) is True
    assert (
        await native_store.confirm_durable_value(
            other_key, other.model_dump(mode="json")
        )
        is True
    )
