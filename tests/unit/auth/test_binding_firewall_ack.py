from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import pytest
from tests.unit.auth.test_transition_token_persistence import (
    native_store as native_store,  # noqa: PLC0414
)

from api.certificates.network import ip_binding
from api.core.exceptions import NetworkError


@pytest.mark.parametrize("ack", [None, False, True, 1, "", "  ", {}])
@pytest.mark.parametrize("device_uuid", [None, "device-1"])
async def test_bind_refuses_invalid_firewall_ack_before_primary(
    native_store, monkeypatch, ack, device_uuid
):
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    monkeypatch.setattr(manager, "_create_firewall_rule", AsyncMock(return_value=ack))
    publish, history = AsyncMock(), AsyncMock()
    monkeypatch.setattr(manager, "_publish_new_binding", publish)
    monkeypatch.setattr(manager, "_add_to_history", history)
    with pytest.raises(NetworkError):
        await manager.bind(
            "SERIAL",
            "192.168.5.8",
            device_uuid=device_uuid,
            username="alice",
            zone="admin",
            two_fa_verified=True,
            two_fa_method="webauthn",
        )
    publish.assert_not_awaited()
    history.assert_not_awaited()


@pytest.mark.parametrize("ack", [None, False, True, "", "  "])
async def test_invalid_creator_ack_preserves_old_rule_cleanup(
    native_store, monkeypatch, ack
):
    from api.network.firewall import firewall_manager

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    await native_store.set_durable("firewall_cert_rules:SERIAL", ["old-rule"])
    monkeypatch.setattr(
        firewall_manager, "add_certificate_rule", AsyncMock(return_value=ack)
    )
    remove, compact = AsyncMock(), AsyncMock()
    monkeypatch.setattr(firewall_manager, "remove_rule_by_id", remove)
    monkeypatch.setattr(firewall_manager, "compact_certificate_rule_index", compact)
    manager = ip_binding.CertificateIPBindingManager()
    with pytest.raises(NetworkError):
        await manager._create_firewall_rule("SERIAL", "192.168.5.8", "admin", 8)
    remove.assert_not_awaited()
    compact.assert_not_awaited()
    assert await native_store.get("firewall_cert_rules:SERIAL") == ["old-rule"]


@pytest.mark.parametrize("device_uuid", [None, "device-1"])
@pytest.mark.parametrize(
    "field,value",
    [
        ("certificate_serial", 1),
        ("username", 1),
        ("user_uuid", 1),
        ("device_uuid", 1),
        ("zone", None),
        ("device_name", {}),
        ("mac_address", {}),
        ("duration_hours", -1),
        ("duration_hours", True),
        ("duration_hours", False),
        ("duration_hours", float("nan")),
        ("duration_hours", float("inf")),
        ("duration_hours", 1.5),
        ("duration_hours", None),
        ("duration_hours", 10**12),
    ],
)
async def test_invalid_replacement_preserves_existing_authority(
    native_store, monkeypatch, device_uuid, field, value
):
    from copy import deepcopy

    from api.core.exceptions import ValidationError

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    kwargs: dict[str, Any] = {
        "certificate_serial": "SERIAL",
        "ip_address": "192.168.5.8",
        "device_uuid": device_uuid,
        "username": "alice",
        "user_uuid": "account",
        "zone": "admin",
        "duration_hours": 1,
        "create_firewall_rule": False,
        "two_fa_verified": True,
        "two_fa_method": "webauthn",
    }
    await manager.bind(**kwargs)
    before = [
        deepcopy(backend.store)
        for backend in (native_store.redis_backend, native_store.file_backend)
    ]
    prepare = AsyncMock(wraps=manager._prepare_existing_binding)
    retire = AsyncMock(wraps=manager._retire_previous_ip_owner)
    monkeypatch.setattr(manager, "_prepare_existing_binding", prepare)
    monkeypatch.setattr(manager, "_retire_previous_ip_owner", retire)
    kwargs[field] = value
    with pytest.raises((ValidationError, ValueError, TypeError, OverflowError)):
        await manager.bind(**kwargs)
    prepare.assert_not_awaited()
    retire.assert_not_awaited()
    assert [
        backend.store
        for backend in (native_store.redis_backend, native_store.file_backend)
    ] == before


@pytest.mark.parametrize("device_uuid", [None, "device-1"])
@pytest.mark.parametrize("backend_name", ["redis_backend", "file_backend"])
@pytest.mark.parametrize(
    "field,value",
    [
        ("expires_at", datetime(2099, 1, 1, tzinfo=UTC)),
        ("two_fa_method", "pin"),
        ("two_fa_verified_at", datetime(2020, 1, 1, tzinfo=UTC)),
        ("__missing__", None),
        ("username", "other"),
        ("user_uuid", "other-account"),
        ("certificate_serial", "OTHER"),
        ("device_uuid", "other-device"),
        ("ip_address", "192.168.5.9"),
        ("zone", "trusted"),
        ("firewall_rule_id", "foreign-rule"),
        ("two_fa_verified", False),
    ],
)
async def test_handover_rejects_divergent_authority(
    native_store, monkeypatch, device_uuid, backend_name, field, value
):
    from copy import deepcopy

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    binding = await manager.bind(
        "SERIAL",
        "192.168.5.8",
        device_uuid=device_uuid,
        username="alice",
        user_uuid="account",
        zone="admin",
        duration_hours=0,
        create_firewall_rule=False,
        two_fa_verified=True,
    )
    key = (
        f"cert_ip_binding:device:{device_uuid}"
        if device_uuid
        else "cert_ip_binding:SERIAL"
    )
    if field == "__missing__":
        await getattr(native_store, backend_name).delete(key)
    else:
        row = binding.model_copy(update={field: value}).model_dump(mode="json")
        await getattr(native_store, backend_name).set(key, row)
    if device_uuid:
        monkeypatch.setattr(
            manager, "get_binding_by_uuid", AsyncMock(return_value=binding)
        )
    else:
        monkeypatch.setattr(manager, "get_binding", AsyncMock(return_value=binding))
    before = [
        deepcopy(backend.store)
        for backend in (native_store.redis_backend, native_store.file_backend)
    ]
    firewall = AsyncMock(return_value="new-rule")
    monkeypatch.setattr(manager, "_create_firewall_rule", firewall)
    with pytest.raises(NetworkError):
        await manager.bind(
            "SERIAL",
            "192.168.5.20",
            device_uuid=device_uuid,
            username="alice",
            user_uuid="account",
            zone="admin",
        )
    firewall.assert_not_awaited()
    assert [
        backend.store
        for backend in (native_store.redis_backend, native_store.file_backend)
    ] == before


@pytest.mark.parametrize("device_uuid", [None, "device-1"])
@pytest.mark.parametrize("backend_name", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("permanent", [False, True])
async def test_handover_activity_drift_requires_retirable_snapshot_only_for_replacement(
    native_store, monkeypatch, device_uuid, backend_name, permanent
):
    from copy import deepcopy
    from datetime import timedelta

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    binding = await manager.bind(
        "SERIAL",
        "192.168.5.8",
        device_uuid=device_uuid,
        username="alice",
        zone="admin",
        duration_hours=0 if permanent else 1,
        create_firewall_rule=False,
    )
    key = (
        f"cert_ip_binding:device:{device_uuid}"
        if device_uuid
        else "cert_ip_binding:SERIAL"
    )
    row = binding.model_copy(
        update={"last_activity": binding.last_activity + timedelta(seconds=1)}
    ).model_dump(mode="json")
    await getattr(native_store, backend_name).set(key, row)
    before = [
        deepcopy(backend.store)
        for backend in (native_store.redis_backend, native_store.file_backend)
    ]
    unbind = AsyncMock(wraps=manager.unbind)
    unbind_uuid = AsyncMock(wraps=manager.unbind_by_uuid)
    monkeypatch.setattr(manager, "unbind", unbind)
    monkeypatch.setattr(manager, "unbind_by_uuid", unbind_uuid)
    if permanent:
        await manager.bind(
            "SERIAL",
            "192.168.5.20",
            device_uuid=device_uuid,
            username="alice",
            zone="admin",
            create_firewall_rule=False,
        )
        assert (
            await native_store.confirm_durable_value(
                "ip_cert_binding:192.168.5.20",
                {"device_uuid": device_uuid, "certificate_serial": "SERIAL"},
            )
            is True
        )
        assert [
            await backend.get(key)
            for backend in (native_store.redis_backend, native_store.file_backend)
        ] == [store[key] for store in before]
    else:
        with pytest.raises(NetworkError):
            await manager.bind(
                "SERIAL",
                "192.168.5.20",
                device_uuid=device_uuid,
                username="alice",
                zone="admin",
                create_firewall_rule=False,
            )
        assert [
            backend.store
            for backend in (native_store.redis_backend, native_store.file_backend)
        ] == before
    unbind.assert_not_awaited()
    unbind_uuid.assert_not_awaited()


@pytest.mark.parametrize("implicit", [False, True])
@pytest.mark.parametrize("backend_name", ["redis_backend", "file_backend"])
@pytest.mark.parametrize(
    "alias",
    ["cert_ip_binding:SERIAL", "cert_device_uuid:SERIAL", "device_uuid_cert:device-1"],
)
async def test_handover_refuses_divergent_alias_before_mutation(
    native_store, monkeypatch, implicit, backend_name, alias
):
    from copy import deepcopy

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    await manager.bind(
        "SERIAL",
        "192.168.5.8",
        device_uuid="device-1",
        duration_hours=0,
        create_firewall_rule=False,
    )
    foreign = (
        {"certificate_serial": "OTHER"}
        if alias.startswith("device_uuid_cert")
        else {"device_uuid": "other-device"}
    )
    await getattr(native_store, backend_name).set(alias, foreign)
    before = [
        deepcopy(backend.store)
        for backend in (native_store.redis_backend, native_store.file_backend)
    ]
    firewall = AsyncMock(return_value="new-rule")
    monkeypatch.setattr(manager, "_create_firewall_rule", firewall)
    with pytest.raises(NetworkError):
        await manager.bind(
            "SERIAL", "192.168.5.20", device_uuid=None if implicit else "device-1"
        )
    firewall.assert_not_awaited()
    assert [
        backend.store
        for backend in (native_store.redis_backend, native_store.file_backend)
    ] == before


@pytest.mark.parametrize("backend_name", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("serial", ["SERIAL", "OTHER"])
async def test_native_handover_requires_alias_absence_when_primary_missing(
    native_store, monkeypatch, backend_name, serial
):
    from copy import deepcopy

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    await getattr(native_store, backend_name).set(
        "device_uuid_cert:device-1", {"certificate_serial": serial}
    )
    before = [
        deepcopy(backend.store)
        for backend in (native_store.redis_backend, native_store.file_backend)
    ]
    firewall = AsyncMock(return_value="new-rule")
    monkeypatch.setattr(manager, "_create_firewall_rule", firewall)
    with pytest.raises(NetworkError):
        await manager.bind(
            "SERIAL", "192.168.5.8", device_uuid="device-1", zone="admin"
        )
    firewall.assert_not_awaited()
    assert [
        backend.store
        for backend in (native_store.redis_backend, native_store.file_backend)
    ] == before
