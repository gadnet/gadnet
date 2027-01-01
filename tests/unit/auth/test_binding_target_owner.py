from copy import deepcopy
from unittest.mock import AsyncMock

import pytest
from tests.unit.auth.test_transition_token_persistence import (
    native_store as native_store,  # noqa: PLC0414
)

from api.certificates.network import ip_binding
from api.core.exceptions import NetworkError


@pytest.mark.parametrize("uuid_layout", [False, True])
@pytest.mark.parametrize(
    "defect",
    [
        "cross-ip",
        "reverse-divergence",
        "missing-primary",
        "identity-mismatch",
        "primary-divergence",
    ],
)
async def test_invalid_target_preserves_both_existing_bindings(
    native_store, monkeypatch, uuid_layout, defect
):
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    own_uuid = "own-device" if uuid_layout else None
    foreign_uuid = "foreign-device" if uuid_layout else None
    await manager.bind(
        "OWN",
        "192.168.5.8",
        device_uuid=own_uuid,
        username="alice",
        zone="admin",
        create_firewall_rule=False,
    )
    foreign = await manager.bind(
        "FOREIGN",
        "192.168.5.9" if defect == "cross-ip" else "192.168.5.20",
        device_uuid=foreign_uuid,
        username="bob",
        zone="admin",
        create_firewall_rule=False,
    )
    reverse = {"device_uuid": foreign_uuid, "certificate_serial": "FOREIGN"}
    await native_store.set_durable("ip_cert_binding:192.168.5.20", reverse)
    primary = (
        f"cert_ip_binding:device:{foreign_uuid}"
        if foreign_uuid
        else "cert_ip_binding:FOREIGN"
    )
    if defect == "reverse-divergence":
        await native_store.file_backend.set(
            "ip_cert_binding:192.168.5.20",
            {"device_uuid": foreign_uuid, "certificate_serial": "OTHER"},
        )
    if defect == "missing-primary":
        await native_store.file_backend.delete(primary)
    if defect == "identity-mismatch":
        await native_store.set_durable(
            "ip_cert_binding:192.168.5.20",
            {"device_uuid": foreign_uuid, "certificate_serial": "OTHER"},
        )
    if defect == "primary-divergence":
        await native_store.file_backend.set(
            primary,
            foreign.model_copy(update={"username": "other"}).model_dump(mode="json"),
        )
    before = [
        deepcopy(backend.store)
        for backend in (native_store.redis_backend, native_store.file_backend)
    ]
    unbind, unbind_uuid = AsyncMock(wraps=manager.unbind), AsyncMock(
        wraps=manager.unbind_by_uuid
    )
    monkeypatch.setattr(manager, "unbind", unbind)
    monkeypatch.setattr(manager, "unbind_by_uuid", unbind_uuid)
    with pytest.raises(NetworkError):
        await manager.bind(
            "OWN",
            "192.168.5.20",
            device_uuid=own_uuid,
            username="alice",
            zone="admin",
            create_firewall_rule=False,
        )
    unbind.assert_not_awaited()
    unbind_uuid.assert_not_awaited()
    assert [
        backend.store
        for backend in (native_store.redis_backend, native_store.file_backend)
    ] == before


@pytest.mark.parametrize("uuid_layout", [False, True])
async def test_existing_own_temporary_reverse_can_be_rebound(
    native_store, monkeypatch, uuid_layout
):
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    device_uuid = "own-device" if uuid_layout else None
    await manager.bind(
        "OWN", "192.168.5.8", device_uuid=device_uuid, create_firewall_rule=False
    )
    await native_store.set_durable(
        "ip_cert_binding:192.168.5.20",
        {"device_uuid": device_uuid, "certificate_serial": "OWN"},
    )
    await manager.bind(
        "OWN", "192.168.5.20", device_uuid=device_uuid, create_firewall_rule=False
    )
    key = (
        f"cert_ip_binding:device:{device_uuid}"
        if device_uuid
        else "cert_ip_binding:OWN"
    )
    rows = await native_store.read_durable_records(key)
    assert rows[0] == rows[1] and rows[0]["ip_address"] == "192.168.5.20"


@pytest.mark.parametrize("uuid_layout", [False, True])
async def test_confirmed_foreign_primary_at_target_can_be_retired(
    native_store, monkeypatch, uuid_layout
):
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    old_uuid, new_uuid = ("old-device", "new-device") if uuid_layout else (None, None)
    await manager.bind(
        "OLD", "192.168.5.20", device_uuid=old_uuid, create_firewall_rule=False
    )
    await manager.bind(
        "NEW", "192.168.5.20", device_uuid=new_uuid, create_firewall_rule=False
    )
    assert (
        await native_store.confirm_durable_value(
            "ip_cert_binding:192.168.5.20",
            {"device_uuid": new_uuid, "certificate_serial": "NEW"},
        )
        is True
    )
    key = f"cert_ip_binding:device:{old_uuid}" if old_uuid else "cert_ip_binding:OLD"
    assert await native_store.confirm_durable_value(key, None) is True


@pytest.mark.parametrize("uuid_layout", [False, True])
@pytest.mark.parametrize(
    "defect", [None, "missing-proof", "foreign-owner", "foreign-device"]
)
async def test_pending_reservation_requires_owned_static_proof(
    native_store, monkeypatch, uuid_layout, defect
):
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    device_uuid = "own-device" if uuid_layout else None
    await manager.bind(
        "OWN", "192.168.5.8", device_uuid=device_uuid, create_firewall_rule=False
    )
    serial = "OTHER" if defect == "foreign-owner" else "OWN"
    if defect != "missing-proof":
        await native_store.set_durable(
            f"admin_static_ip:{serial}",
            {"certificate_serial": serial, "ip_address": "192.168.5.20"},
        )
        await native_store.set_durable(
            "static_ip_cert:192.168.5.20", {"certificate_serial": serial}
        )
    pending = {"certificate_serial": serial, "pending_transition": True}
    if defect == "foreign-device":
        pending["device_uuid"] = "foreign-device"
    await native_store.set_durable("ip_cert_binding:192.168.5.20", pending)
    before = [
        deepcopy(backend.store)
        for backend in (native_store.redis_backend, native_store.file_backend)
    ]
    if defect is None:
        await manager.bind(
            "OWN", "192.168.5.20", device_uuid=device_uuid, create_firewall_rule=False
        )
        assert (
            await native_store.confirm_durable_value(
                "ip_cert_binding:192.168.5.20",
                {"device_uuid": device_uuid, "certificate_serial": "OWN"},
            )
            is True
        )
    else:
        with pytest.raises(NetworkError):
            await manager.bind(
                "OWN",
                "192.168.5.20",
                device_uuid=device_uuid,
                create_firewall_rule=False,
            )
        assert [
            backend.store
            for backend in (native_store.redis_backend, native_store.file_backend)
        ] == before


@pytest.mark.parametrize("uuid_layout", [False, True])
@pytest.mark.parametrize("change", ["reverse", "primary-version"])
async def test_target_change_after_planning_is_not_retired(
    native_store, monkeypatch, uuid_layout, change
):
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    foreign_uuid = "foreign-device" if uuid_layout else None
    other_uuid = "other-device" if uuid_layout else None
    new_uuid = "new-device" if uuid_layout else None
    foreign = await manager.bind(
        "FOREIGN", "192.168.5.20", device_uuid=foreign_uuid, create_firewall_rule=False
    )
    await manager.bind(
        "OTHER", "192.168.5.30", device_uuid=other_uuid, create_firewall_rule=False
    )
    primary = (
        f"cert_ip_binding:device:{foreign_uuid}"
        if foreign_uuid
        else "cert_ip_binding:FOREIGN"
    )
    prepare = manager._prepare_existing_binding

    async def change_after_plan(*args, **kwargs):
        result = await prepare(*args, **kwargs)
        if change == "reverse":
            await native_store.set_durable(
                "ip_cert_binding:192.168.5.20",
                {"certificate_serial": "OTHER", "device_uuid": other_uuid},
            )
        else:
            await native_store.set_durable(
                primary,
                foreign.model_copy(update={"binding_id": "new-version"}).model_dump(
                    mode="json"
                ),
            )
        return result

    monkeypatch.setattr(manager, "_prepare_existing_binding", change_after_plan)
    unbind, unbind_uuid = AsyncMock(wraps=manager.unbind), AsyncMock(
        wraps=manager.unbind_by_uuid
    )
    monkeypatch.setattr(manager, "unbind", unbind)
    monkeypatch.setattr(manager, "unbind_by_uuid", unbind_uuid)
    with pytest.raises(NetworkError):
        await manager.bind(
            "NEW", "192.168.5.20", device_uuid=new_uuid, create_firewall_rule=False
        )
    unbind.assert_not_awaited()
    unbind_uuid.assert_not_awaited()
    assert await native_store.redis_backend.get(primary) is not None
    assert await native_store.file_backend.get(primary) is not None


@pytest.mark.parametrize(
    "owner",
    [
        False,
        {},
        {"device_uuid": 1, "certificate_serial": "FOREIGN"},
        {"device_uuid": None, "certificate_serial": None},
    ],
)
async def test_malformed_reverse_is_not_free_occupancy(
    native_store, monkeypatch, owner
):
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    await manager.bind(
        "OWN", "192.168.5.8", device_uuid="own-device", create_firewall_rule=False
    )
    await native_store.set_durable("ip_cert_binding:192.168.5.20", owner)
    before = [
        deepcopy(backend.store)
        for backend in (native_store.redis_backend, native_store.file_backend)
    ]
    with pytest.raises(NetworkError):
        await manager.bind(
            "OWN", "192.168.5.20", device_uuid="own-device", create_firewall_rule=False
        )
    assert [
        backend.store
        for backend in (native_store.redis_backend, native_store.file_backend)
    ] == before
