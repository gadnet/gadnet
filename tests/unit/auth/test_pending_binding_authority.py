from copy import deepcopy
from unittest.mock import AsyncMock

import pytest
from tests.unit.auth.test_transition_token_persistence import (
    native_store as native_store,  # noqa: PLC0414
)

from api.certificates.network import ip_binding
from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware

TARGET = "192.168.5.20"


async def _pending_setup(database, monkeypatch, device_uuid, existing=True):
    from api.certificates import network
    from api.core import database as db_module

    monkeypatch.setattr(db_module, "_db_instance", database)
    monkeypatch.setattr(ip_binding, "_get_db", lambda: database)
    manager = ip_binding.CertificateIPBindingManager()
    monkeypatch.setattr(network, "cert_ip_binding_manager", manager)
    if existing:
        await manager.bind(
            "OWN",
            "192.168.5.8",
            device_uuid=device_uuid,
            username="admin",
            zone="admin",
            create_firewall_rule=False,
        )
    await database.set_durable(
        f"ip_cert_binding:{TARGET}",
        {
            "certificate_serial": "OWN",
            "device_uuid": device_uuid,
            "pending_transition": True,
        },
    )
    await database.set_durable(
        "admin_static_ip:OWN", {"certificate_serial": "OWN", "ip_address": TARGET}
    )
    await database.set_durable(
        f"static_ip_cert:{TARGET}", {"certificate_serial": "OWN"}
    )
    monkeypatch.setattr(
        manager, "_create_firewall_rule", AsyncMock(return_value="new-rule")
    )
    return manager


@pytest.mark.parametrize("device_uuid", [None, "device-a"])
@pytest.mark.parametrize("existing", [False, True])
async def test_pending_marker_cannot_mutate_binding_without_request_proof(
    native_store, monkeypatch, device_uuid, existing
):
    await _pending_setup(native_store, monkeypatch, device_uuid, existing)
    before = [
        deepcopy(b.store)
        for b in (native_store.redis_backend, native_store.file_backend)
    ]
    middleware = AdminCertificateMiddleware.__new__(AdminCertificateMiddleware)
    assert await middleware._check_pending_transition(TARGET) is None
    assert [
        b.store for b in (native_store.redis_backend, native_store.file_backend)
    ] == before


@pytest.mark.parametrize("device_uuid", [None, "device-a"])
@pytest.mark.parametrize("flag", [True, False, 1, "pending", None])
async def test_pending_marker_is_not_returned_as_active_identifiers(
    native_store, monkeypatch, device_uuid, flag
):
    manager = await _pending_setup(native_store, monkeypatch, device_uuid)
    marker = await native_store.get(f"ip_cert_binding:{TARGET}")
    marker["pending_transition"] = flag
    await native_store.set_durable(f"ip_cert_binding:{TARGET}", marker)
    assert await manager.get_identifiers_for_ip(TARGET) == {
        "device_uuid": None,
        "certificate_serial": None,
    }


async def _authorized_request(database, monkeypatch, device_uuid, *, same_ip=False):
    from fastapi import Request

    from api.auth.models import User

    manager = await _pending_setup(database, monkeypatch, device_uuid)
    key = (
        f"cert_ip_binding:device:{device_uuid}"
        if device_uuid
        else "cert_ip_binding:OWN"
    )
    row = await database.get(key)
    row.update(
        user_uuid="account-a", firewall_rule_id="existing-rule", two_fa_verified=True
    )
    if same_ip:
        row["ip_address"] = TARGET
    await database.set_durable(key, row)
    user = User(
        uuid="account-a",
        username="admin",
        full_name="Admin",
        email="admin@example.test",
        hashed_password="test-only",
        roles=["admin"],
    )
    monkeypatch.setattr(
        database, "get_user_safe", AsyncMock(return_value=user.model_dump())
    )
    firewall = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_update_firewall_rule", firewall)
    middleware = AdminCertificateMiddleware.__new__(AdminCertificateMiddleware)
    monkeypatch.setattr(
        middleware, "_verify_bound_transport", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(middleware, "_check_revocation", AsyncMock(return_value=False))
    request = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/admin/x",
            "headers": [],
            "client": (TARGET, 1),
        }
    )
    return manager, middleware, request, key, firewall


@pytest.mark.parametrize("device_uuid", [None, "device-a"])
@pytest.mark.parametrize("omit_uuid", [False, True])
@pytest.mark.parametrize("same_ip", [False, True])
async def test_owned_authenticated_pending_binding_can_move(
    native_store, monkeypatch, device_uuid, omit_uuid, same_ip
):
    manager, middleware, request, key, firewall = await _authorized_request(
        native_store, monkeypatch, device_uuid, same_ip=same_ip
    )
    if omit_uuid:
        marker = await native_store.get(f"ip_cert_binding:{TARGET}")
        marker.pop("device_uuid")
        await native_store.set_durable(f"ip_cert_binding:{TARGET}", marker)
    result = await middleware._check_pending_transition(TARGET, request)
    expected = {"certificate_serial": "OWN", "device_uuid": device_uuid}
    assert result == expected
    assert (
        await native_store.confirm_durable_value(f"ip_cert_binding:{TARGET}", expected)
        is True
    )
    row = await native_store.get(key)
    assert row["ip_address"] == TARGET
    assert row["two_fa_verified"] is True and row["user_uuid"] == "account-a"
    assert await native_store.confirm_durable_value(key, row) is True
    if not same_ip:
        firewall.assert_awaited_once()
        assert (
            await native_store.confirm_durable_value(
                "ip_cert_binding:192.168.5.8", None
            )
            is True
        )
    else:
        firewall.assert_not_awaited()
    middleware._verify_bound_transport.assert_awaited_once()


@pytest.mark.parametrize("device_uuid", [None, "device-a"])
@pytest.mark.parametrize(
    "defect",
    [
        "no-static",
        "static-foreign",
        "reverse-divergence",
        "missing-primary",
        "primary-divergence",
        "expired",
        "naive-expiry",
        "wrong-device",
        "no-user",
        "unknown-account-identity",
        "wrong-zone",
        "no-account",
        "member",
        "inactive",
        "replaced-account",
        "revoked",
        "transport-denied",
    ],
)
async def test_unproven_pending_binding_does_not_move_authority(
    native_store, monkeypatch, device_uuid, defect
):
    from datetime import UTC, datetime, timedelta

    from starlette.responses import Response

    manager, middleware, request, key, firewall = await _authorized_request(
        native_store, monkeypatch, device_uuid
    )
    if defect == "no-static":
        await native_store.delete_durable("admin_static_ip:OWN")
    if defect == "static-foreign":
        await native_store.set_durable(
            f"static_ip_cert:{TARGET}", {"certificate_serial": "OTHER"}
        )
    if defect == "reverse-divergence":
        await native_store.file_backend.delete(f"ip_cert_binding:{TARGET}")
    if defect == "missing-primary":
        await native_store.file_backend.delete(key)
    if defect == "primary-divergence":
        row = await native_store.get(key)
        row["username"] = "other"
        await native_store.file_backend.set(key, row)
    if defect in (
        "expired",
        "naive-expiry",
        "no-user",
        "unknown-account-identity",
        "wrong-zone",
    ):
        row = await native_store.get(key)
        if defect == "expired":
            row["expires_at"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
        if defect == "naive-expiry":
            row["expires_at"] = (datetime.now() + timedelta(hours=1)).isoformat()
        if defect == "no-user":
            row["username"] = None
        if defect == "unknown-account-identity":
            row["user_uuid"] = None
        if defect == "wrong-zone":
            row["zone"] = "guest"
        await native_store.set_durable(key, row)
    if defect == "wrong-device":
        marker = await native_store.get(f"ip_cert_binding:{TARGET}")
        marker["device_uuid"] = "other-device"
        await native_store.set_durable(f"ip_cert_binding:{TARGET}", marker)
    if defect in ("no-account", "member", "inactive", "replaced-account"):
        user = await native_store.get_user_safe("admin")
        if defect == "member":
            user["roles"] = ["user"]
        if defect == "inactive":
            user["is_active"] = False
        if defect == "replaced-account":
            user["uuid"] = "other-account"
        native_store.get_user_safe.return_value = (
            None if defect == "no-account" else user
        )
    if defect == "revoked":
        middleware._check_revocation.return_value = True
    if defect == "transport-denied":
        middleware._verify_bound_transport.return_value = Response(status_code=403)
    before = [
        deepcopy(b.store)
        for b in (native_store.redis_backend, native_store.file_backend)
    ]
    assert await middleware._check_pending_transition(TARGET, request) is None
    firewall.assert_not_awaited()
    assert [
        b.store for b in (native_store.redis_backend, native_store.file_backend)
    ] == before


@pytest.mark.parametrize("device_uuid", [None, "device-a"])
@pytest.mark.parametrize("change", ["version", "target", "reservation"])
async def test_pending_plan_is_rechecked_after_transport_proof(
    native_store, monkeypatch, device_uuid, change
):
    manager, middleware, request, key, firewall = await _authorized_request(
        native_store, monkeypatch, device_uuid
    )

    async def change_plan(*args):
        if change == "version":
            row = await native_store.get(key)
            row["binding_id"] = "new-version"
            await native_store.set_durable(key, row)
        if change == "target":
            await native_store.set_durable(
                f"ip_cert_binding:{TARGET}",
                {"certificate_serial": "OTHER", "device_uuid": None},
            )
        if change == "reservation":
            await native_store.set_durable(
                f"static_ip_cert:{TARGET}", {"certificate_serial": "OTHER"}
            )

    monkeypatch.setattr(middleware, "_verify_bound_transport", change_plan)
    assert await middleware._check_pending_transition(TARGET, request) is None
    firewall.assert_not_awaited()
    assert (await native_store.get(key))["ip_address"] == "192.168.5.8"


@pytest.mark.parametrize("device_uuid", [None, "device-a"])
async def test_authenticated_request_cannot_recreate_missing_primary(
    native_store, monkeypatch, device_uuid
):
    from fastapi import Request

    manager = await _pending_setup(
        native_store, monkeypatch, device_uuid, existing=False
    )
    middleware = AdminCertificateMiddleware.__new__(AdminCertificateMiddleware)
    request = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/admin/x",
            "headers": [],
            "client": (TARGET, 1),
        }
    )
    before = [
        deepcopy(b.store)
        for b in (native_store.redis_backend, native_store.file_backend)
    ]
    assert await middleware._check_pending_transition(TARGET, request) is None
    manager._create_firewall_rule.assert_not_awaited()
    assert [
        b.store for b in (native_store.redis_backend, native_store.file_backend)
    ] == before


@pytest.mark.parametrize("device_uuid", [None, "device-a"])
async def test_pending_move_holds_account_authority_until_firewall_finishes(
    native_store, monkeypatch, device_uuid
):
    import asyncio

    from api.auth.security_lock import account_lock

    manager, middleware, request, key, _ = await _authorized_request(
        native_store, monkeypatch, device_uuid
    )
    entered, release, demoted = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def move_rule(**kwargs):
        entered.set()
        await release.wait()
        return True

    monkeypatch.setattr(manager, "_update_firewall_rule", move_rule)
    remove = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_remove_firewall_rule", remove)

    async def demote():
        async with account_lock("admin"):
            demoted.set()
            user = await native_store.get_user_safe("admin")
            user["roles"] = ["user"]
            native_store.get_user_safe.return_value = user
            assert await manager.unbind("OWN") is True

    mutation = asyncio.create_task(
        middleware._check_pending_transition(TARGET, request)
    )
    retirement = None
    try:
        await asyncio.wait_for(entered.wait(), 2)
        retirement = asyncio.create_task(demote())
        await asyncio.sleep(0)
        assert not demoted.is_set()
        release.set()
        assert await asyncio.wait_for(mutation, 2) == {
            "device_uuid": device_uuid,
            "certificate_serial": "OWN",
        }
        await asyncio.wait_for(retirement, 2)
        assert await native_store.confirm_durable_value(key, None) is True
        remove.assert_awaited_once_with("existing-rule")
    finally:
        release.set()
        for task in (mutation, retirement):
            if task is not None and not task.done():
                task.cancel()
        await asyncio.gather(
            *(task for task in (mutation, retirement) if task is not None),
            return_exceptions=True,
        )


@pytest.mark.parametrize("device_uuid", [None, "device-a"])
@pytest.mark.parametrize("expired", [False, True])
async def test_ip_update_preserves_finite_lifetime_before_firewall(
    native_store, monkeypatch, device_uuid, expired
):
    from datetime import UTC, datetime, timedelta

    manager, _, _, key, firewall = await _authorized_request(
        native_store, monkeypatch, device_uuid
    )
    row = await native_store.get(key)
    row["expires_at"] = (
        datetime.now(UTC) + timedelta(seconds=-1 if expired else 5)
    ).isoformat()
    await native_store.set_durable(key, row)
    publish = AsyncMock(wraps=manager._publish_binding_ip_move)
    monkeypatch.setattr(manager, "_publish_binding_ip_move", publish)
    moved = await manager.update_ip(
        device_uuid or "OWN", TARGET, "uuid" if device_uuid else "cert"
    )
    assert moved is not expired
    if expired:
        firewall.assert_not_awaited()
        publish.assert_not_awaited()
    else:
        assert 0 < publish.await_args.args[1] <= 5


@pytest.mark.parametrize("device_uuid", [None, "device-a"])
async def test_ip_update_requires_old_reverse_retirement_ack(
    native_store, monkeypatch, device_uuid
):
    manager, _, _, _, _ = await _authorized_request(
        native_store, monkeypatch, device_uuid
    )
    delete = native_store.delete_matching_durable

    async def refuse_old_reverse(key, expected):
        if key == "ip_cert_binding:192.168.5.8":
            return False
        return await delete(key, expected)

    monkeypatch.setattr(native_store, "delete_matching_durable", refuse_old_reverse)
    assert (
        await manager.update_ip(
            device_uuid or "OWN", TARGET, "uuid" if device_uuid else "cert"
        )
        is False
    )
    assert (
        await native_store.confirm_durable_value(
            "ip_cert_binding:192.168.5.8",
            {"device_uuid": device_uuid, "certificate_serial": "OWN"},
        )
        is True
    )


@pytest.mark.parametrize("device_uuid", [None, "device-a"])
async def test_expiry_during_firewall_move_does_not_publish_grant(
    native_store, monkeypatch, device_uuid
):
    from datetime import UTC, datetime, timedelta

    manager, middleware, request, key, _ = await _authorized_request(
        native_store, monkeypatch, device_uuid
    )
    started_at = datetime.now(UTC)
    row = await native_store.get(key)
    row["expires_at"] = (started_at + timedelta(seconds=5)).isoformat()
    await native_store.set_durable(key, row)

    class Clock(datetime):
        current = started_at

        @classmethod
        def now(cls, _tz=None):
            return cls.current

    monkeypatch.setattr(ip_binding, "datetime", Clock)

    async def slow_firewall(**kwargs):
        Clock.current = started_at + timedelta(seconds=6)
        return True

    monkeypatch.setattr(manager, "_update_firewall_rule", slow_firewall)
    assert await middleware._check_pending_transition(TARGET, request) is None
    assert await native_store.confirm_durable_value(key, row) is True
    assert (await native_store.get(f"ip_cert_binding:{TARGET}"))[
        "pending_transition"
    ] is True
