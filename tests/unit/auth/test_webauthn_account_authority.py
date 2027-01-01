import asyncio
from unittest.mock import AsyncMock

import pytest
from tests.passkey_binding_fakes import confirmed_passkey_binding
from tests.unit.auth.test_transition_token_persistence import (
    native_store as native_store,  # noqa: PLC0414
)

from api.auth import endpoints
from api.auth.models import User
from api.auth.security_lock import account_lock
from api.registration.certificate._helpers import token_utils

ACCOUNT = {
    "uuid": "00000000-0000-4000-8000-000000000009",
    "username": "alice",
    "full_name": "Alice",
    "email": "alice@example.com",
    "hashed_password": "unused",
    "roles": ["admin"],
    "is_active": True,
}


@pytest.fixture
def publication(native_store, monkeypatch, tmp_path):
    from api.core import database

    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    monkeypatch.setattr(token_utils, "db", native_store)
    metadata = AsyncMock()
    monkeypatch.setattr(database, "db", metadata)
    manager = AsyncMock()
    manager.get_owned_binding.return_value = None
    manager.bind.side_effect = confirmed_passkey_binding
    manager.get_identifiers_for_ip.return_value = {}
    monkeypatch.setattr("api.certificates.network.cert_ip_binding_manager", manager)
    monkeypatch.setattr(
        "api.auth.services.passkey_device_identity.device_serial_for",
        AsyncMock(return_value="credential"),
    )
    monkeypatch.setattr(
        "api.auth.services.passkey_binding.refresh_current_grant",
        AsyncMock(return_value=False),
    )
    monkeypatch.setattr(
        "api.auth.services.passkey_rebind.provisioning_for",
        AsyncMock(
            return_value={
                "device_uuid": "credential",
                "cert_serial": "credential",
                "username": "alice",
                "client_ip": "192.168.5.8",
            }
        ),
    )
    return native_store, metadata, manager


@pytest.mark.parametrize(
    "row",
    [
        None,
        {**ACCOUNT, "is_active": False},
        {**ACCOUNT, "roles": ["user"]},
        {**ACCOUNT, "uuid": "recreated-account"},
        {**ACCOUNT, "username": "other"},
        {**ACCOUNT, "email": "invalid"},
        {},
        [],
    ],
)
async def test_unavailable_current_admin_cannot_publish(publication, row):
    store, metadata, manager = publication
    if row is not None:
        await store.set_durable("users:alice", row)
    out = {"previous": "must-not-be-queued"}
    await endpoints._handle_webauthn_zone_assignment(
        User(**ACCOUNT), "192.168.5.8", out, credential_id="credential"
    )
    manager.get_identifiers_for_ip.assert_not_awaited()
    manager.bind.assert_not_awaited()
    metadata.set_nx.assert_not_awaited()
    assert out == {}


@pytest.mark.parametrize("tagged", [False, True])
async def test_current_admin_can_publish(publication, tagged):
    store, metadata, manager = publication
    row = dict(ACCOUNT)
    if not tagged:
        row.pop("uuid")
    await store.set_durable("users:alice", row)
    out = {}
    await endpoints._handle_webauthn_zone_assignment(
        User(**row), "192.168.5.8", out, credential_id="credential"
    )
    manager.bind.assert_awaited_once()
    assert manager.bind.await_args.kwargs["user_uuid"] == (
        ACCOUNT["uuid"] if tagged else None
    )
    metadata.set_nx.assert_awaited_once()
    assert out["username"] == "alice"
    assert out.get("user_uuid") == (ACCOUNT["uuid"] if tagged else None)


async def test_waiting_publication_observes_role_withdrawal(publication):
    store, metadata, manager = publication
    await store.set_durable("users:alice", ACCOUNT)
    out = {}
    async with account_lock("alice"):
        waiting = asyncio.create_task(
            endpoints._handle_webauthn_zone_assignment(
                User(**ACCOUNT), "192.168.5.8", out, credential_id="credential"
            )
        )
        await asyncio.sleep(0)
        await store.set_durable("users:alice", {**ACCOUNT, "roles": ["user"]})
    await asyncio.wait_for(waiting, 2)
    manager.bind.assert_not_awaited()
    assert out == {}


async def test_withdrawal_waits_for_inflight_publication(publication):
    store, metadata, manager = publication
    await store.set_durable("users:alice", ACCOUNT)
    entered, release, withdrawn = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def bind(**kwargs):
        entered.set()
        await release.wait()
        assert not withdrawn.is_set()

    async def withdraw():
        async with account_lock("alice"):
            withdrawn.set()
            await store.set_durable("users:alice", {**ACCOUNT, "roles": ["user"]})

    manager.bind.side_effect = bind
    publishing = asyncio.create_task(
        endpoints._handle_webauthn_zone_assignment(
            User(**ACCOUNT), "192.168.5.8", {}, credential_id="credential"
        )
    )
    await asyncio.wait_for(entered.wait(), 2)
    withdrawal = asyncio.create_task(withdraw())
    try:
        await asyncio.sleep(0.03)
        assert not withdrawn.is_set()
    finally:
        release.set()
        await asyncio.wait_for(asyncio.gather(publishing, withdrawal), 2)
    assert withdrawn.is_set()


async def test_account_lookup_error_cannot_publish(publication, monkeypatch):
    store, metadata, manager = publication
    monkeypatch.setattr(
        store, "get_user_safe", AsyncMock(side_effect=RuntimeError("lookup failed"))
    )
    out = {"previous": "must-not-be-queued"}
    await endpoints._handle_webauthn_zone_assignment(
        User(**ACCOUNT), "192.168.5.8", out, credential_id="credential"
    )
    manager.get_identifiers_for_ip.assert_not_awaited()
    metadata.set_nx.assert_not_awaited()
    assert out == {}


async def test_failed_publication_clears_deferred_target(publication):
    store, metadata, manager = publication
    await store.set_durable("users:alice", ACCOUNT)
    manager.bind.side_effect = RuntimeError("publication failed")
    out = {}
    await endpoints._handle_webauthn_zone_assignment(
        User(**ACCOUNT), "192.168.5.8", out, credential_id="credential"
    )
    manager.bind.assert_awaited_once()
    assert out == {}


async def test_deferred_publication_refuses_recreated_account(publication, monkeypatch):
    from api.auth.services.zone_assigner import zone_assigner
    from api.registration.certificate.verification_routes import _run_admin_provisioning

    store, metadata, manager = publication
    await store.set_durable("users:alice", ACCOUNT)
    out = {}
    await endpoints._handle_webauthn_zone_assignment(
        User(**ACCOUNT), "192.168.5.8", out, credential_id="credential"
    )
    assert out
    await store.set_durable("users:alice", {**ACCOUNT, "uuid": "recreated-account"})
    assign = AsyncMock()
    monkeypatch.setattr(zone_assigner, "assign_admin_device", assign)
    purge, transition = AsyncMock(), AsyncMock()
    monkeypatch.setattr(
        "api.certificates.network.rebind_cleanup.purge_for_caller", purge
    )
    monkeypatch.setattr(
        "api.registration.certificate.verification_routes.handle_vlan_transition",
        transition,
    )
    await _run_admin_provisioning(**out, is_on_setup_ap=False)
    assign.assert_not_awaited()
    purge.assert_not_awaited()
    transition.assert_not_awaited()
