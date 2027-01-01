import asyncio
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from starlette.requests import Request
from tests.unit.auth.test_transition_token_persistence import (
    native_store as native_store,  # noqa: PLC0414
)

from api.auth import endpoints
from api.auth.models import User
from api.auth.security_lock import account_lock
from api.core.exceptions import AuthenticationError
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
def session(native_store, monkeypatch, tmp_path):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    monkeypatch.setattr(token_utils, "db", native_store)
    tokens = SimpleNamespace(
        access_token="access",
        refresh_token="refresh",
        token_type="bearer",
        expires_in=900,
    )
    mint = AsyncMock(return_value=tokens)
    security = SimpleNamespace(create_tokens=mint, log_security_event=AsyncMock())
    monkeypatch.setattr(endpoints, "security_manager", security)
    revoke, proof, announce = AsyncMock(), AsyncMock(), AsyncMock()
    monkeypatch.setattr(endpoints, "_revoke_prior_webauthn_sessions", revoke)
    monkeypatch.setattr("api.auth.fresh_proof.record_fresh_proof", proof)
    monkeypatch.setattr(
        "api.auth.services.admin_alerts.announce_admin_sign_in", announce
    )
    request = Request({"type": "http", "headers": [(b"user-agent", b"test")]})
    return native_store, mint, revoke, proof, announce, request


async def issue(session, user=None, **kwargs):
    return await endpoints._create_webauthn_success_response(
        user or User(**ACCOUNT),
        session[-1],
        "192.168.5.8",
        "credential",
        time.time(),
        **kwargs
    )


@pytest.mark.parametrize(
    "row",
    [
        None,
        {**ACCOUNT, "is_active": False},
        {**ACCOUNT, "uuid": "recreated-account"},
        {**ACCOUNT, "username": "other"},
        {**ACCOUNT, "email": "invalid"},
        {**ACCOUNT, "roles": ["root"]},
        {},
        [],
        "invalid",
    ],
)
async def test_unavailable_account_never_mints_webauthn_session(session, row):
    store, mint, revoke, proof, announce, request = session
    if row is not None:
        await store.set_durable("users:alice", row)
    with pytest.raises(AuthenticationError):
        await issue(session)
    mint.assert_not_awaited()
    revoke.assert_not_awaited()
    proof.assert_not_awaited()
    announce.assert_not_awaited()


@pytest.mark.parametrize("roles", [["user"], ["admin"], ["operator"], []])
async def test_webauthn_mints_with_current_roles(session, roles):
    store, mint, revoke, proof, announce, request = session
    await store.set_durable("users:alice", {**ACCOUNT, "roles": roles})
    response = await issue(session, extra_claims={"session_scope": "household"})
    assert response.status_code == 200
    assert mint.await_args.args[0].roles == roles
    assert mint.await_args.kwargs["extra_claims"]["session_scope"] == "household"
    assert announce.await_args.args[0].roles == roles


async def test_waiting_mint_observes_disable(session):
    store, mint, revoke, proof, announce, request = session
    await store.set_durable("users:alice", ACCOUNT)
    async with account_lock("alice"):
        waiting = asyncio.create_task(issue(session))
        await asyncio.sleep(0)
        await store.set_durable("users:alice", {**ACCOUNT, "is_active": False})
    with pytest.raises(AuthenticationError):
        await asyncio.wait_for(waiting, 2)
    mint.assert_not_awaited()


async def test_withdrawal_waits_for_mint_and_proof(session):
    store, mint, revoke, proof, announce, request = session
    await store.set_durable("users:alice", ACCOUNT)
    entered, release, withdrawn = asyncio.Event(), asyncio.Event(), asyncio.Event()
    tokens = mint.return_value

    async def create(*args, **kwargs):
        entered.set()
        await release.wait()
        assert not withdrawn.is_set()
        return tokens

    async def withdraw():
        async with account_lock("alice"):
            assert proof.await_count == 1
            withdrawn.set()
            await store.set_durable("users:alice", {**ACCOUNT, "is_active": False})

    mint.side_effect = create
    issuing = asyncio.create_task(issue(session))
    await asyncio.wait_for(entered.wait(), 2)
    withdrawal = asyncio.create_task(withdraw())
    try:
        await asyncio.sleep(0.03)
        assert not withdrawn.is_set()
    finally:
        release.set()
        response, _ = await asyncio.wait_for(asyncio.gather(issuing, withdrawal), 2)
    assert response.status_code == 200
    assert withdrawn.is_set()


async def test_legacy_account_uses_current_identity_in_response(session):
    import json

    store, mint, revoke, proof, announce, request = session
    row = dict(ACCOUNT)
    row.pop("uuid")
    await store.set_durable("users:alice", row)
    response = await issue(session, user=User(**row))
    current = mint.await_args.args[0]
    assert "uuid" not in current.model_fields_set
    assert json.loads(response.body)["user_id"] == current.uuid
    assert any(
        cookie.startswith("gadnet_access_token=access")
        for cookie in response.headers.getlist("set-cookie")
    )


async def test_lookup_error_never_mints_or_records_fresh_proof(session, monkeypatch):
    store, mint, revoke, proof, announce, request = session
    monkeypatch.setattr(
        store,
        "get_user_safe",
        AsyncMock(side_effect=RuntimeError("lookup unavailable")),
    )
    with pytest.raises(RuntimeError, match="lookup unavailable"):
        await issue(session)
    mint.assert_not_awaited()
    proof.assert_not_awaited()


async def test_mint_error_releases_account_lock_without_fresh_proof(session):
    store, mint, revoke, proof, announce, request = session
    await store.set_durable("users:alice", ACCOUNT)
    mint.side_effect = RuntimeError("mint unavailable")
    with pytest.raises(RuntimeError, match="mint unavailable"):
        await issue(session)
    async with account_lock("alice"):
        proof.assert_not_awaited()
        revoke.assert_not_awaited()


@pytest.mark.parametrize("roles", [["user"], ["admin"]])
async def test_native_token_manager_receives_current_session_authority(
    session, monkeypatch, roles
):
    from api.auth.session import session_manager
    from api.auth.tokens.manager import TokenManager

    store, mint, revoke, proof, announce, request = session
    await store.set_durable("users:alice", {**ACCOUNT, "roles": roles})
    create = AsyncMock(
        return_value=("access", "refresh", SimpleNamespace(session_id="fresh-session"))
    )
    monkeypatch.setattr(session_manager, "create_session", create)
    monkeypatch.setattr(
        endpoints.security_manager, "create_tokens", TokenManager().create_tokens
    )
    response = await issue(session)
    assert response.status_code == 200
    assert create.await_args.kwargs["user_roles"] == roles
    assert create.await_args.kwargs["user_uuid"] == ACCOUNT["uuid"]
    assert create.await_args.kwargs["extra_claims"]["2fa_verified"] is True
