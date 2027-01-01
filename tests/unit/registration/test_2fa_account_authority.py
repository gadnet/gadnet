from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.auth import tokens
from api.core.exceptions import AuthenticationError
from api.registration.certificate._helpers import token_utils

ACCOUNT = {
    "uuid": "00000000-0000-4000-8000-000000000009",
    "username": "alice",
    "full_name": "Alice",
    "email": "alice@example.com",
    "hashed_password": "x",
    "roles": ["admin"],
    "is_active": True,
}


@pytest.fixture
def issuer(monkeypatch, tmp_path):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    store = SimpleNamespace(get_user_safe=AsyncMock(return_value=dict(ACCOUNT)))
    mint = AsyncMock(
        return_value=SimpleNamespace(
            access_token="access",
            refresh_token="refresh",
            expires_in=600,
        )
    )
    monkeypatch.setattr(token_utils, "db", store)
    monkeypatch.setattr(tokens.token_manager, "create_tokens", mint)
    return store, mint


@pytest.mark.parametrize(
    "row",
    [
        pytest.param(None, id="missing"),
        pytest.param({**ACCOUNT, "is_active": False}, id="disabled"),
        pytest.param({**ACCOUNT, "username": "other"}, id="mismatched"),
        pytest.param({}, id="empty"),
        pytest.param([], id="list"),
        pytest.param("invalid", id="text"),
        pytest.param({**ACCOUNT, "email": "invalid"}, id="invalid_email"),
        pytest.param({**ACCOUNT, "roles": ["root"]}, id="invalid_roles"),
    ],
)
async def test_2fa_refuses_unavailable_account(issuer, row):
    store, mint = issuer
    store.get_user_safe.return_value = row
    with pytest.raises(AuthenticationError):
        await token_utils.create_2fa_complete_response(
            "alice",
            ["admin"],
            "192.168.5.10",
            "SERIAL",
            "webauthn",
        )
    mint.assert_not_awaited()


@pytest.mark.parametrize(
    "stored_roles, caller_roles",
    [
        (["user"], ["admin"]),
        (["admin"], ["user"]),
        (["admin"], ["admin"]),
        ([], ["admin"]),
    ],
)
async def test_2fa_uses_current_account_identity_and_roles(
    issuer, stored_roles, caller_roles
):
    store, mint = issuer
    store.get_user_safe.return_value = {**ACCOUNT, "roles": stored_roles}
    response, returned = await token_utils.create_2fa_complete_response(
        "alice",
        caller_roles,
        "192.168.5.10",
        "SERIAL",
        "webauthn",
    )
    assert response.status_code == 200
    assert returned is mint.return_value
    user = mint.await_args.kwargs["user"]
    assert user.uuid == ACCOUNT["uuid"] and user.username == "alice"
    assert user.roles == stored_roles
    assert mint.await_args.kwargs["extra_claims"]["2fa_verified"] is True


async def test_2fa_user_lookup_error_never_mints(issuer):
    store, mint = issuer
    store.get_user_safe.side_effect = RuntimeError("lookup unavailable")
    with pytest.raises(RuntimeError, match="lookup unavailable"):
        await token_utils.create_2fa_complete_response(
            "alice",
            ["admin"],
            "192.168.5.10",
            "SERIAL",
            "webauthn",
        )
    mint.assert_not_awaited()


async def test_2fa_waiting_for_account_observes_withdrawal(issuer):
    import asyncio

    from api.auth.security_lock import account_lock

    store, mint = issuer
    waiting = None
    try:
        async with account_lock("alice"):
            waiting = asyncio.create_task(
                token_utils.create_2fa_complete_response(
                    "alice",
                    ["admin"],
                    "192.168.5.10",
                    "SERIAL",
                    "webauthn",
                )
            )
            await asyncio.sleep(0)
            read_waited = store.get_user_safe.await_count == 0
            store.get_user_safe.return_value = {**ACCOUNT, "is_active": False}
        with pytest.raises(AuthenticationError):
            await asyncio.wait_for(waiting, 2)
        assert read_waited
        mint.assert_not_awaited()
    finally:
        if waiting is not None:
            if not waiting.done():
                waiting.cancel()
            await asyncio.gather(waiting, return_exceptions=True)


async def test_account_withdrawal_waits_for_inflight_2fa_mint(issuer):
    import asyncio

    from api.auth.security_lock import account_lock

    store, mint = issuer
    started, release, withdrawn = asyncio.Event(), asyncio.Event(), asyncio.Event()
    response = mint.return_value

    async def blocked_mint(**kwargs):
        started.set()
        await release.wait()
        return response

    async def withdraw():
        async with account_lock("alice"):
            store.get_user_safe.return_value = {**ACCOUNT, "is_active": False}
            withdrawn.set()

    mint.side_effect = blocked_mint
    issuance = asyncio.create_task(
        token_utils.create_2fa_complete_response(
            "alice",
            ["admin"],
            "192.168.5.10",
            "SERIAL",
            "webauthn",
        )
    )
    mutation = None
    try:
        await asyncio.wait_for(started.wait(), 2)
        mutation = asyncio.create_task(withdraw())
        await asyncio.sleep(0)
        mutation_waited = not withdrawn.is_set()
        release.set()
        assert (await asyncio.wait_for(issuance, 2))[0].status_code == 200
        await asyncio.wait_for(mutation, 2)
        assert mutation_waited and withdrawn.is_set()
    finally:
        release.set()
        for task in (issuance, mutation):
            if task is not None:
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)
