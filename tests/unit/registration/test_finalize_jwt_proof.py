from __future__ import annotations

import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.auth.tokens import token_manager
from api.registration.certificate import core_routes

_UUID = str(uuid.uuid4())


def _user(roles: list[str]) -> dict:
    return {
        "uuid": _UUID,
        "username": "owner",
        "email": "owner@gadnet.local",
        "full_name": "Owner",
        "hashed_password": "",
        "roles": roles,
        "is_active": True,
    }


def _request(token: str | None):
    cookies = {"gadnet_access_token": token} if token else {}
    return SimpleNamespace(cookies=cookies)


def _token(**extra) -> str:
    data = {"sub": _UUID, "username": "owner", "roles": ["admin"], "type": "access"}
    data.update(extra)
    return token_manager.create_token(data)


@pytest.fixture
def store():
    user = {"row": _user(["admin"])}

    async def _get_user_safe(identifier):
        return user["row"] if identifier in (_UUID, "owner") else None

    with (
        patch.object(core_routes.db, "get_user_safe", side_effect=_get_user_safe),
        patch.object(core_routes.db, "get", AsyncMock(return_value=None)),
        patch.object(token_manager, "is_token_revoked", AsyncMock(return_value=False)),
        patch.object(
            token_manager, "is_token_blacklisted", AsyncMock(return_value=False)
        ),
    ):
        yield user


def test_validator_method_exists():
    assert callable(getattr(token_manager, "validate_token", None))
    assert not hasattr(token_manager, "decode_access_token")


@pytest.mark.asyncio
async def test_valid_admin_cookie_yields_username(store):
    username, reason = await core_routes._username_from_access_cookie(
        _request(_token())
    )
    assert (username, reason) == ("owner", None)


@pytest.mark.asyncio
async def test_username_comes_from_the_stored_record_not_the_claim(store):
    username, _ = await core_routes._username_from_access_cookie(
        _request(_token(username="someone-else"))
    )
    assert username == "owner"


@pytest.mark.asyncio
async def test_garbage_cookie_is_decode_failed(store):
    assert await core_routes._username_from_access_cookie(_request("not-a-jwt")) == (
        None,
        "decode_failed",
    )


@pytest.mark.asyncio
async def test_absent_cookie(store):
    assert await core_routes._username_from_access_cookie(_request(None)) == (
        None,
        "absent",
    )


@pytest.mark.asyncio
async def test_member_token_is_refused(store):
    store["row"] = _user(["user"])
    assert await core_routes._username_from_access_cookie(
        _request(_token(roles=["user"]))
    ) == (None, "not_admin")


@pytest.mark.asyncio
async def test_roles_are_read_fresh_not_from_the_claim(store):
    store["row"] = _user(["user"])
    assert await core_routes._username_from_access_cookie(_request(_token())) == (
        None,
        "not_admin",
    )


@pytest.mark.asyncio
async def test_resolve_setup_username_prefers_the_cookie_over_ip_proof(store):
    assert (
        await core_routes._resolve_setup_username(_request(_token()), "192.0.2.205")
        == "owner"
    )
