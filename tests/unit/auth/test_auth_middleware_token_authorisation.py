from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.auth.constants import HOUSEHOLD_SESSION_SCOPE, SESSION_SCOPE_CLAIM
from api.auth.middleware import AuthenticationMiddleware


def _security(*, signature_ok: bool = True, validated: dict | None = None):
    sec = MagicMock()
    sec.verify_jwt_token.return_value = {"sub": "kid"} if signature_ok else None
    sec.validate_jwt_token = AsyncMock(return_value=validated)
    return sec


async def _authorise(sec) -> dict | None:
    with patch("api.auth.middleware._get_security_manager", return_value=sec):
        return await AuthenticationMiddleware._authorise_jwt("tok", "dfp")


@pytest.mark.asyncio
async def test_a_revoked_token_is_refused_although_its_signature_is_valid():
    sec = _security(validated=None)
    assert await _authorise(sec) is None
    sec.validate_jwt_token.assert_awaited_once_with("tok", "access")


@pytest.mark.asyncio
async def test_the_device_binding_is_still_checked_first():
    sec = _security(signature_ok=False, validated={"sub": "kid"})
    assert await _authorise(sec) is None
    sec.verify_jwt_token.assert_called_once_with("tok", "dfp")
    sec.validate_jwt_token.assert_not_awaited()


@pytest.mark.asyncio
async def test_the_validated_claims_are_used_with_roles_as_stored_now():
    validated = {"sub": "parent", "roles": ["user"]}
    sec = _security(validated=validated)
    assert await _authorise(sec) is validated


@pytest.mark.asyncio
async def test_a_household_listener_session_is_refused_even_for_an_admin():
    sec = _security(
        validated={
            "sub": "parent",
            "roles": ["user", "admin"],
            SESSION_SCOPE_CLAIM: HOUSEHOLD_SESSION_SCOPE,
        }
    )
    assert await _authorise(sec) is None
