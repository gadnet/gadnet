from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.auth.models import User
from api.auth.webauthn.manager import webauthn_manager

_MEMBER = User(
    username="kid",
    full_name="Kid",
    email="kid@gadnet.local",
    hashed_password="",
    roles=["user"],
)


async def _selection(**kwargs) -> dict:
    with patch.object(webauthn_manager, "_check_rate_limit", AsyncMock()), patch(
        "api.auth.webauthn.manager.db"
    ) as db:
        db.get = AsyncMock(return_value=None)
        db.set = AsyncMock(return_value=True)
        db.get_user_safe = AsyncMock(return_value=None)
        with patch.object(
            webauthn_manager, "_get_user_credentials", AsyncMock(return_value=[])
        ):
            options = await webauthn_manager.generate_registration_options(
                _MEMBER, **kwargs
            )
    return options["authenticatorSelection"]


@pytest.mark.asyncio
async def test_member_enrolment_requires_a_resident_key():
    sel = await _selection(require_discoverable=True)
    assert sel["residentKey"] == "required"
    assert sel["requireResidentKey"] is True
    assert sel["userVerification"] == "required"


@pytest.mark.asyncio
async def test_default_user_registration_is_unchanged():
    sel = await _selection()
    assert sel["residentKey"] == "preferred"
    assert sel["requireResidentKey"] is False
