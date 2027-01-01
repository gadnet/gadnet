#!/usr/bin/env python3

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.auth.session.manager import SessionStatus
from api.auth.tokens.manager import TokenManager


def _make_manager_and_token():
    tm = TokenManager()
    token = tm.create_token(
        {
            "sub": "admin",
            "username": "admin",
            "sid": "sess-1",
            "type": "access",
        }
    )
    return tm, token


@pytest.fixture
def active_user_db():
    db = AsyncMock()
    db.get_user_safe.return_value = {
        "username": "admin",
        "full_name": "Admin User",
        "email": "admin@example.com",
        "hashed_password": "x",
        "is_active": True,
        "roles": ["admin"],
    }
    return db


async def _no_revocations(token):
    return False


@pytest.mark.asyncio
async def test_token_rejected_when_user_blacklisted(active_user_db):
    tm, token = _make_manager_and_token()

    future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()

    async def mock_get(key):
        if key == "user_token_blacklist:admin":
            return {"reason": "security", "blacklisted_at": future}
        return None

    active_user_db.get.side_effect = mock_get

    session_mgr = AsyncMock()
    session_mgr.get_session.return_value = SimpleNamespace(status=SessionStatus.ACTIVE)

    with (
        patch("api.core.database.db", active_user_db),
        patch.object(tm, "is_token_revoked", side_effect=_no_revocations),
        patch.object(tm, "is_token_blacklisted", side_effect=_no_revocations),
        patch("api.auth.session.session_manager", session_mgr),
    ):
        result = await tm.validate_token(token, required_type="access")

    assert result is None


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [None, SessionStatus.REVOKED, SessionStatus.EXPIRED])
async def test_token_rejected_without_active_session(active_user_db, status):
    tm, token = _make_manager_and_token()

    async def mock_get(key):
        return None

    active_user_db.get.side_effect = mock_get

    session_mgr = AsyncMock()
    session_mgr.get_session.return_value = (
        SimpleNamespace(status=status) if status is not None else None
    )

    with (
        patch("api.core.database.db", active_user_db),
        patch.object(tm, "is_token_revoked", side_effect=_no_revocations),
        patch.object(tm, "is_token_blacklisted", side_effect=_no_revocations),
        patch("api.auth.session.session_manager", session_mgr),
    ):
        result = await tm.validate_token(token, required_type="access")

    assert result is None


@pytest.mark.asyncio
async def test_valid_token_passes(active_user_db):
    tm, token = _make_manager_and_token()

    async def mock_get(key):
        return None

    active_user_db.get.side_effect = mock_get

    session_mgr = AsyncMock()
    session_mgr.get_session.return_value = SimpleNamespace(status=SessionStatus.ACTIVE)

    with (
        patch("api.core.database.db", active_user_db),
        patch.object(tm, "is_token_revoked", side_effect=_no_revocations),
        patch.object(tm, "is_token_blacklisted", side_effect=_no_revocations),
        patch("api.auth.session.session_manager", session_mgr),
    ):
        result = await tm.validate_token(token, required_type="access")

    assert result is not None
    assert result["sub"] == "admin"
