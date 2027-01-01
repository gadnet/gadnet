#!/usr/bin/env python3

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest

from api.auth.session.manager import (
    EnhancedSessionManager,
    SessionInfo,
    SessionStatus,
)


def _active_session(session_id: str, user_id: str = "admin") -> SessionInfo:
    now = datetime.now(UTC)
    return SessionInfo(
        session_id=session_id,
        user_id=user_id,
        device_fingerprint=None,
        ip_address="192.168.1.7",
        user_agent="pytest",
        created_at=now.isoformat(),
        last_activity=now.isoformat(),
        expires_at=(now + timedelta(hours=8)).isoformat(),
        status=SessionStatus.ACTIVE,
        access_token_hash=f"ah-{session_id}",
        refresh_token_hash=f"rh-{session_id}",
        session_salt="salt",
    )


@pytest.fixture
def manager_with_three_sessions():
    mgr = EnhancedSessionManager()
    mgr.active_sessions.clear()
    mgr.user_sessions.clear()
    for sid in ("sess_old1", "sess_old2", "sess_new"):
        mgr.active_sessions[sid] = _active_session(sid)
    mgr.user_sessions["admin"] = {"sess_old1", "sess_old2", "sess_new"}
    return mgr


@pytest.mark.asyncio
async def test_revoke_other_user_sessions_keeps_live_session(
    manager_with_three_sessions,
):
    mgr = manager_with_three_sessions
    with patch(
        "api.auth.session.manager.db",
        AsyncMock(delete_confirmed=AsyncMock(return_value=True)),
    ):
        revoked = await mgr.revoke_other_user_sessions(
            "admin", keep_session_id="sess_new", reason="webauthn_reauth"
        )

    assert revoked == 2
    assert "sess_new" in mgr.active_sessions
    assert "sess_old1" not in mgr.active_sessions
    assert "sess_old2" not in mgr.active_sessions
    assert mgr.user_sessions["admin"] == {"sess_new"}


@pytest.mark.asyncio
async def test_revoke_other_user_sessions_noop_when_only_live_session(
    manager_with_three_sessions,
):
    mgr = manager_with_three_sessions
    mgr.active_sessions = {"sess_new": _active_session("sess_new")}
    mgr.user_sessions["admin"] = {"sess_new"}
    with patch("api.auth.session.manager.db", AsyncMock()):
        revoked = await mgr.revoke_other_user_sessions(
            "admin", keep_session_id="sess_new"
        )
    assert revoked == 0
    assert "sess_new" in mgr.active_sessions


@pytest.mark.asyncio
async def test_revoke_prior_webauthn_sessions_keeps_new_token_sid():
    from api.auth import endpoints

    sweep = AsyncMock(return_value=1)
    fake_session_manager = type("SM", (), {"revoke_other_user_sessions": sweep})()

    with (
        patch.object(
            endpoints.security_manager,
            "verify_jwt_token",
            return_value={"sid": "sess_new", "type": "access"},
        ),
        patch("api.auth.session.session_manager", fake_session_manager),
    ):
        await endpoints._revoke_prior_webauthn_sessions(
            "admin", "192.168.1.7", new_access_token="new.jwt.token"
        )

    sweep.assert_awaited_once()
    _, kwargs = sweep.call_args
    assert kwargs["keep_session_id"] == "sess_new"


@pytest.mark.asyncio
async def test_revoke_prior_webauthn_sessions_skips_when_sid_undecodable():
    from api.auth import endpoints

    sweep = AsyncMock(return_value=0)
    fake_session_manager = type("SM", (), {"revoke_other_user_sessions": sweep})()

    with (
        patch.object(endpoints.security_manager, "verify_jwt_token", return_value=None),
        patch("api.auth.session.session_manager", fake_session_manager),
    ):
        await endpoints._revoke_prior_webauthn_sessions(
            "admin", "192.168.1.7", new_access_token="bad.token"
        )

    sweep.assert_not_awaited()
