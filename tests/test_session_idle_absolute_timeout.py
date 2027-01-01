from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.auth.middleware import AuthenticationMiddleware
from api.auth.session.manager import (
    EnhancedSessionManager,
    SessionInfo,
    SessionStatus,
)
from api.core.exceptions import AuthenticationError


def test_lock_settings_available_without_access_cookie():
    middleware = AuthenticationMiddleware()
    assert middleware._is_exempt_path("/auth/session-config")
    assert not middleware._is_exempt_path("/auth/session-config-extra")


def _session(created_at: datetime) -> SessionInfo:
    now_iso = datetime.now(UTC).isoformat()
    return SessionInfo(
        session_id="sid-42",
        user_id="admin",
        device_fingerprint="dfp",
        ip_address="192.168.1.10",
        user_agent="pytest",
        created_at=created_at.isoformat(),
        last_activity=now_iso,
        expires_at=(created_at + timedelta(days=7)).isoformat(),
        status=SessionStatus.ACTIVE,
        access_token_hash="acc-hash",
        refresh_token_hash="ref-hash",
        session_salt="salt",
    )


def _cfg(absolute_seconds: int = 28800, idle_minutes: int = 60) -> MagicMock:
    cfg = MagicMock()
    cfg.security.SESSION_ABSOLUTE_TIMEOUT_SECONDS = absolute_seconds
    cfg.security.SESSION_TIMEOUT_MINUTES = idle_minutes
    cfg.security.REFRESH_SOFT_DESYNC_RECOVERY = True
    return cfg


def _run(mgr, session_info, *, idle_seconds=None, cfg=None):
    cfg = cfg or _cfg()

    async def _inner():
        with patch("api.auth.session.manager.security_manager") as sec, patch(
            "api.auth.session.manager.get_config", return_value=cfg
        ), patch.object(
            mgr, "_get_session", AsyncMock(return_value=session_info)
        ), patch.object(
            mgr, "_revoke_session_locked", AsyncMock(return_value=True)
        ) as revoke, patch.object(
            mgr, "_replay_rotated_tokens", AsyncMock(return_value=None)
        ):
            sec.verify_jwt_token.return_value = {"type": "refresh", "sid": "sid-42"}
            sec.log_security_event = AsyncMock()
            err = None
            try:
                await mgr.refresh_tokens(
                    "tok", "192.168.1.10", idle_seconds=idle_seconds
                )
            except AuthenticationError as e:  # noqa: PERF203
                err = e
            return revoke, sec, err

    return asyncio.run(_inner())


def test_absolute_timeout_revokes_and_rejects():
    mgr = EnhancedSessionManager()
    old = datetime.now(UTC) - timedelta(hours=9)
    revoke, sec, err = _run(mgr, _session(old), idle_seconds=0)

    assert isinstance(err, AuthenticationError)
    revoke.assert_awaited_once()
    assert revoke.await_args.args[1] == "absolute_timeout"
    sec.log_security_event.assert_awaited()
    assert sec.log_security_event.await_args.kwargs["event_type"] == (
        "session_absolute_timeout"
    )


def test_idle_timeout_revokes_and_rejects():
    mgr = EnhancedSessionManager()
    fresh = datetime.now(UTC)
    revoke, sec, err = _run(mgr, _session(fresh), idle_seconds=3601)

    assert isinstance(err, AuthenticationError)
    revoke.assert_awaited_once()
    assert revoke.await_args.args[1] == "idle_timeout"
    assert sec.log_security_event.await_args.kwargs["event_type"] == (
        "session_idle_timeout"
    )


def test_fresh_active_session_not_timed_out():
    mgr = EnhancedSessionManager()
    fresh = datetime.now(UTC)
    revoke, _sec, err = _run(mgr, _session(fresh), idle_seconds=30)

    assert isinstance(err, AuthenticationError)
    for call in revoke.await_args_list:
        assert call.args[1] not in ("idle_timeout", "absolute_timeout")


def test_missing_idle_header_still_enforces_absolute():
    mgr = EnhancedSessionManager()
    old = datetime.now(UTC) - timedelta(hours=9)
    revoke, _sec, err = _run(mgr, _session(old), idle_seconds=None)

    assert isinstance(err, AuthenticationError)
    assert revoke.await_args.args[1] == "absolute_timeout"


def test_a_disabled_account_gets_no_new_tokens():
    from api.infrastructure.security.crypto_utils import CryptoUtils

    mgr = EnhancedSessionManager()
    info = _session(datetime.now(UTC))
    mgr.active_sessions[info.session_id] = info
    info.refresh_token_hash = CryptoUtils.hash_string("tok", info.session_salt)
    db = MagicMock()
    db.delete = AsyncMock()
    db.get_user_safe = AsyncMock(
        return_value={
            "uuid": "u1",
            "username": "kid",
            "roles": ["user"],
            "is_active": False,
        }
    )
    with patch("api.auth.session.manager.db", db):
        revoke, sec, err = _run(mgr, info, idle_seconds=0)

    assert isinstance(err, AuthenticationError)
    assert revoke.await_args.args[1] == "account_disabled"
    sec.create_jwt_token.assert_not_called()
