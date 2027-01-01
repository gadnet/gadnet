#!/usr/bin/env python3

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from tests.fingerprint_storage import fingerprint_db

from api.auth.session.manager import EnhancedSessionManager


def _session_store():
    store = fingerprint_db()
    store.zadd = AsyncMock(return_value=True)
    return store


@pytest.mark.asyncio
async def test_create_session_emits_session_created_audit_event():
    mgr = EnhancedSessionManager()
    mgr.active_sessions.clear()
    mgr.user_sessions.clear()

    audit = AsyncMock()

    with (
        patch.object(mgr, "_find_duplicate_session", AsyncMock(return_value=None)),
        patch.object(mgr, "_enforce_session_limits", AsyncMock()),
        patch(
            "api.auth.session.manager.security_manager.create_jwt_token",
            MagicMock(return_value="jwt-token"),
        ),
        patch("api.auth.session.manager.db", _session_store()),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            audit,
        ),
    ):
        access, refresh, info = await mgr.create_session(
            user_id="admin",
            user_roles=["admin"],
            device_fingerprint="fp",
            ip_address="192.168.1.9",
            user_agent="pytest",
        )

    assert access and refresh and info is not None

    emitted = [c.kwargs.get("event_type") for c in audit.await_args_list]
    assert "session_created" in emitted, (
        f"create_session must emit a session_* event so the sessions SSE channel "
        f"fires; got {emitted}"
    )
    session_call = next(
        c
        for c in audit.await_args_list
        if c.kwargs.get("event_type") == "session_created"
    )
    assert session_call.kwargs["event_type"].startswith("session_")


@pytest.mark.asyncio
async def test_create_session_audit_failure_does_not_break_login():
    mgr = EnhancedSessionManager()
    mgr.active_sessions.clear()
    mgr.user_sessions.clear()

    with (
        patch.object(mgr, "_find_duplicate_session", AsyncMock(return_value=None)),
        patch.object(mgr, "_enforce_session_limits", AsyncMock()),
        patch(
            "api.auth.session.manager.security_manager.create_jwt_token",
            MagicMock(return_value="jwt-token"),
        ),
        patch("api.auth.session.manager.db", _session_store()),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            AsyncMock(side_effect=RuntimeError("relay down")),
        ),
    ):
        access, refresh, info = await mgr.create_session(
            user_id="admin",
            user_roles=["admin"],
            device_fingerprint="fp",
            ip_address="192.168.1.9",
            user_agent="pytest",
        )

    assert access and refresh and info is not None
