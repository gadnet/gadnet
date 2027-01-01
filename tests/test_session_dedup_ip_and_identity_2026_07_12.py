from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, patch

from api.auth.middleware import _display_identity
from api.auth.session.manager import (
    EnhancedSessionManager,
    SessionInfo,
    SessionStatus,
)


def _session(sid: str, *, fp: str | None, ip: str, ua: str = "UA") -> SessionInfo:
    return SessionInfo(
        session_id=sid,
        user_id="admin",
        device_fingerprint=fp,
        ip_address=ip,
        user_agent=ua,
        created_at="2026-07-12T00:00:00+00:00",
        last_activity="2026-07-12T00:00:00+00:00",
        expires_at="2026-07-19T00:00:00+00:00",
        status=SessionStatus.ACTIVE,
        access_token_hash="ah",
        refresh_token_hash="rh",
        session_salt="salt",
    )


def _find(mgr: EnhancedSessionManager, existing: SessionInfo, **call):
    mgr.user_sessions["admin"] = {existing.session_id}

    async def _run():
        with patch.object(mgr, "_get_session", AsyncMock(return_value=existing)):
            return await mgr._find_duplicate_session(
                user_id="admin",
                device_fingerprint=call["fp"],
                ip_address=call["ip"],
                user_agent=call.get("ua", "UA"),
            )

    return asyncio.run(_run())


def test_same_fingerprint_same_ip_is_reused():
    mgr = EnhancedSessionManager()
    existing = _session("sess-1", fp="fp-A", ip="192.168.1.76")
    got = _find(mgr, existing, fp="fp-A", ip="192.168.1.76")
    assert got is existing


def test_same_fingerprint_different_ip_is_not_reused():
    mgr = EnhancedSessionManager()
    existing = _session("sess-1", fp="fp-A", ip="192.168.1.76")
    got = _find(mgr, existing, fp="fp-A", ip="192.168.1.10")
    assert got is None


def test_different_fingerprint_never_reused():
    mgr = EnhancedSessionManager()
    existing = _session("sess-1", fp="fp-A", ip="192.168.1.76")
    got = _find(mgr, existing, fp="fp-B", ip="192.168.1.76")
    assert got is None


def test_no_fingerprint_matches_on_ip_and_ua():
    mgr = EnhancedSessionManager()
    existing = _session("sess-1", fp=None, ip="192.168.1.76", ua="UA")
    assert _find(mgr, existing, fp=None, ip="192.168.1.76", ua="UA") is existing
    assert _find(mgr, existing, fp=None, ip="192.168.1.10", ua="UA") is None


def test_display_identity_prefers_username_over_sub():
    uuid = "5d20ec50-e18b-466d-8f4f-3b34174626a5"
    assert _display_identity({"sub": uuid, "username": "admin"}) == "admin"
    assert _display_identity({"sub": "admin"}) == "admin"
    assert _display_identity({}) == "anonymous"
    assert _display_identity(None) == "anonymous"
