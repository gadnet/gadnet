from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.auth.session.manager import EnhancedSessionManager


def test_same_session_gets_same_lock_object():
    mgr = EnhancedSessionManager()

    async def _run():
        a = mgr._get_refresh_lock("sess-a")
        b = mgr._get_refresh_lock("sess-a")
        c = mgr._get_refresh_lock("sess-c")
        assert a is b
        assert a is not c

    asyncio.run(_run())


def test_refreshes_of_different_sessions_do_not_serialize():
    mgr = EnhancedSessionManager()

    async def _run():
        overlap = asyncio.Event()

        async def _hold(sid: str):
            async with mgr._get_refresh_lock(sid):
                overlap.set() if sid == "s1" else await overlap.wait()
                await asyncio.sleep(0)

        await asyncio.wait_for(asyncio.gather(_hold("s2"), _hold("s1")), timeout=2)

    asyncio.run(_run())


def test_refreshes_of_same_session_serialize():
    mgr = EnhancedSessionManager()

    async def _run():
        order: list[str] = []

        async def _hold(tag: str):
            async with mgr._get_refresh_lock("same"):
                order.append(f"{tag}-in")
                await asyncio.sleep(0.01)
                order.append(f"{tag}-out")

        await asyncio.gather(_hold("first"), _hold("second"))
        assert order in (
            ["first-in", "first-out", "second-in", "second-out"],
            ["second-in", "second-out", "first-in", "first-out"],
        )

    asyncio.run(_run())


def test_idle_locks_are_pruned_above_threshold():
    mgr = EnhancedSessionManager()

    async def _run():
        for i in range(70):
            mgr._get_refresh_lock(f"sess-{i}")
        assert len(mgr._refresh_locks) <= 65

    asyncio.run(_run())


def test_refresh_tokens_uses_per_session_lock():
    mgr = EnhancedSessionManager()
    seen: list[str] = []
    real_get = mgr._get_refresh_lock

    def _spy(session_id: str):
        seen.append(session_id)
        return real_get(session_id)

    async def _run():
        with patch("api.auth.session.manager.security_manager") as sec, patch.object(
            mgr, "_get_refresh_lock", side_effect=_spy
        ), patch.object(
            mgr, "_get_session", AsyncMock(return_value=None)
        ), patch.object(
            mgr, "_get_session_lock", MagicMock(side_effect=AssertionError)
        ):
            sec.verify_jwt_token.return_value = {"type": "refresh", "sid": "sid-42"}
            from api.core.exceptions import AuthenticationError

            with pytest.raises(AuthenticationError):
                await mgr.refresh_tokens("tok", "192.168.1.10")

    asyncio.run(_run())
    assert seen == ["sid-42"]
