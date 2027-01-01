from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.security.manager import SecurityManager


def _stateful_db():
    storage: dict = {}
    db = MagicMock()
    db.get = AsyncMock(side_effect=lambda k: storage.get(k))

    async def _set(key, value, expire=None):
        storage[key] = value
        return True

    db.set = AsyncMock(side_effect=_set)
    return db, storage


@pytest.mark.asyncio
async def test_refresh_token_error_never_counts():
    db, storage = _stateful_db()
    manager = SecurityManager.__new__(SecurityManager)
    manager._failed_attempts = {}
    with patch("api.core.database.db", db):
        for _ in range(20):
            await manager.record_failed_attempt("192.0.2.10", "refresh_token_error")
    assert storage == {}


@pytest.mark.asyncio
async def test_replayed_refresh_token_still_counts_and_push_does_not_claim_a_lock():
    db, storage = _stateful_db()
    manager = SecurityManager.__new__(SecurityManager)
    manager._failed_attempts = {}
    manager.log_security_event = AsyncMock()
    notify = AsyncMock()
    config = MagicMock()
    config.security.MAX_FAILED_ATTEMPTS = 2
    with (
        patch("api.core.database.db", db),
        patch("api.core.config.get_config", return_value=config),
        patch("api.infrastructure.notifications.dispatch.notify_threat", notify),
    ):
        await manager.record_failed_attempt("192.0.2.10", "refresh_token_blacklisted")
        await manager.record_failed_attempt("192.0.2.10", "refresh_token_blacklisted")

    assert storage["failed_attempts:192.0.2.10"] == 2
    notify.assert_awaited_once()
    kwargs = notify.await_args.kwargs
    assert kwargs["alert_id"] == "account_lockout"
    assert "locked" not in kwargs["title"].lower()
    assert "locked" not in kwargs["body"].lower()
    assert "192.0.2.10" in kwargs["body"]


def _request():
    request = MagicMock()
    request.headers = {"user-agent": "test"}
    return request


async def _handle(message: str):
    from api.auth import endpoints

    sec = MagicMock()
    sec.record_failed_attempt = AsyncMock()
    sec.log_security_event = AsyncMock()
    monitor = MagicMock()
    monitor.record_failed_refresh = AsyncMock()
    with (
        patch.object(endpoints, "security_manager", sec),
        patch("api.auth.tokens.token_monitor", monitor),
    ):
        return await endpoints._handle_refresh_error(
            Exception(message), _request(), "192.0.2.10", None
        )


def _clears_refresh_cookie(response) -> bool:
    return any(
        name == b"set-cookie"
        and value.startswith(b"gadnet_refresh_token=")
        and b"Max-Age=0" in value
        for name, value in response.raw_headers
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "message",
    [
        "Session expired. Please log in again. [Error ID: GAD-0000-26F9890B]",
        "Invalid refresh token. Please log in again.",
        "Token security validation failed. Please log in again.",
        "Account disabled",
    ],
)
async def test_terminal_refusal_clears_the_refresh_cookie(message):
    response = await _handle(message)
    assert response.status_code == 401
    assert _clears_refresh_cookie(response)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "message",
    [
        "Session out of sync. Please retry or log in again.",
        "Internal error during token refresh. Please try again or contact support.",
    ],
)
async def test_transient_refusal_keeps_the_refresh_cookie(message):
    response = await _handle(message)
    assert response.status_code == 401
    assert not _clears_refresh_cookie(response)
