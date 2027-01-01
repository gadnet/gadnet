from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest

from api.admin.voice import browser_call_protection
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.browser import call_state, store


@pytest.mark.parametrize(
    ("prompt", "operation", "target"),
    [
        ("Czy ochrona rozmów jest włączona?", "get_call_protection_settings", None),
        (
            "How often does call protection report?",
            "get_call_protection_settings",
            None,
        ),
        ("Czy ochrona rozmów działa u Ani?", "get_account_call_protection", "Ani"),
        ("Is call protection working for Ania?", "get_account_call_protection", "Ania"),
    ],
)
def test_call_protection_scope(prompt, operation, target):
    command = quick_plan_request(prompt, "admin")
    assert command is not None
    assert (command.operation, command.target) == (operation, target)


@pytest.mark.asyncio
async def test_settings_share_the_report_window(monkeypatch):
    monkeypatch.setattr(
        call_state,
        "_get_system_value",
        lambda name, default: {
            "BROWSER_CALL_PROTECTION_ENABLED": "false",
            "BROWSER_CALL_PULSE_SECONDS": "120",
        }.get(name, default),
    )
    result = await read_status("get_call_protection_settings", "pl")
    assert result.success
    assert result.details == {
        "enabled": False,
        "pulse_seconds": 120,
        "refresh_seconds": 60,
        "stale_after_seconds": 300,
    }


@pytest.mark.parametrize("language", ["pl", "en"])
@pytest.mark.asyncio
async def test_named_account_reads_only_its_indexed_pulses(monkeypatch, language):
    now = datetime(2026, 12, 4, tzinfo=UTC)
    monkeypatch.setattr(call_state, "_now", lambda: now)
    monkeypatch.setattr(call_state, "pulse_seconds", lambda: 120)
    monkeypatch.setattr(call_state, "enabled", lambda: True)
    monkeypatch.setattr(
        browser_call_protection,
        "_read_account",
        AsyncMock(return_value={"uuid": "uuid-ania", "is_active": True}),
    )
    sessions = ["recent", "at-limit", "stale", "future", "missing", "other"]

    async def paired(username, user_uuid):
        assert (username, user_uuid) == ("ania", "uuid-ania")
        yield [({"session_id": identifier}, {}) for identifier in sessions]

    def pulse(age, username="ania"):
        return {
            "username": username,
            "at": (now - timedelta(seconds=age)).isoformat(),
            "capabilities": ["hidden-capability"],
        }

    read = AsyncMock(
        return_value=[
            pulse(12),
            pulse(300),
            pulse(300.5),
            pulse(-0.2),
            None,
            pulse(14, "other"),
        ]
    )
    monkeypatch.setattr(store, "indexed_browser_session_batches", paired)
    monkeypatch.setattr(call_state.db, "mget_primary", read)
    result = await browser_call_protection.account_call_protection_snapshot(
        "ania", language
    )
    assert result.success
    assert result.details == {
        "enabled": True,
        "account_active": True,
        "paired_browsers": 6,
        "recent": 2,
        "stale": 1,
        "unconfirmed": 3,
        "stale_after_seconds": 300,
        "latest_report_age_seconds": 12,
    }
    read.assert_awaited_once_with([call_state.PULSE_PREFIX + key for key in sessions])
    assert (
        "hidden-capability" not in result.message and "uuid-ania" not in result.message
    )


@pytest.mark.asyncio
async def test_protection_read_error_is_distinct_from_confirmed_empty(monkeypatch):
    monkeypatch.setattr(
        browser_call_protection,
        "_read_account",
        AsyncMock(return_value={"is_active": True}),
    )
    monkeypatch.setattr(call_state, "enabled", lambda: True)
    summary = AsyncMock(
        side_effect=[
            OSError("private DB error"),
            {"paired_browsers": 0, "recent": 0, "stale": 0, "unconfirmed": 0},
        ]
    )
    monkeypatch.setattr(call_state, "indexed_protection_summary", summary)
    failed = await browser_call_protection.account_call_protection_snapshot(
        "ania", "en"
    )
    assert not failed.success and failed.details == {
        "enabled": True,
        "account_active": True,
    }
    assert "unavailable" in failed.message and "private DB error" not in failed.message
    empty = await browser_call_protection.account_call_protection_snapshot("ania", "en")
    assert empty.success and empty.details["paired_browsers"] == 0
    assert "No paired browsers" in empty.message


@pytest.mark.asyncio
async def test_disabled_account_does_not_read_pulses(monkeypatch):
    monkeypatch.setattr(
        browser_call_protection,
        "_read_account",
        AsyncMock(return_value={"is_active": False}),
    )
    summary = AsyncMock()
    monkeypatch.setattr(call_state, "indexed_protection_summary", summary)
    result = await browser_call_protection.account_call_protection_snapshot(
        "ania", "pl"
    )
    assert result.success and result.details["account_active"] is False
    summary.assert_not_awaited()
