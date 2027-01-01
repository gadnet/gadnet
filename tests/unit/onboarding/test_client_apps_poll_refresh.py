from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest

from api.onboarding import client_apps


@pytest.fixture
def poll(monkeypatch):
    conf = {"CLIENT_APPS_REFRESH_MINUTES": "30", "CLIENT_APPS_ENABLED": "true"}
    age = {"seconds": 7 * 3600.0}
    check = AsyncMock(return_value="ok")
    monkeypatch.setattr(
        client_apps,
        "_get_system_value",
        lambda key, default=None, *_a: conf.get(key, default),
    )
    monkeypatch.setattr(client_apps, "client_apps_enabled", lambda: True)
    monkeypatch.setattr(client_apps, "_last_check_age_seconds", lambda: age["seconds"])
    monkeypatch.setattr(client_apps, "_poll_refresh", None)
    monkeypatch.setattr(client_apps, "_poll_refresh_at", 0.0)
    with patch("api.updates.checker.run_update_check", check):
        yield conf, age, check


@pytest.mark.asyncio
async def test_a_stale_index_starts_one_check(poll) -> None:
    _conf, _age, check = poll
    assert client_apps.maybe_refresh_from_poll() is True
    await asyncio.sleep(0)
    await client_apps._poll_refresh
    check.assert_awaited_once_with(triggered_by="browser_apps_poll")


@pytest.mark.asyncio
async def test_a_recent_check_starts_nothing(poll) -> None:
    _conf, age, check = poll
    age["seconds"] = 10 * 60.0
    assert client_apps.maybe_refresh_from_poll() is False
    check.assert_not_awaited()


@pytest.mark.asyncio
async def test_polls_in_a_burst_start_one_check(poll) -> None:
    _conf, _age, check = poll
    started = [client_apps.maybe_refresh_from_poll() for _ in range(5)]
    assert started == [True, False, False, False, False]
    await client_apps._poll_refresh
    assert client_apps.maybe_refresh_from_poll() is False
    assert check.await_count == 1


@pytest.mark.asyncio
async def test_zero_minutes_switches_it_off(poll) -> None:
    conf, _age, check = poll
    conf["CLIENT_APPS_REFRESH_MINUTES"] = "0"
    assert client_apps.maybe_refresh_from_poll() is False
    check.assert_not_awaited()


@pytest.mark.asyncio
async def test_never_checked_counts_as_stale(poll) -> None:
    _conf, age, _check = poll
    age["seconds"] = None
    assert client_apps.maybe_refresh_from_poll() is True
    await client_apps._poll_refresh


def test_age_reads_the_last_successful_check(tmp_path, monkeypatch) -> None:
    from types import SimpleNamespace

    from api.updates import state as update_state
    from api.updates.state import UpdateState

    then = datetime.now(UTC) - timedelta(hours=2)
    update_state.save(tmp_path, UpdateState(last_success_at=then.isoformat()))
    monkeypatch.setattr(
        "api.core.config.get_config",
        lambda: SimpleNamespace(updates=SimpleNamespace(STAGING_DIR=str(tmp_path))),
    )
    age = client_apps._last_check_age_seconds()
    assert age is not None and 7100 < age < 7300
