from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.browser import devtools


class _FakeDB:
    def __init__(self):
        self.kv: dict = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, expire=None):
        self.kv[key] = value
        return True

    async def delete(self, key):
        return self.kv.pop(key, None) is not None


@pytest.fixture
def fake_db():
    db = _FakeDB()
    with patch.object(devtools, "db", db):
        yield db


@pytest.mark.asyncio
async def test_off_by_default_on_for_one_person_and_erased_with_the_account(fake_db):
    assert await devtools.enabled("kid") is False
    await devtools.set_enabled("mom", True)
    assert await devtools.enabled("mom") is True
    assert await devtools.enabled("kid") is False
    await devtools.set_enabled("mom", False)
    assert await devtools.enabled("mom") is False and fake_db.kv == {}
    await devtools.set_enabled("mom", True)
    await devtools.erase("mom")
    assert await devtools.enabled("mom") is False


@pytest.mark.asyncio
async def test_an_unreadable_setting_is_off():
    broken = AsyncMock(side_effect=RuntimeError("redis down"))
    with patch.object(devtools.db, "get", broken):
        assert await devtools.enabled("mom") is False


@pytest.mark.asyncio
async def test_the_admin_route_saves_audits_and_tells_the_browsers(fake_db):
    from api.browser import routes

    class _Admin:
        username = "mom"

    with patch.object(
        routes.store.db,
        "get_user_by_username",
        AsyncMock(return_value={"username": "kid"}),
    ), patch("api.browser.events.notify_browser_policy_dirty") as notify, patch.object(
        routes.audit_logger, "log_security_event", AsyncMock()
    ) as audit:
        answer = await routes.set_browser_devtools(
            username="kid",
            payload=routes.BrowserDevtoolsInput(enabled=True),
            current_user=_Admin(),
            _csrf=True,
        )
        shown = await routes.get_browser_devtools(username="kid", current_user=_Admin())
    assert answer == {"success": True, "enabled": True}
    assert shown == {"success": True, "enabled": True}
    notify.assert_called_once_with(["kid"], reason="devtools")
    event = audit.await_args.kwargs
    assert event["event_type"] == "browser_devtools_changed"
    assert event["details"] == {"by": "mom", "enabled": True}


@pytest.mark.asyncio
async def test_an_unknown_person_is_refused(fake_db):
    from api.browser import routes
    from api.core.exceptions import HTTPNotFoundError

    with patch.object(
        routes.store.db, "get_user_by_username", AsyncMock(return_value=None)
    ), pytest.raises(HTTPNotFoundError):
        await routes.set_browser_devtools(
            username="ghost",
            payload=routes.BrowserDevtoolsInput(enabled=True),
            current_user=object(),
            _csrf=True,
        )
    assert fake_db.kv == {}
