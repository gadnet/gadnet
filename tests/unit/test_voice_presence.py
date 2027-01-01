import asyncio
from unittest.mock import AsyncMock

import pytest
from starlette.requests import Request

from api.admin.voice import presence, service


def request(token=None):
    token = "admin" if token is None else token
    return Request(
        {"type": "http", "headers": [(b"authorization", f"Bearer {token}".encode())]}
    )


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    monkeypatch.setattr(presence, "_panels", {})
    monkeypatch.setattr(presence, "_get_system_value", lambda *args: 90)
    monkeypatch.setattr(presence, "_release_lock", asyncio.Lock())
    monkeypatch.setattr(service, "command_lock", asyncio.Lock())
    monkeypatch.setattr(service, "speech_lock", asyncio.Lock())


def test_presence_expires_without_heartbeat(monkeypatch):
    monkeypatch.setattr(presence.time, "monotonic", lambda: 100)
    presence.touch(request(), "one")
    monkeypatch.setattr(presence.time, "monotonic", lambda: 189)
    assert presence.active_count() == 1
    monkeypatch.setattr(presence.time, "monotonic", lambda: 190)
    assert presence.active_count() == 0


@pytest.mark.asyncio
async def test_logout_keeps_other_admins_and_releases_last(monkeypatch):
    release = AsyncMock()
    monkeypatch.setattr(presence, "release", release)
    presence.touch(request(), "one")
    presence.touch(request(), "two")
    presence.touch(request("other"), "three")
    await presence.logout(request())
    assert presence.active_count() == 1
    release.assert_not_awaited()
    await presence.logout(request("other"))
    release.assert_awaited_once()


def test_untrusted_panel_count_is_bounded():
    for number in range(300):
        presence.touch(request(), str(number))
    assert presence.active_count() == 256


@pytest.mark.asyncio
@pytest.mark.parametrize("lock_name", ["command_lock", "speech_lock"])
async def test_expired_presence_cannot_stop_active_voice_work(lock_name, monkeypatch):
    release = AsyncMock()
    monkeypatch.setattr(presence, "release", release)
    async with getattr(service, lock_name):
        await presence.release_if_idle()
        release.assert_not_awaited()
    await presence.release_if_idle()
    release.assert_awaited_once()
