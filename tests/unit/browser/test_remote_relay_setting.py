from __future__ import annotations

import asyncio
import contextlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import aiohttp
import pytest
from tests.unit.browser.conftest import FakeDb

from api.admin.routes.settings_schema import SECTION_ORDER, SETTINGS_FIELDS
from api.browser import remote_config, remote_connector
from api.browser.remote_config import (
    TRANSPORT_KEY,
    RemoteSettings,
    get_settings,
    normalise_relay_url,
    registration_url,
    relay_url,
)

CONFIG = {"channel": "c" * 24, "client_secret": "s" * 43, "connector_secret": "k" * 43}
OWN = "wss://relay.example.net:8443/gadnet"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("wss://relay.example.net/remote/v1", "wss://relay.example.net/remote/v1"),
        (" wss://relay.example.net:8443/x/ ", "wss://relay.example.net:8443/x"),
        ("wss://relay.example.net", "wss://relay.example.net"),
        ("ws://relay.example.net", None),
        ("https://relay.example.net", None),
        ("wss://user:pw@relay.example.net", None),
        ("wss://relay.example.net/?a=1", None),
        ("wss://relay.example.net/#f", None),
        ("wss://relay.example.net/a b", None),
        ("wss://relay.example.net/$(id)", None),
        ("wss://relay.example.net:0", None),
        ("wss://relay.example.net:99999", None),
        ("wss://", None),
        ("wss://relay.example.net/" + "a" * 300, None),
        (None, None),
    ],
)
def test_relay_url_shape(value, expected):
    assert normalise_relay_url(value) == expected


def test_configured_relay_is_what_settings_and_registration_use():
    with patch("api.browser.remote_config._get_system_value", return_value=OWN + "/"):
        assert relay_url() == OWN
        assert registration_url() == "https://relay.example.net:8443/gadnet/register"
        assert RemoteSettings().relay_url == OWN
        with pytest.raises(ValueError):
            RemoteSettings(relay_url="wss://updates.gadnet.pl/remote/v1")
    with patch(
        "api.browser.remote_config._get_system_value", return_value="ws://plain"
    ):
        assert relay_url() == "wss://updates.gadnet.pl/remote/v1"


def test_settings_page_edits_the_relay_address():
    field = SETTINGS_FIELDS["BROWSER_REMOTE_RELAY_URL"]
    assert field.section == "remote_access" and "remote_access" in SECTION_ORDER
    assert field.default == "wss://updates.gadnet.pl/remote/v1"
    assert field.requires_restart is False
    assert field.validator(OWN + "/") == OWN
    for bad in ("https://relay.example.net", "wss://a@b", 'wss://x/"', 42):
        with pytest.raises(ValueError):
            field.validator(bad)


@pytest.mark.asyncio
async def test_bootstrap_settings_carry_the_configured_relay():
    db = FakeDb()
    db.kv[remote_config.SETTINGS_KEY] = {
        "requested_enabled": True,
        "relay_url": "wss://stale.example/remote/v1",
    }
    with (
        patch("api.core.database.db", db),
        patch("api.browser.remote_config._get_system_value", return_value=OWN),
    ):
        settings = await get_settings()
    assert settings.relay_url == OWN and settings.requested_enabled


class IdleWs:
    async def receive(self):
        await asyncio.sleep(10)
        return SimpleNamespace(type=aiohttp.WSMsgType.CLOSED, data=None)


class Session:
    def __init__(self):
        self.urls = []

    @contextlib.asynccontextmanager
    async def ws_connect(self, url, **kw):
        self.urls.append(url)
        yield IdleWs()


@pytest.mark.asyncio
async def test_connector_leaves_the_old_relay_when_the_address_changes():
    db = FakeDb()
    db.kv[TRANSPORT_KEY] = dict(CONFIG)
    old = RemoteSettings(requested_enabled=True)
    with patch("api.browser.remote_config._get_system_value", return_value=OWN):
        new = RemoteSettings(requested_enabled=True)
    session = Session()
    real_wait_for = asyncio.wait_for

    async def quick(awaitable, timeout):
        return await real_wait_for(awaitable, 0.01)

    with (
        patch("api.core.database.db", db),
        patch("api.browser.remote_config.get_settings", AsyncMock(return_value=new)),
        patch.object(remote_connector.asyncio, "wait_for", quick),
    ):
        await asyncio.wait_for(
            remote_connector._serve_channel(session, old, CONFIG, 4433, set()), 2
        )
    assert session.urls == [f"{old.relay_url}/connector/{CONFIG['channel']}"]


@pytest.mark.asyncio
async def test_connector_enrols_again_on_a_new_relay():
    db = FakeDb()
    db.kv[TRANSPORT_KEY] = dict(CONFIG)
    first = RemoteSettings(requested_enabled=True)
    with patch("api.browser.remote_config._get_system_value", return_value=OWN):
        second = RemoteSettings(requested_enabled=True)
    answers = [first, second]
    registered = []
    served = []
    done = asyncio.Event()
    real_sleep = asyncio.sleep

    async def settings():
        return answers.pop(0) if len(answers) > 1 else answers[0]

    async def register(config):
        registered.append(len(served))

    async def serve(session, current, config, port, active):
        served.append(current.relay_url)
        if len(served) >= 2:
            done.set()
        raise OSError("relay down")

    async def no_backoff(_seconds):
        await real_sleep(0)

    with (
        patch("api.core.database.db", db),
        patch("api.browser.remote_config.get_settings", settings),
        patch("api.browser.remote_transport.register_transport", register),
        patch(
            "api.browser.remote_transport.ensure_transport",
            AsyncMock(return_value=CONFIG),
        ),
        patch.object(remote_connector, "_serve_channel", serve),
        patch.object(remote_connector.asyncio, "sleep", no_backoff),
    ):
        task = asyncio.create_task(remote_connector.run_connector(4433))
        await asyncio.wait_for(done.wait(), 2)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
    assert served[:2] == [first.relay_url, OWN]
    assert registered[:2] == [0, 1]
