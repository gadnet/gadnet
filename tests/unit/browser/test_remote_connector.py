from __future__ import annotations

import asyncio
import contextlib
import json
import ssl
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import aiohttp
import pytest
from tests.unit.browser.conftest import FakeDb

from api.browser import remote_connector, remote_transport
from api.browser.remote_config import TRANSPORT_KEY, RemoteSettings

CONFIG = {"channel": "c" * 24, "client_secret": "s" * 43, "connector_secret": "k" * 43}


def test_error_codes_name_the_failure_without_secrets():
    code = remote_connector._error_code
    assert code(remote_transport.RegistrationRefused("registration_refused_409")) == (
        "registration_refused_409"
    )
    assert code(ssl.SSLError("bad")) == "tls_failed"
    assert code(OSError("down")) == "relay_unreachable"
    assert code(TimeoutError()) == "relay_timeout"
    assert code(ValueError("secret-value")) == "ValueError"
    remote_connector._note_error("relay_unreachable")
    assert remote_connector.STATE["last_error"] == "relay_unreachable"
    assert remote_connector.STATE["last_error_at"]


class FakeWs:
    def __init__(self, messages):
        self.messages = list(messages)

    async def receive(self):
        if self.messages:
            return self.messages.pop(0)
        return SimpleNamespace(type=aiohttp.WSMsgType.CLOSED, data=None)


class FakeSession:
    def __init__(self, ws):
        self.ws = ws
        self.urls = []

    @contextlib.asynccontextmanager
    async def ws_connect(self, url, **kw):
        self.urls.append(url)
        yield self.ws


def _announcement(n):
    return SimpleNamespace(
        type=aiohttp.WSMsgType.TEXT, data=json.dumps({"connection": f"conn-{n}"})
    )


@pytest.mark.asyncio
async def test_one_announcement_too_many_is_skipped_not_fatal(caplog):
    db = FakeDb()
    db.kv[TRANSPORT_KEY] = dict(CONFIG)
    ws = FakeWs([_announcement(n) for n in range(remote_connector.max_bridges() + 3)])
    session = FakeSession(ws)
    active: set = set()
    parked = asyncio.Event()

    async def bridge(*args, **kw):
        await parked.wait()

    with (
        patch("api.core.database.db", db),
        patch(
            "api.browser.remote_config.get_settings",
            AsyncMock(return_value=RemoteSettings(requested_enabled=True)),
        ),
        patch.object(remote_connector, "bridge", bridge),
    ):
        await remote_connector._serve_channel(
            session, RemoteSettings(requested_enabled=True), CONFIG, 4433, active
        )
    try:
        assert len(active) == remote_connector.max_bridges()
        assert remote_connector.STATE["last_error"] == "relay_closed"
        assert "announcement skipped" in caplog.text
        assert session.urls == [
            f"{RemoteSettings().relay_url}/connector/{CONFIG['channel']}"
        ]
    finally:
        parked.set()
        for task in active:
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)


@pytest.mark.asyncio
async def test_registration_runs_once_per_transport_record():
    db = FakeDb()
    db.kv[TRANSPORT_KEY] = dict(CONFIG)
    registered = []
    served = asyncio.Event()
    remote_connector.STATE["last_error"] = None
    real_sleep = asyncio.sleep

    async def no_backoff(_seconds):
        await real_sleep(0)

    async def register(config):
        registered.append(dict(config))

    async def serve(session, settings, config, port, active):
        served.set()
        raise OSError("relay down")

    with (
        patch("api.core.database.db", db),
        patch(
            "api.browser.remote_config.get_settings",
            AsyncMock(return_value=RemoteSettings(requested_enabled=True)),
        ),
        patch("api.browser.remote_transport.register_transport", register),
        patch(
            "api.browser.remote_transport.ensure_transport",
            AsyncMock(return_value=CONFIG),
        ),
        patch.object(remote_connector, "_serve_channel", serve),
        patch.object(remote_connector.asyncio, "sleep", no_backoff),
    ):
        task = asyncio.create_task(remote_connector.run_connector(4433))
        await served.wait()
        for _ in range(50):
            await real_sleep(0)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
    assert registered == [CONFIG]
    assert remote_connector.STATE["last_error"] == "relay_unreachable"
    assert remote_connector.STATE["stage"] in ("retrying", "connecting")


@pytest.mark.asyncio
async def test_rotation_keeps_the_channel_and_replaces_both_secrets():
    db = FakeDb()
    with patch("api.core.database.db", db):
        first = await remote_transport.ensure_transport()
        assert await remote_transport.ensure_transport() == first
        rotated = await remote_transport.rotate_transport()
    assert rotated["channel"] == first["channel"]
    assert rotated["client_secret"] != first["client_secret"]
    assert rotated["connector_secret"] != first["connector_secret"]
    assert db.kv[TRANSPORT_KEY] == rotated
    digests = remote_transport.role_digests(rotated)
    assert set(digests) == {"client", "connector"} and all(
        len(d) == 64 for d in digests.values()
    )


def test_remote_app_is_the_allowlist_not_the_household_surface():
    app = remote_connector.remote_app()
    from api.core.route_inventory import route_paths

    paths = route_paths(app)
    assert "/browser/remote/bootstrap" not in paths
    assert "/browser/pair" not in paths and "/browser/vault/unlock" not in paths
    assert {
        "/browser/token",
        "/browser/remote/stream",
        "/browser/remote/page/{ticket}",
    } <= paths


def test_relay_refusal_reasons_become_codes_the_admin_page_explains():
    code = remote_transport.refusal_code
    assert code(409, {"error": "device_key_changed"}) == (
        "registration_refused_device_key_changed"
    )
    assert code(429, {"error": "network_quota"}) == (
        "registration_refused_network_quota"
    )
    assert code(409, {"error": "<script>"}) == "registration_refused_409"
    assert code(409, None) == "registration_refused_409"
    assert code(401, {"error": "device_key_changed"}) == "registration_refused_401"


@pytest.mark.asyncio
async def test_relay_401_makes_the_connector_enrol_again_behind_the_backoff():
    db = FakeDb()
    db.kv[TRANSPORT_KEY] = dict(CONFIG)
    registered = []
    sleeps = []
    attempts = 0
    real_sleep = asyncio.sleep
    done = asyncio.Event()

    async def record_sleep(seconds):
        sleeps.append(seconds)
        await real_sleep(0)

    async def register(config):
        registered.append(dict(config))

    async def serve(session, settings, config, port, active):
        nonlocal attempts
        attempts += 1
        if attempts >= 3:
            done.set()
            await real_sleep(3600)
        raise aiohttp.WSServerHandshakeError(
            SimpleNamespace(real_url="wss://relay"), (), status=401
        )

    with (
        patch("api.core.database.db", db),
        patch(
            "api.browser.remote_config.get_settings",
            AsyncMock(return_value=RemoteSettings(requested_enabled=True)),
        ),
        patch("api.browser.remote_transport.register_transport", register),
        patch(
            "api.browser.remote_transport.ensure_transport",
            AsyncMock(return_value=CONFIG),
        ),
        patch.object(remote_connector, "_serve_channel", serve),
        patch.object(remote_connector.asyncio, "sleep", record_sleep),
    ):
        task = asyncio.create_task(remote_connector.run_connector(4433))
        await asyncio.wait_for(done.wait(), 5)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
    assert len(registered) == 3
    assert sleeps[:2] == [2, 4]
    assert remote_connector.STATE["last_error"] == "relay_refused_401"


@pytest.mark.asyncio
async def test_bridge_failures_are_counted_as_codes():
    db = FakeDb()
    db.kv[TRANSPORT_KEY] = dict(CONFIG)
    ws = FakeWs([_announcement(1), _announcement(2)])
    active: set = set()
    remote_connector.STATE["bridge_failures"] = 0

    async def bridge(*args, **kw):
        raise OSError("connection refused to secret-host")

    with (
        patch("api.core.database.db", db),
        patch(
            "api.browser.remote_config.get_settings",
            AsyncMock(return_value=RemoteSettings(requested_enabled=True)),
        ),
        patch.object(remote_connector, "bridge", bridge),
    ):
        await remote_connector._serve_channel(
            FakeSession(ws),
            RemoteSettings(requested_enabled=True),
            CONFIG,
            4433,
            active,
        )
        for _ in range(10):
            await asyncio.sleep(0)
    assert remote_connector.STATE["bridge_failures"] == 2
    assert remote_connector.STATE["last_bridge_error"] == "relay_unreachable"
    assert remote_connector.STATE["last_bridge_error_at"]


@pytest.mark.asyncio
async def test_upgrade_has_deadline_and_recovered_channel_resets_retry_backoff():
    db = FakeDb()
    db.kv[TRANSPORT_KEY] = dict(CONFIG)
    attempts = 0
    timeouts = []
    sleeps = []

    @contextlib.asynccontextmanager
    async def client_session(*, connector, timeout, trace_configs):
        timeouts.append(timeout)
        assert len(trace_configs[0].on_request_redirect) == 1
        try:
            yield object()
        finally:
            await connector.close()

    async def serve(*args):
        nonlocal attempts
        attempts += 1
        if attempts == 4:
            raise asyncio.CancelledError
        if attempts == 3:
            remote_connector.STATE["connected"] = True
            raise OSError("established channel disconnected")
        raise TimeoutError("HTTP Upgrade never answered")

    async def sleep(seconds):
        sleeps.append(seconds)

    with (
        patch("api.core.database.db", db),
        patch(
            "api.browser.remote_config.get_settings",
            AsyncMock(return_value=RemoteSettings(requested_enabled=True)),
        ),
        patch(
            "api.browser.remote_transport.ensure_transport",
            AsyncMock(return_value=CONFIG),
        ),
        patch("api.browser.remote_transport.register_transport", AsyncMock()),
        patch.object(remote_connector.aiohttp, "ClientSession", client_session),
        patch.object(remote_connector, "_serve_channel", serve),
        patch.object(remote_connector.asyncio, "sleep", sleep),
        patch.object(remote_connector, "_int_setting", return_value=10),
        patch.dict(remote_connector.STATE, connected=False),
    ):
        with pytest.raises(asyncio.CancelledError):
            await remote_connector.run_connector(4433)
    assert sleeps == [2, 4, 2]
    assert all(t.sock_read == t.sock_connect == t.connect == 10 for t in timeouts)
    assert all(t.total is None for t in timeouts)


@pytest.mark.asyncio
async def test_relay_accepting_tcp_but_never_answering_upgrade_times_out():
    db = FakeDb()
    db.kv[TRANSPORT_KEY] = dict(CONFIG)
    handlers = set()

    async def stalled(reader, writer):
        task = asyncio.current_task()
        handlers.add(task)
        try:
            await reader.read()
        finally:
            writer.close()
            await writer.wait_closed()
            handlers.discard(task)

    server = await asyncio.start_server(stalled, "127.0.0.1", 0)
    settings = SimpleNamespace(
        requested_enabled=True,
        relay_url=f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}",
    )
    sleeps = []

    async def stop_after_timeout(seconds):
        sleeps.append(seconds)
        raise asyncio.CancelledError

    try:
        with (
            patch("api.core.database.db", db),
            patch(
                "api.browser.remote_config.get_settings",
                AsyncMock(return_value=settings),
            ),
            patch(
                "api.browser.remote_transport.ensure_transport",
                AsyncMock(return_value=CONFIG),
            ),
            patch("api.browser.remote_transport.register_transport", AsyncMock()),
            patch.object(remote_connector, "_int_setting", return_value=0.05),
            patch.object(remote_connector.asyncio, "sleep", stop_after_timeout),
            patch.dict(remote_connector.STATE, connected=False),
        ):
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(remote_connector.run_connector(4433), 2)
            assert remote_connector.STATE["last_error"] == "relay_timeout"
    finally:
        server.close()
        await server.wait_closed()
        for handler in list(handlers):
            handler.cancel()
        await asyncio.gather(*handlers, return_exceptions=True)
    assert sleeps == [2]


def test_role_digests_includes_filtered_extra_client_digests():
    import hashlib

    d_a = hashlib.sha256(b"agent-a").hexdigest()
    d_b = hashlib.sha256(b"agent-b").hexdigest()
    d_conn = hashlib.sha256(CONFIG["connector_secret"].encode()).hexdigest()
    d_cli = hashlib.sha256(CONFIG["client_secret"].encode()).hexdigest()

    base = remote_transport.role_digests(CONFIG)
    assert set(base) == {"client", "connector"}

    extended = remote_transport.role_digests(
        CONFIG, [d_b, d_a, d_a, "bad-hex", d_conn, d_cli]
    )
    assert extended["clients"] == sorted([d_a, d_b])
    assert extended["client"] == d_cli
    assert extended["connector"] == d_conn


@pytest.mark.asyncio
async def test_serve_channel_syncs_extra_client_digests_without_disconnecting():
    import hashlib

    d_a = hashlib.sha256(b"agent-a").hexdigest()
    db = FakeDb()
    db.kv[TRANSPORT_KEY] = dict(CONFIG)
    digest_calls = 0
    extra_seq = [(), (d_a,), ()]

    async def fake_extras():
        nonlocal digest_calls
        digest_calls += 1
        return extra_seq.pop(0) if extra_seq else ()

    class HoldThenCloseWs:
        def __init__(self):
            self.calls = 0

        async def receive(self):
            self.calls += 1
            if self.calls == 1:
                await asyncio.sleep(0)
                return SimpleNamespace(
                    type=aiohttp.WSMsgType.TEXT, data='{"connection":"conn-1"}'
                )
            if self.calls == 2:
                assert digest_calls == 1
                remote_connector.notify_wp_agent_relay_secrets_changed()
                await asyncio.sleep(0)
                return SimpleNamespace(
                    type=aiohttp.WSMsgType.TEXT, data='{"connection":"conn-2"}'
                )
            if self.calls == 3:
                remote_connector.notify_wp_agent_relay_secrets_changed()
                await asyncio.sleep(0)
                return SimpleNamespace(
                    type=aiohttp.WSMsgType.TEXT, data='{"connection":"conn-3"}'
                )
            return SimpleNamespace(type=aiohttp.WSMsgType.CLOSED, data=None)

    register_mock = AsyncMock()
    session = FakeSession(HoldThenCloseWs())
    active: set = set()
    settings = RemoteSettings(requested_enabled=True)

    with (
        patch("api.core.database.db", db),
        patch(
            "api.browser.remote_config.get_settings", AsyncMock(return_value=settings)
        ),
        patch.object(remote_connector, "_extra_client_digests", fake_extras),
        patch("api.browser.remote_transport.register_transport", register_mock),
        patch.object(remote_connector, "bridge", AsyncMock()),
    ):
        await remote_connector._serve_channel(session, settings, CONFIG, 4433, active)
        if active:
            await asyncio.gather(*active, return_exceptions=True)

    assert digest_calls == 3
    assert register_mock.await_count == 2
    assert register_mock.await_args_list[0].kwargs == {"extra_client_digests": (d_a,)}
    assert register_mock.await_args_list[1].kwargs == {}


def test_relay_tls_contexts_enforce_tls13_and_pq_groups():
    import base64

    from api.certificates.ssl_manager import STRICT_TLS_GROUPS

    calls = []

    class SpyCtx:
        def __init__(self, *_a, **_kw):
            self.minimum_version = None
            self.hostname_checks_common_name = True
            self.check_hostname = True
            self.verify_mode = None

        def set_groups(self, groups):
            calls.append(groups)

    with (
        patch.object(remote_transport.ssl, "create_default_context", SpyCtx),
        patch.object(remote_transport.ssl, "SSLContext", SpyCtx),
    ):
        relay_ctx = remote_transport.relay_tls_context()
        pinned_ctx = remote_transport.pinned_tls_context()

    assert relay_ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert pinned_ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert calls == [STRICT_TLS_GROUPS, STRICT_TLS_GROUPS]

    fresh = remote_transport._fresh()
    for field in ("client_secret", "connector_secret"):
        raw = base64.urlsafe_b64decode(fresh[field] + "==")
        assert len(raw) >= 32


def test_effective_relay_url_prefers_router_relay_when_federation_active():
    settings = SimpleNamespace(
        requested_enabled=False,
        relay_url="wss://router.example/remote/v1",
    )
    with (
        patch("api.federation.relays.uses_router_relay", return_value=True),
        patch(
            "api.core.config.WPAgentConfig",
            return_value=SimpleNamespace(WP_AGENT_ENABLED=True),
        ),
        patch(
            "api.core.config.resolve_wp_agent_relay_url",
            return_value="wss://wp-only.example/remote/v1",
        ),
    ):
        assert remote_connector._effective_relay_url(settings) == (
            "wss://router.example/remote/v1"
        )

    with (
        patch("api.federation.relays.uses_router_relay", return_value=False),
        patch(
            "api.core.config.WPAgentConfig",
            return_value=SimpleNamespace(WP_AGENT_ENABLED=True),
        ),
        patch(
            "api.core.config.resolve_wp_agent_relay_url",
            return_value="wss://wp-only.example/remote/v1",
        ),
    ):
        assert remote_connector._effective_relay_url(settings) == (
            "wss://wp-only.example/remote/v1"
        )
