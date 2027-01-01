from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, patch

import pytest

from api.browser import events


async def _collect(gen, stop_after: int, *, before_next=None) -> list[str]:
    frames: list[str] = []
    async for frame in gen:
        frames.append(frame)
        if before_next is not None:
            await before_next(len(frames))
        if len(frames) >= stop_after:
            break
    await gen.aclose()
    return frames


def _stream_kwargs(authorised=True):
    return {
        "is_disconnected": AsyncMock(return_value=False),
        "still_authorised": AsyncMock(return_value=authorised),
        "on_check": AsyncMock(return_value=None),
    }


@pytest.fixture(autouse=True)
def fast_timers():
    with (
        patch.object(events, "DEBOUNCE_SECONDS", 0.0),
        patch.object(events, "keepalive_seconds", return_value=60),
        patch.object(events, "recheck_seconds", return_value=3600),
    ):
        yield
    events._streams.clear()


def test_a_wake_with_a_new_version_emits_a_policy_event():
    versions = iter(["v1", "v2"])

    async def run():
        stream = await events.register_stream("kid")
        kwargs = _stream_kwargs()

        async def poke(n):
            if n == 1:
                events.wake_streams(["kid"])

        with patch.object(
            events,
            "_current_version",
            AsyncMock(side_effect=lambda _u, _ip=None: next(versions)),
        ):
            frames = await _collect(
                events.policy_event_stream(stream, **kwargs), 2, before_next=poke
            )
        return frames, kwargs

    frames, kwargs = asyncio.run(run())
    assert frames[0].startswith("event: policy") and '"v1"' in frames[0]
    assert frames[1].startswith("event: policy") and '"v2"' in frames[1]
    assert kwargs["on_check"].await_count == 2


def test_an_unchanged_version_sends_no_policy_event():
    async def run():
        stream = await events.register_stream("kid")

        async def poke(n):
            if n == 1:
                events.wake_streams("*")

        with patch.object(events, "_current_version", AsyncMock(return_value="v1")):
            return await _collect(
                events.policy_event_stream(stream, **_stream_kwargs()),
                2,
                before_next=poke,
            )

    frames = asyncio.run(run())
    assert frames[1] == ": unchanged\n\n"


def test_other_peoples_changes_do_not_wake_the_stream():
    async def run():
        stream = await events.register_stream("kid")
        woken = events.wake_streams(["someone-else"])
        return woken, stream.wake.is_set()

    assert asyncio.run(run()) == (0, False)


def test_a_revoked_session_ends_the_stream_with_reauth():
    async def run():
        stream = await events.register_stream("kid")

        async def poke(n):
            if n == 1:
                events.wake_streams(["kid"])

        with patch.object(events, "_current_version", AsyncMock(return_value="v1")):
            frames = await _collect(
                events.policy_event_stream(stream, **_stream_kwargs(authorised=False)),
                5,
                before_next=poke,
            )
        return frames, stream in events._streams

    frames, still_registered = asyncio.run(run())
    assert frames[-1].startswith("event: reauth")
    assert not still_registered


def test_the_cap_refuses_a_new_stream():
    async def run():
        with patch.object(events, "max_connections", return_value=1):
            first = await events.register_stream("a")
            second = await events.register_stream("b")
        return first, second

    first, second = asyncio.run(run())
    assert first is not None and second is None


def test_the_signal_is_a_no_op_outside_an_event_loop():
    events.notify_browser_policy_dirty(["kid"], reason="test")


@pytest.fixture(scope="module")
def app():
    from api.core.startup_state import StartupPhase, get_startup_state_manager

    manager = get_startup_state_manager()
    for phase in (
        StartupPhase.ENV_LOADING,
        StartupPhase.ENV_LOADED,
        StartupPhase.CONFIG_INITIALIZING,
        StartupPhase.CONFIG_READY,
    ):
        try:
            manager.set_phase(phase)
        except Exception:
            pass

    from api.app_factory import create_app

    return create_app()


@pytest.fixture
def client(app):
    from fastapi.testclient import TestClient

    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.admin_state.household_surface_active", return_value=True),
        patch(
            "api.auth.middleware.ValidationUtils.validate_network_access_async",
            AsyncMock(return_value=True),
        ),
    ):
        yield TestClient(
            app, base_url="https://admin.gadnet:8443", raise_server_exceptions=False
        )


def test_no_browser_credential_gets_no_stream(client):
    response = client.get("/browser/events", headers={"Accept": "text/event-stream"})
    assert response.status_code in (401, 303), response.text[:200]


def test_a_tunnel_token_opens_the_stream(client):
    tunnel = {"username": "kid", "session_id": "sess-1", "user_uuid": "u-1"}

    async def one_frame(stream, **_kw):
        yield 'event: policy\ndata: {"version":"v1"}\n\n'
        await events.unregister_stream(stream)

    with (
        patch("api.browser.store.verify_tunnel_token", AsyncMock(return_value=tunnel)),
        patch.object(events, "policy_event_stream", one_frame),
    ):
        response = client.get(
            "/browser/events",
            headers={"Authorization": "Bearer opaque", "Accept": "text/event-stream"},
        )

    assert response.status_code == 200, response.text[:300]
    assert response.headers["content-type"].startswith("text/event-stream")
    assert "event: policy" in response.text


def test_one_session_cannot_hold_more_than_its_share():
    async def run():
        with patch.object(events, "max_per_session", return_value=2):
            a = await events.register_stream("kid", "sess-1")
            b = await events.register_stream("kid", "sess-1")
            c = await events.register_stream("kid", "sess-1")
            other = await events.register_stream("kid", "sess-2")
            await events.unregister_stream(a)
            d = await events.register_stream("kid", "sess-1")
        return a, b, c, other, d

    a, b, c, other, d = asyncio.run(run())
    assert a is not None and b is not None and c is None
    assert other is not None
    assert d is not None


def test_the_per_session_cap_answers_503_through_the_app(client):
    tunnel = {"username": "kid", "session_id": "sess-9", "user_uuid": "u-1"}

    async def run():
        return await events.register_stream("kid", "sess-9")

    held = asyncio.run(run())
    assert held is not None
    with (
        patch.object(events, "max_per_session", return_value=1),
        patch("api.browser.store.verify_tunnel_token", AsyncMock(return_value=tunnel)),
    ):
        response = client.get(
            "/browser/events",
            headers={"Authorization": "Bearer opaque", "Accept": "text/event-stream"},
        )
    assert response.status_code == 503, response.text[:300]
    assert "too_many_streams" in response.text
