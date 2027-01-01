from __future__ import annotations

import asyncio

import pytest

from api.admin.routes import websocket as ws_module


@pytest.fixture(autouse=True)
def _clean_sse_state():
    saved_buffers = {
        ch: ws_module._channel_buffers[ch].copy()
        for ch in list(ws_module._channel_buffers)
    }
    saved_subs = {
        ch: ws_module._channel_subscribers[ch].copy()
        for ch in list(ws_module._channel_subscribers)
    }
    saved_counter = ws_module._event_counter
    saved_relay = ws_module.SSE_REDIS_RELAY_ENABLED

    ws_module.SSE_REDIS_RELAY_ENABLED = False
    for ch in list(ws_module._channel_buffers):
        ws_module._channel_buffers[ch].clear()
    for ch in list(ws_module._channel_subscribers):
        ws_module._channel_subscribers[ch].clear()
    ws_module._event_counter = 0

    yield

    for ch in list(ws_module._channel_buffers):
        ws_module._channel_buffers[ch].clear()
    for ch, buf in saved_buffers.items():
        ws_module._channel_buffers[ch] = buf
    for ch in list(ws_module._channel_subscribers):
        ws_module._channel_subscribers[ch].clear()
    for ch, subs in saved_subs.items():
        ws_module._channel_subscribers[ch] = subs
    ws_module._event_counter = saved_counter
    ws_module.SSE_REDIS_RELAY_ENABLED = saved_relay


@pytest.mark.asyncio
async def test_broadcast_persists_to_channel_buffer():
    eid = await ws_module.broadcast("devices", "device_added", {"mac": "aa:bb"})
    assert eid > 0
    buf = ws_module._channel_buffers["devices"]
    assert len(buf) == 1
    assert buf[0]["event"] == "device_added"
    assert buf[0]["data"] == {"mac": "aa:bb"}


@pytest.mark.asyncio
async def test_broadcast_unknown_channel_is_noop():
    eid = await ws_module.broadcast("does_not_exist", "x", {})
    assert eid == 0
    assert (
        "does_not_exist" not in ws_module._channel_buffers
        or not ws_module._channel_buffers["does_not_exist"]
    )


@pytest.mark.asyncio
async def test_broadcast_persist_false_skips_buffer():
    eid = await ws_module.broadcast("devices", "ping", {"v": 1}, persist=False)
    assert eid > 0
    assert len(ws_module._channel_buffers["devices"]) == 0


@pytest.mark.asyncio
async def test_replay_returns_events_after_last_id_in_order():
    await ws_module.broadcast("devices", "a", {"i": 1})
    await ws_module.broadcast("firewall", "rule_added", {"i": 2})
    await ws_module.broadcast("devices", "b", {"i": 3})
    last_id_after_first = 1

    pending = await ws_module._replay_for(["devices", "firewall"], last_id_after_first)
    ids = [e["id"] for e in pending]
    assert ids == sorted(ids)
    assert ids == [2, 3]
    events = [e["event"] for e in pending]
    assert events == ["rule_added", "b"]


@pytest.mark.asyncio
async def test_replay_returns_empty_for_zero_last_id():
    await ws_module.broadcast("devices", "a", {"i": 1})
    pending = await ws_module._replay_for(["devices"], 0)
    assert pending == []


@pytest.mark.asyncio
async def test_broadcast_to_subscriber_queue():
    queue: asyncio.Queue = asyncio.Queue(maxsize=10)
    ws_module._channel_subscribers["devices"].add(queue)
    try:
        await ws_module.broadcast("devices", "device_updated", {"mac": "aa"})
        envelope = await asyncio.wait_for(queue.get(), timeout=1.0)
        assert envelope["channel"] == "devices"
        assert envelope["event"] == "device_updated"
        assert envelope["data"] == {"mac": "aa"}
    finally:
        ws_module._channel_subscribers["devices"].discard(queue)


@pytest.mark.asyncio
async def test_full_queue_drops_dead_subscriber():
    queue: asyncio.Queue = asyncio.Queue(maxsize=1)
    queue.put_nowait("placeholder")
    ws_module._channel_subscribers["devices"].add(queue)

    await ws_module.broadcast("devices", "device_updated", {"mac": "aa"})

    assert queue not in ws_module._channel_subscribers["devices"]


@pytest.mark.asyncio
async def test_dashboard_cache_invalidated_on_state_change(monkeypatch):
    invalidations: list[list[str] | None] = []

    def fake_invalidate(username=None, panels=None):
        invalidations.append(panels)

    monkeypatch.setattr(ws_module, "invalidate_dashboard_cache", fake_invalidate)

    await ws_module.broadcast("devices", "device_added", {"mac": "x"})
    await ws_module.broadcast("firewall", "rule_added", {"id": "r1"})
    await ws_module.broadcast("certs", "cert_revoked", {"serial": "s"})
    await ws_module.broadcast("system", "snapshot_updated", {})

    assert len(invalidations) == 3


@pytest.mark.asyncio
async def test_dashboard_cache_invalidated_on_zone_session_user_channels(monkeypatch):
    invalidations: list[list[str] | None] = []

    def fake_invalidate(username=None, panels=None):
        invalidations.append(panels)

    monkeypatch.setattr(ws_module, "invalidate_dashboard_cache", fake_invalidate)

    await ws_module.broadcast("zones", "zone_changed", {"zone": "iot"})
    await ws_module.broadcast("sessions", "session_changed", {})
    await ws_module.broadcast("users", "user_changed", {})
    await ws_module.broadcast("connections", "rule_added", {})
    await ws_module.broadcast("audit", "security_event", {})

    assert invalidations == [
        ["device_stats", "admin_device"],
        ["session_stats"],
        ["session_stats"],
    ]


@pytest.mark.asyncio
async def test_devices_channel_invalidates_device_list_cache(monkeypatch):
    from api.devices import device_manager

    calls: list[bool] = []
    monkeypatch.setattr(
        device_manager, "invalidate_devices_cache", lambda: calls.append(True)
    )

    await ws_module.broadcast("devices", "device_added", {"mac": "x"})
    await ws_module.broadcast("firewall", "rule_added", {"id": "r1"})

    assert calls == [True]


@pytest.mark.asyncio
async def test_legacy_broadcast_device_update_shim_routes_to_devices_channel():
    await ws_module.broadcast_device_update("device_added", {"mac": "aa"})
    buf = ws_module._channel_buffers["devices"]
    assert len(buf) == 1
    assert buf[0]["event"] == "device_added"


@pytest.mark.asyncio
async def test_event_ids_are_monotonic_across_channels():
    a = await ws_module.broadcast("devices", "a", {})
    b = await ws_module.broadcast("firewall", "b", {})
    c = await ws_module.broadcast("devices", "c", {})
    assert a < b < c


@pytest.mark.asyncio
async def test_parse_last_event_id_handles_garbage():
    assert await ws_module._parse_last_event_id(None) == 0
    assert await ws_module._parse_last_event_id("") == 0
    assert await ws_module._parse_last_event_id("not-an-int") == 0
    assert await ws_module._parse_last_event_id("-1") == 0
    assert await ws_module._parse_last_event_id("42") == 42


@pytest.mark.asyncio
async def test_parse_last_event_id_clamps_outsized_values():
    assert await ws_module._parse_last_event_id(str(10**12)) == 0


def test_format_sse_includes_id_event_data_lines():
    envelope = {
        "id": 7,
        "channel": "devices",
        "event": "device_updated",
        "data": {"mac": "aa:bb:cc:dd:ee:ff"},
        "ts": "2026-04-25T18:00:00+00:00",
    }
    frame = ws_module._format_sse(envelope)
    assert frame.startswith("id: 7\n")
    assert "event: device_updated\n" in frame
    assert '"mac": "aa:bb:cc:dd:ee:ff"' in frame
    assert frame.endswith("\n\n")
