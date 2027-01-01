from __future__ import annotations

import asyncio
import json

import pytest
from redis.exceptions import ResponseError

from api.admin.routes import websocket as ws_module


def _parse_sid(sid: str) -> tuple[int, int]:
    major, _, minor = sid.partition("-")
    return (int(major), int(minor or 0))


class FakeRedis:

    def __init__(self) -> None:
        self.kv: dict[str, int] = {}
        self.streams: dict[str, list[tuple[str, dict]]] = {}
        self.published: list[tuple[str, str]] = []

    async def incr(self, key: str) -> int:
        self.kv[key] = int(self.kv.get(key, 0)) + 1
        return self.kv[key]

    async def get(self, key: str):
        val = self.kv.get(key)
        return None if val is None else str(val)

    async def xadd(
        self,
        key: str,
        fields: dict,
        id: str = "*",
        maxlen: int | None = None,
        approximate: bool = True,
    ) -> str:
        entries = self.streams.setdefault(key, [])
        if id == "*":
            top = _parse_sid(entries[-1][0]) if entries else (0, 0)
            sid = f"{top[0] + 1}-0"
        else:
            if entries and _parse_sid(id) <= _parse_sid(entries[-1][0]):
                raise ResponseError(
                    "The ID specified in XADD is equal or smaller than the "
                    "target stream top item"
                )
            sid = id
        entries.append((sid, dict(fields)))
        if maxlen is not None and len(entries) > maxlen:
            del entries[:-maxlen]
        return sid

    async def xrange(self, key: str, min: str = "-", max: str = "+"):
        entries = self.streams.get(key, [])
        exclusive = False
        if min in ("-", ""):
            lo = (-1, -1)
        else:
            m = min
            if m.startswith("("):
                exclusive = True
                m = m[1:]
            lo = _parse_sid(m)
        out = []
        for sid, fields in entries:
            t = _parse_sid(sid)
            if (t > lo) if exclusive else (t >= lo):
                out.append((sid, fields))
        return out

    async def publish(self, channel: str, payload: str) -> int:
        self.published.append((channel, payload))
        return 1


@pytest.fixture
def fake_redis(monkeypatch):
    client = FakeRedis()
    monkeypatch.setattr(ws_module, "_redis_client", lambda: client)
    monkeypatch.setattr(
        ws_module, "invalidate_dashboard_cache", lambda **_kw: None, raising=True
    )
    monkeypatch.setattr(ws_module, "SSE_REDIS_RELAY_ENABLED", True)
    monkeypatch.setattr(ws_module, "_event_counter", 0)
    for ch in list(ws_module._channel_buffers):
        ws_module._channel_buffers[ch].clear()
    for ch in list(ws_module._channel_subscribers):
        ws_module._channel_subscribers[ch].clear()
    return client


@pytest.mark.asyncio
async def test_event_id_comes_from_redis_incr(fake_redis):
    a = await ws_module.broadcast("firewall", "rule_added", {"i": 1})
    b = await ws_module.broadcast("firewall", "rule_added", {"i": 2})
    assert (a, b) == (1, 2)
    assert fake_redis.kv["sse:event_id"] == 2


@pytest.mark.asyncio
async def test_broadcast_xadds_and_publishes(fake_redis):
    eid = await ws_module.broadcast("zones", "zone_changed", {"zone": "iot"})
    entries = fake_redis.streams["sse:events:zones"]
    assert len(entries) == 1
    assert entries[0][0] == f"{eid}-0"
    stored = json.loads(entries[0][1]["d"])
    assert stored["event"] == "zone_changed"
    assert stored["origin"] == ws_module.ORIGIN_ID
    assert fake_redis.published[0][0] == "sse:bcast:zones"


@pytest.mark.asyncio
async def test_alloc_event_id_falls_back_when_redis_down(monkeypatch):
    monkeypatch.setattr(ws_module, "SSE_REDIS_RELAY_ENABLED", True)
    monkeypatch.setattr(ws_module, "_redis_client", lambda: None)
    monkeypatch.setattr(ws_module, "invalidate_dashboard_cache", lambda **_kw: None)
    monkeypatch.setattr(ws_module, "_event_counter", 0)
    eid = await ws_module.broadcast("firewall", "rule_added", {})
    assert eid == 1


@pytest.mark.asyncio
async def test_replay_reads_from_stream_filtered_by_last_id(fake_redis):
    await ws_module.broadcast("devices", "a", {"i": 1})
    await ws_module.broadcast("devices", "b", {"i": 2})
    await ws_module.broadcast("devices", "c", {"i": 3})

    pending = await ws_module._replay_for(["devices"], 1)
    ids = [e["id"] for e in pending]
    assert ids == [2, 3]
    assert [e["event"] for e in pending] == ["b", "c"]


@pytest.mark.asyncio
async def test_replay_survives_deque_wipe_via_stream(fake_redis):
    await ws_module.broadcast("firewall", "a", {"i": 1})
    await ws_module.broadcast("firewall", "b", {"i": 2})
    ws_module._channel_buffers["firewall"].clear()

    pending = await ws_module._replay_for(["firewall"], 1)
    assert [e["id"] for e in pending] == [2]


@pytest.mark.asyncio
async def test_origin_dedup_skips_self_echo(fake_redis):
    queue: asyncio.Queue = asyncio.Queue(maxsize=10)
    ws_module._channel_subscribers["devices"].add(queue)
    try:
        self_env = {
            "id": 5,
            "channel": "devices",
            "event": "device_added",
            "data": {"mac": "aa"},
            "ts": "2026-07-08T00:00:00+00:00",
            "origin": ws_module.ORIGIN_ID,
        }
        delivered = await ws_module._handle_relay_message(json.dumps(self_env))
        assert delivered is False
        assert queue.empty()

        remote_env = dict(self_env, origin="some-other-process")
        delivered = await ws_module._handle_relay_message(json.dumps(remote_env))
        assert delivered is True
        got = await asyncio.wait_for(queue.get(), timeout=1.0)
        assert got["event"] == "device_added"
    finally:
        ws_module._channel_subscribers["devices"].discard(queue)


@pytest.mark.asyncio
async def test_handle_relay_message_rejects_unknown_channel(fake_redis):
    env = {"id": 1, "channel": "bogus", "event": "x", "data": {}, "origin": "other"}
    assert await ws_module._handle_relay_message(json.dumps(env)) is False


@pytest.mark.asyncio
async def test_flag_off_touches_no_redis(monkeypatch):
    client = FakeRedis()
    monkeypatch.setattr(ws_module, "_redis_client", lambda: client)
    monkeypatch.setattr(ws_module, "invalidate_dashboard_cache", lambda **_kw: None)
    monkeypatch.setattr(ws_module, "SSE_REDIS_RELAY_ENABLED", False)
    monkeypatch.setattr(ws_module, "_event_counter", 0)
    ws_module._channel_buffers["firewall"].clear()

    eid = await ws_module.broadcast("firewall", "rule_added", {"i": 1})
    assert eid == 1
    pending = await ws_module._replay_for(["firewall"], 0)
    assert pending == []
    assert len(ws_module._channel_buffers["firewall"]) == 1
    assert client.streams == {}
    assert client.published == []
    assert client.kv == {}
