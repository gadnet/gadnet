from __future__ import annotations

import asyncio
import json
from collections import defaultdict, deque
from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import admin_user, module
from fastapi import HTTPException
from fastapi.responses import JSONResponse, StreamingResponse
from redis.exceptions import ResponseError

import api.admin.routes.websocket as ws


class FakeRedis:
    def __init__(self):
        self.counter = 0
        self.streams: dict[str, list] = defaultdict(list)
        self.published: list = []
        self.xadd_conflict = False
        self.fail_incr = False
        self.fail_xrange = False
        self.fail_get = False

    async def incr(self, key):
        if self.fail_incr:
            raise ConnectionError("down")
        self.counter += 1
        return self.counter

    async def get(self, key):
        if self.fail_get:
            raise ConnectionError("down")
        return str(self.counter) if self.counter else None

    async def xadd(self, key, fields, id=None, maxlen=None, approximate=None):
        if id is not None and self.xadd_conflict:
            raise ResponseError("equal or smaller")
        self.streams[key].append((id or "auto", fields))
        return id

    async def publish(self, channel, payload):
        self.published.append((channel, payload))
        return 1

    async def xrange(self, key, min, max):
        if self.fail_xrange:
            raise ConnectionError("down")
        return list(self.streams.get(key, []))


@pytest.fixture
def bus(monkeypatch):
    monkeypatch.setattr(ws, "_channel_buffers", defaultdict(lambda: deque(maxlen=1000)))
    monkeypatch.setattr(ws, "_channel_subscribers", defaultdict(set))
    monkeypatch.setattr(ws, "_event_counter", 0)
    monkeypatch.setattr(ws, "_total_connections", 0)
    monkeypatch.setattr(ws, "_state_lock", asyncio.Lock())
    redis = FakeRedis()
    holder = {"client": redis}
    monkeypatch.setattr(ws, "_redis_client", lambda: holder["client"])
    monkeypatch.setattr(ws, "SSE_REDIS_RELAY_ENABLED", True)
    invalidated = []
    monkeypatch.setattr(
        ws, "invalidate_dashboard_cache", lambda panels=None: invalidated.append(panels)
    )
    devices_pkg = module("api.devices")
    dev_invalidations = []

    class DevMgr:
        def invalidate_devices_cache(self):
            dev_invalidations.append(True)

        async def get_device_stats(self):
            return SimpleNamespace(
                model_dump=lambda: {"total_devices": 5, "online_devices": 2}
            )

    devmgr = DevMgr()
    monkeypatch.setattr(devices_pkg, "device_manager", devmgr, raising=False)
    return SimpleNamespace(
        redis=redis,
        holder=holder,
        invalidated=invalidated,
        dev_invalidations=dev_invalidations,
        devmgr=devmgr,
        mp=monkeypatch,
    )


async def test_broadcast_relay_and_local_fanout(bus):
    queue: asyncio.Queue = asyncio.Queue()
    assert await ws._attach(queue, ["devices"]) is True
    eid = await ws.broadcast("devices", "device_added", {"mac": "aa"})
    assert eid == 1
    envelope = queue.get_nowait()
    assert envelope["data"] == {"mac": "aa"} and envelope["origin"] == ws.ORIGIN_ID
    assert bus.redis.streams["sse:events:devices"][0][0] == "1-0"
    assert bus.redis.published[0][0] == "sse:bcast:devices"
    assert bus.invalidated == [["device_stats", "admin_device"]]
    assert bus.dev_invalidations == [True]
    assert len(ws._channel_buffers["devices"]) == 1
    await ws._detach(queue, ["devices"])
    assert ws._total_connections == 0


async def test_broadcast_unknown_channel_and_no_persist(bus):
    assert await ws.broadcast("nope", "x", {}) == 0
    bus.redis.xadd_conflict = True
    await ws.broadcast("firewall", "rule", {"n": 1})
    assert bus.redis.streams["sse:events:firewall"][0][0] == "auto"
    await ws.broadcast("audit", "evt", {}, persist=False)
    assert "sse:events:audit" not in bus.redis.streams
    assert len(ws._channel_buffers.get("audit", ())) == 0


async def test_event_id_fallbacks(bus):
    bus.redis.fail_incr = True
    assert await ws._alloc_event_id() == 1
    bus.holder["client"] = None
    assert await ws._alloc_event_id() == 2
    await ws._relay_publish("devices", 3, {"id": 3}, True)
    bus.mp.setattr(ws, "SSE_REDIS_RELAY_ENABLED", False)
    assert await ws._alloc_event_id() == 3


async def test_relay_publish_swallows_failures(bus):
    async def broken(channel, payload):
        raise ConnectionError("publish failed")

    bus.redis.publish = broken
    await ws._relay_publish("devices", 1, {"id": 1}, persist=False)
    assert bus.redis.streams == {}


async def test_fanout_evicts_full_queues(bus):
    full: asyncio.Queue = asyncio.Queue(maxsize=1)
    full.put_nowait("old")
    ok: asyncio.Queue = asyncio.Queue()
    await ws._attach(full, ["zones"])
    await ws._attach(ok, ["zones"])
    await ws._fanout_local("zones", {"id": 1})
    assert ok.get_nowait() == {"id": 1}
    assert full not in ws._channel_subscribers["zones"]


async def test_attach_respects_connection_cap(bus):
    bus.mp.setattr(ws, "MAX_SSE_CONNECTIONS", 1)
    q1, q2 = asyncio.Queue(), asyncio.Queue()
    assert await ws._attach(q1, ["devices"]) is True
    assert await ws._attach(q2, ["devices"]) is False
    await ws._detach(q1, ["devices"])


async def test_invalidation_errors_are_swallowed(bus):
    def boom(panels=None):
        raise RuntimeError("cache down")

    bus.mp.setattr(ws, "invalidate_dashboard_cache", boom)

    class BadDevMgr:
        def invalidate_devices_cache(self):
            raise RuntimeError("x")

    bus.mp.setattr(module("api.devices"), "device_manager", BadDevMgr(), raising=False)
    ws._invalidate_caches_for("devices")
    ws._invalidate_caches_for("connections")


async def test_handle_relay_message(bus):
    queue: asyncio.Queue = asyncio.Queue()
    await ws._attach(queue, ["certs"])
    remote = {
        "id": 9,
        "channel": "certs",
        "origin": "other",
        "event": "x",
        "data": {},
        "ts": "t",
    }
    assert await ws._handle_relay_message(json.dumps(remote).encode()) is True
    assert queue.get_nowait()["id"] == 9
    assert bus.invalidated == [["health_checks", "crypto_summary"]]
    own = dict(remote, origin=ws.ORIGIN_ID)
    assert await ws._handle_relay_message(json.dumps(own)) is False
    assert (
        await ws._handle_relay_message(json.dumps(dict(remote, channel="evil")))
        is False
    )
    assert await ws._handle_relay_message(b"\xff not json") is False
    assert ws._decode_envelope("[1]") is None


def test_decode_stream_fields():
    env = {"id": 1}
    assert ws._decode_stream_fields({"d": json.dumps(env)}) == env
    assert ws._decode_stream_fields({b"d": json.dumps(env).encode()}) == env
    assert ws._decode_stream_fields({"x": 1}) is None
    assert ws._decode_stream_fields({"d": "[1]"}) is None
    assert ws._decode_stream_fields({"d": "{bad"}) is None
    assert ws._decode_stream_fields("nope") is None


async def test_notify_helpers_and_enrichment(bus, monkeypatch):
    async def blocked():
        return 7

    monkeypatch.setattr(ws, "_blocked_connections_24h", blocked)
    monkeypatch.setattr(
        module("api.devices.manager"), "device_manager", bus.devmgr, raising=False
    )
    queue: asyncio.Queue = asyncio.Queue()
    await ws._attach(queue, ["devices", "firewall", "certs", "zones"])
    await ws.notify_device_change("device_added", "aa:bb", {"name": "Phone"})
    data = queue.get_nowait()["data"]
    assert data == {
        "mac_address": "aa:bb",
        "name": "Phone",
        "total_devices": 5,
        "online_devices": 2,
        "blocked_today": 7,
    }
    await ws.broadcast_device_update("device_removed", {"mac": "aa"})
    await ws.notify_firewall_change("rule_added", {"total_rules": 3})
    await ws.notify_cert_change("cert_issued", None)
    await ws.notify_zone_change("zone_created", {"zone_id": "lab"})
    events = [queue.get_nowait()["event"] for _ in range(4)]
    assert events == ["device_removed", "rule_added", "cert_issued", "zone_created"]


async def test_enrichment_variants(bus, monkeypatch):
    mgr_mod = module("api.devices.manager")

    class DictStats:
        async def get_device_stats(self):
            return {"total_devices": 1}

    async def no_blocked():
        return None

    monkeypatch.setattr(ws, "_blocked_connections_24h", no_blocked)
    monkeypatch.setattr(mgr_mod, "device_manager", DictStats(), raising=False)
    assert await ws._enrich_device_payload({}) == {"total_devices": 1}

    class OddStats:
        async def get_device_stats(self):
            return 42

    monkeypatch.setattr(mgr_mod, "device_manager", OddStats(), raising=False)
    assert await ws._enrich_device_payload({"a": 1}) == {"a": 1}

    class Broken:
        async def get_device_stats(self):
            raise RuntimeError("redis")

    monkeypatch.setattr(mgr_mod, "device_manager", Broken(), raising=False)
    assert await ws._enrich_device_payload({"a": 1}) == {"a": 1}


async def test_last_event_id_parsing(bus):
    assert await ws._parse_last_event_id(None) == 0
    assert await ws._parse_last_event_id("abc") == 0
    assert await ws._parse_last_event_id("-3") == 0
    bus.redis.counter = 10
    assert await ws._parse_last_event_id("8") == 8
    assert await ws._parse_last_event_id(str(10 + 1000 * 16 + 1)) == 0
    bus.redis.fail_get = True
    bus.mp.setattr(ws, "_event_counter", 4)
    assert await ws._current_max_event_id() == 4


async def test_replay_from_stream_and_deque(bus):
    for i in (1, 2, 3):
        await ws.broadcast("devices", f"e{i}", {"i": i})
    replay = await ws._replay_for(["devices"], 1)
    assert [e["id"] for e in replay] == [2, 3]
    assert await ws._replay_for(["devices"], 0) == []
    bus.redis.fail_xrange = True
    replay = await ws._replay_for(["devices"], 2)
    assert [e["id"] for e in replay] == [3]


class FakeRequest:
    def __init__(self, disconnect_after: int, headers=None):
        self.calls = 0
        self.disconnect_after = disconnect_after
        self.headers = headers or {}

    async def is_disconnected(self):
        self.calls += 1
        return self.calls > self.disconnect_after


async def test_generator_replay_live_and_detach(bus):
    await ws.broadcast("devices", "old", {"n": 1})
    queue: asyncio.Queue = asyncio.Queue()
    await ws._attach(queue, ["devices"])
    queue.put_nowait(
        {"id": 5, "channel": "devices", "event": "live", "data": {"x": 1}, "ts": "t"}
    )
    gen = ws._multi_channel_generator(
        FakeRequest(disconnect_after=2), queue, ["devices"], 0
    )
    frames = [f async for f in gen]
    assert frames[0].startswith("id: 0\nevent: connected")
    assert frames[1].startswith("id: 5\nevent: live")
    assert ws._total_connections == 0

    await ws._attach(queue, ["devices"])
    gen = ws._multi_channel_generator(
        FakeRequest(disconnect_after=0), queue, ["devices"], 0
    )
    frames = [f async for f in gen]
    assert len(frames) == 1
    await ws._attach(queue, ["devices"])
    bus.redis.streams["sse:events:devices"].append(
        (
            "9-0",
            {
                "d": json.dumps(
                    {"id": 9, "channel": "devices", "event": "r", "data": {}, "ts": "t"}
                )
            },
        )
    )
    gen = ws._multi_channel_generator(
        FakeRequest(disconnect_after=0), queue, ["devices"], 1
    )
    frames = [f async for f in gen]
    assert [f.split("\n")[1] for f in frames] == ["event: connected", "event: r"]


async def test_generator_keepalive_ping(bus, monkeypatch):
    queue: asyncio.Queue = asyncio.Queue()
    await ws._attach(queue, ["system"])

    async def timeout_wait_for(coro, timeout):
        coro.close()
        raise TimeoutError

    monkeypatch.setattr(ws.asyncio, "wait_for", timeout_wait_for)
    gen = ws._multi_channel_generator(
        FakeRequest(disconnect_after=1), queue, ["system"], 0
    )
    frames = [f async for f in gen]
    assert "event: ping" in frames[1]


async def test_events_endpoint(bus):
    u = admin_user()
    with pytest.raises(HTTPException) as exc:
        await ws.admin_events_stream(FakeRequest(0), channels="bogus", current_user=u)
    assert exc.value.status_code == 422
    resp = await ws.admin_events_stream(
        FakeRequest(0, {"Last-Event-ID": "0"}),
        channels="devices, zones,bogus",
        current_user=u,
    )
    assert isinstance(resp, StreamingResponse)
    assert resp.headers["x-accel-buffering"] == "no"
    assert ws._total_connections == 1
    legacy = await ws.device_updates_stream(FakeRequest(0), current_user=u)
    assert isinstance(legacy, StreamingResponse)

    bus.mp.setattr(ws, "MAX_SSE_CONNECTIONS", 2)
    full = await ws.admin_events_stream(
        FakeRequest(0), channels="devices", current_user=u
    )
    assert isinstance(full, JSONResponse) and full.status_code == 503
    full = await ws.device_updates_stream(FakeRequest(0), current_user=u)
    assert full.status_code == 503

    status = await ws.device_stream_status(current_user=u)
    assert status["active_connections"] == 2
    assert status["per_channel"]["devices"] == 2
    assert status["relay_enabled"] is True


async def test_redis_subscriber(bus, monkeypatch):
    queue: asyncio.Queue = asyncio.Queue()
    await ws._attach(queue, ["users"])
    remote = json.dumps(
        {
            "id": 1,
            "channel": "users",
            "origin": "x",
            "event": "e",
            "data": {},
            "ts": "t",
        }
    )
    script = [
        None,
        {"type": "psubscribe"},
        {"type": "pmessage", "data": remote},
    ]
    closed = []

    class PubSub:
        def __init__(self, fail_close=False):
            self.fail_close = fail_close

        async def psubscribe(self, pattern):
            assert pattern == "sse:bcast:*"

        async def get_message(self, ignore_subscribe_messages, timeout):
            if script:
                return script.pop(0)
            raise ConnectionError("socket closed")

        async def aclose(self):
            if self.fail_close:
                raise RuntimeError("aclose")
            closed.append("aclose")

        async def close(self):
            raise RuntimeError("close")

    pubsubs = [PubSub(), PubSub(fail_close=True)]
    bus.redis.pubsub = lambda: pubsubs.pop(0)
    clients = [None, bus.redis, bus.redis]
    monkeypatch.setattr(
        ws, "_redis_client", lambda: clients.pop(0) if clients else bus.redis
    )
    sleeps = []

    async def fake_sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) >= 3:
            raise asyncio.CancelledError

    monkeypatch.setattr(ws.asyncio, "sleep", fake_sleep)
    with pytest.raises(asyncio.CancelledError):
        await ws.sse_redis_subscriber()
    assert queue.get_nowait()["id"] == 1
    assert sleeps == [1.0, 1.0, 1.0]
    assert closed == ["aclose"]


async def test_redis_subscriber_disabled(bus):
    bus.mp.setattr(ws, "SSE_REDIS_RELAY_ENABLED", False)
    assert await ws.sse_redis_subscriber() is None
