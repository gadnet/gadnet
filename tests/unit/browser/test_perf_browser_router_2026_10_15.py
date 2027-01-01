from __future__ import annotations

import asyncio
import socket
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.browser import events, notifications, policy, policy_generation
from api.browser import gateway as gw
from api.network.dns_filter import domain_lookup as dl
from api.network.dns_filter.models import DNSListSource, ListType
from api.network.dns_filter.unbound_config_generator import ScopedDomainList

KID_IP = "192.168.1.30"


def _feed(refreshed: str = "2026-10-15T08:00:00+00:00", sha: str = "a" * 64):
    return DNSListSource(
        source_id="src-feed",
        name="feed",
        url="https://lists.example/feed.txt",
        list_type=ListType.BLACKLIST,
        last_refresh=refreshed,
        updated_at=refreshed,
        content_sha256=sha,
        domain_count=2,
    )


@pytest.fixture
def feed_world(monkeypatch):
    from api.network.dns_filter import manager as mm

    m = mm.DNSFilterManager()
    state = {"source": _feed(), "reads": 0, "domains": ["ads.example", "t.example"]}

    async def list_sources(*, require_complete=False):
        return [state["source"]]

    async def get(key):
        assert key == mm.DatabaseKeys.dns_source_domains_key("src-feed")
        state["reads"] += 1
        return {"blocked": list(state["domains"]), "allowed": []}

    monkeypatch.setattr(m, "list_sources", list_sources)
    monkeypatch.setattr(mm, "db", SimpleNamespace(get=get))
    monkeypatch.setattr(m, "_all_zone_ids", AsyncMock(return_value={"trusted"}))
    zone = SimpleNamespace(
        zone_id="trusted",
        enabled_sources=["src-feed"],
        blacklist_enabled=True,
        whitelist_enabled=True,
    )

    async def collect():
        return await m._collect_source_lists([zone], lambda p, r: f"{p}_{r}")

    return m, state, collect


async def test_a_feed_is_decoded_once_per_refresh(feed_world):
    _m, state, collect = feed_world
    first = await collect()
    reads = state["reads"]
    assert reads == 1
    second = await collect()
    assert state["reads"] == reads
    assert first[0].blacklist is second[0].blacklist
    assert first[0].blacklist == {"ads.example", "t.example"}


async def test_a_refreshed_feed_is_read_again(feed_world):
    _m, state, collect = feed_world
    await collect()
    state["domains"] = ["ads.example", "t.example", "new.example"]
    state["source"] = _feed("2026-10-15T09:00:00+00:00", "b" * 64)
    lists = await collect()
    assert "new.example" in lists[0].blacklist
    assert state["reads"] == 2


async def test_a_feed_without_a_refresh_record_is_never_cached(feed_world):
    _m, state, collect = feed_world
    state["source"] = DNSListSource(
        source_id="src-feed", name="feed", url="https://lists.example/f.txt"
    )
    await collect()
    await collect()
    assert state["reads"] == 2


async def test_a_removed_feed_is_forgotten(feed_world):
    m, state, collect = feed_world
    await collect()
    assert m._source_sets
    state["source"] = _feed()
    state["source"].enabled = False
    await collect()
    assert not m._source_sets


def _inputs(lists, **kw) -> dl.LookupInputs:
    return dl.LookupInputs(
        list(lists),
        [],
        [],
        kw.pop("zone_subnets", {"trusted": ["192.168.1.0/24"]}),
        {},
        **kw,
    )


def _principal():
    return gw.Principal(username="kid", session_id="s1")


async def test_the_gateway_reloads_at_once_when_the_generation_moves(monkeypatch):
    block = ScopedDomainList(
        name="g", tag="gg", scope="zone", targets=["trusted"], blacklist={"a.example"}
    )
    loads = [_inputs([]), _inputs([block])]
    monkeypatch.setattr(dl.LookupInputs, "load", AsyncMock(side_effect=loads))
    monkeypatch.setattr(gw, "inputs_ttl_seconds", lambda: 3600)
    monkeypatch.setattr(policy_generation, "check_seconds", lambda: 0.0)
    generation = {"value": 7}

    async def read():
        return generation["value"]

    monkeypatch.setattr(policy_generation, "read", read)
    cache = gw.VerdictCache()
    assert not (await cache.judge("a.example", _principal(), KID_IP)).blocked
    assert not (await cache.judge("a.example", _principal(), KID_IP)).blocked
    generation["value"] = 8
    assert (await cache.judge("a.example", _principal(), KID_IP)).blocked


async def test_an_unreadable_generation_is_not_a_change(monkeypatch):
    monkeypatch.setattr(
        dl.LookupInputs, "load", AsyncMock(side_effect=[_inputs([]), _inputs([])])
    )
    monkeypatch.setattr(gw, "inputs_ttl_seconds", lambda: 3600)
    monkeypatch.setattr(policy_generation, "check_seconds", lambda: 0.0)
    values = iter([3, None, None])

    async def read():
        return next(values)

    monkeypatch.setattr(policy_generation, "read", read)
    cache = gw.VerdictCache()
    await cache.judge("a.example", _principal(), KID_IP)
    await cache.judge("a.example", _principal(), KID_IP)
    assert dl.LookupInputs.load.await_count == 1


async def test_the_dirty_hook_moves_the_counter(monkeypatch):
    bumped = AsyncMock(return_value=1)
    monkeypatch.setattr(policy_generation, "bump", bumped)
    with patch("api.admin.routes.websocket.broadcast", AsyncMock()):
        events.notify_browser_policy_dirty(["kid"], reason="test")
        for _ in range(10):
            await asyncio.sleep(0)
    bumped.assert_awaited()


@pytest.fixture
def built(monkeypatch):
    calls: list[tuple] = []

    async def build(username, client_ip=None):
        calls.append((username, client_ip))
        return {"version": f"v{len(calls)}", "username": username}

    monkeypatch.setattr(policy, "effective_policy_for_user", build)
    monkeypatch.setattr(policy, "snapshot_memo_seconds", lambda: 30)
    monkeypatch.setattr(policy_generation, "read", AsyncMock(return_value=1))
    return calls


async def test_a_snapshot_is_built_once_and_served_from_the_memo(built):
    first = await policy.cached_policy_snapshot("kid", KID_IP)
    again = await policy.cached_policy_snapshot("kid", KID_IP)
    assert first is again and len(built) == 1
    other = await policy.cached_policy_snapshot("kid", "192.168.1.31")
    assert other is not first and len(built) == 2


async def test_concurrent_requests_share_one_build(built):
    results = await asyncio.gather(
        *(policy.cached_policy_snapshot("kid", KID_IP) for _ in range(5))
    )
    assert len(built) == 1
    assert all(r is results[0] for r in results)


async def test_a_wake_drops_the_memo(built):
    await policy.cached_policy_snapshot("kid", KID_IP)
    events.wake_streams("*")
    await policy.cached_policy_snapshot("kid", KID_IP)
    assert len(built) == 2


async def test_a_moved_generation_drops_the_memo(built, monkeypatch):
    monkeypatch.setattr(policy_generation, "check_seconds", lambda: 0.0)
    await policy.cached_policy_snapshot("kid", KID_IP)
    monkeypatch.setattr(policy_generation, "read", AsyncMock(return_value=2))
    await policy.cached_policy_snapshot("kid", KID_IP)
    assert len(built) == 2


async def test_a_minute_boundary_drops_the_memo(built, monkeypatch):
    minute = {"now": 100}
    monkeypatch.setattr(policy, "_minute_now", lambda: minute["now"])
    await policy.cached_policy_snapshot("kid", KID_IP)
    minute["now"] = 101
    await policy.cached_policy_snapshot("kid", KID_IP)
    assert len(built) == 2


async def test_a_zero_ttl_never_memoises(built, monkeypatch):
    monkeypatch.setattr(policy, "snapshot_memo_seconds", lambda: 0)
    await policy.cached_policy_snapshot("kid", KID_IP)
    await policy.cached_policy_snapshot("kid", KID_IP)
    assert len(built) == 2


async def test_an_unknown_user_is_none(monkeypatch):
    monkeypatch.setattr(
        policy, "effective_policy_for_user", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(policy_generation, "read", AsyncMock(return_value=1))
    assert await policy.cached_policy_snapshot("ghost", KID_IP) is None


def test_the_route_answers_304_before_any_build(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from api.browser import routes

    calls: list[str] = []

    async def build(username, client_ip=None):
        calls.append(username)
        return {"version": "v1", "username": username}

    monkeypatch.setattr(policy, "effective_policy_for_user", build)
    monkeypatch.setattr(policy, "snapshot_memo_seconds", lambda: 30)
    monkeypatch.setattr(policy_generation, "read", AsyncMock(return_value=1))
    monkeypatch.setattr(routes.store, "policy_poll_seconds", lambda: 300)
    app = FastAPI()
    app.include_router(routes.browser_router)
    app.dependency_overrides[routes._policy_principal] = lambda: "kid"
    with TestClient(app, client=("10.0.0.5", 50000)) as client:
        first = client.get("/browser/policy")
        assert first.status_code == 200
        assert first.json() == {"version": "v1", "username": "kid", "poll_seconds": 300}
        assert first.headers["ETag"] == '"v1"'
        again = client.get("/browser/policy", headers={"If-None-Match": '"v1"'})
        assert again.status_code == 304
    assert calls == ["kid"]


async def test_scoped_inputs_past_the_ttl_answer_stale_and_refresh(monkeypatch):
    loads = AsyncMock(side_effect=[("old",), ("new",)])
    monkeypatch.setattr(dl, "load_scoped_inputs", loads)
    monkeypatch.setattr(gw, "inputs_ttl_seconds", lambda: 0)
    monkeypatch.setattr(policy_generation, "read", AsyncMock(return_value=1))
    assert await policy._scoped_inputs() == ("old",)
    assert await policy._scoped_inputs() == ("old",)
    await policy._inputs_refresh
    assert policy._inputs_cache[1] == ("new",)


async def test_scoped_inputs_wait_for_a_change(monkeypatch):
    loads = AsyncMock(side_effect=[("old",), ("new",)])
    monkeypatch.setattr(dl, "load_scoped_inputs", loads)
    monkeypatch.setattr(policy_generation, "check_seconds", lambda: 0.0)
    gen = {"v": 1}

    async def read():
        return gen["v"]

    monkeypatch.setattr(policy_generation, "read", read)
    assert await policy._scoped_inputs() == ("old",)
    gen["v"] = 2
    assert await policy._scoped_inputs() == ("new",)


class _InboxDb:
    def __init__(self, users=None, members=()):
        self.rows = dict(users or {})
        self.sets = {"browser:notification_index:s1": set(members)}

    async def scan(self, *a, **k):
        raise AssertionError("pending must not scan users")

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def get(self, key):
        return self.rows.get(key)

    async def mget(self, keys):
        return [self.rows.get(key) for key in keys]

    async def srem(self, key, *values):
        self.sets.setdefault(key, set()).difference_update(values)

    async def delete(self, key):
        self.rows.pop(key, None)


async def test_an_empty_inbox_reads_only_the_index():
    db = _InboxDb()
    session = {"session_id": "s1", "user_uuid": "u1"}
    assert await notifications.pending(db, session) == []


async def test_a_message_is_delivered_after_one_user_read():
    mid = "m" * 20
    db = _InboxDb(
        {
            "users:u1": {"uuid": "u1", "is_active": True, "roles": ["user"]},
            f"browser:notification:s1:{mid}": {
                "id": mid,
                "created_at": "2026-10-15T08:00:00",
                "url": "/admin/x",
                "admin_only": False,
            },
            f"browser:notification:s1:{'a' * 20}": {
                "id": "a" * 20,
                "created_at": "2026-10-15T08:00:01",
                "admin_only": True,
            },
        },
        members=(mid, "a" * 20),
    )
    rows = await notifications.pending(db, {"session_id": "s1", "user_uuid": "u1"})
    assert [r["id"] for r in rows] == [mid]
    assert rows[0]["url"] == "/member/"


async def test_an_inactive_or_unknown_user_gets_nothing():
    mid = "m" * 20
    db = _InboxDb(
        {
            "users:u1": {"uuid": "u1", "is_active": False},
            f"browser:notification:s1:{mid}": {"id": mid, "created_at": "x"},
        },
        members=(mid,),
    )
    assert (
        await notifications.pending(db, {"session_id": "s1", "user_uuid": "u1"}) == []
    )
    assert (
        await notifications.pending(db, {"session_id": "s1", "user_uuid": "u2"}) == []
    )


async def test_the_receiver_record_is_not_reread_on_every_poll():
    class _Db:
        def __init__(self):
            self.gets = 0
            self.rows: dict = {}

        async def get(self, key):
            self.gets += 1
            return self.rows.get(key)

        async def set(self, key, value, expire=None):
            self.rows[key] = value

    db = _Db()
    await notifications.touch_device(db, "s1")
    await notifications.touch_device(db, "s1")
    assert db.gets == 1
    assert "last_seen_at" in db.rows["browser:notification_device:s1"]


async def test_a_token_poll_touches_the_session_throttled(monkeypatch):
    from api.browser import store

    touched = AsyncMock()
    monkeypatch.setattr(store, "touch_session", touched)
    monkeypatch.setattr(store, "token_bind_ip_enabled", lambda: False)
    monkeypatch.setattr(
        store,
        "get_session",
        AsyncMock(return_value={"username": "kid", "user_uuid": "u-kid"}),
    )

    class _Db:
        async def get(self, key):
            return {"session_id": "s1", "username": "kid"}

        async def get_user_by_username(self, username):
            return {"username": username, "uuid": "u-kid", "is_active": True}

    monkeypatch.setattr(store, "db", _Db())
    for _ in range(3):
        assert await store.verify_tunnel_token("tok", "10.0.0.5")
    assert touched.await_count == 1
    assert await store.verify_tunnel_token("tok", "10.0.0.6")
    assert touched.await_count == 2


@pytest.mark.parametrize(
    "available",
    [
        {socket.AF_INET: "192.0.2.41", socket.AF_INET6: "2001:db8::41"},
        {socket.AF_INET: "192.0.2.41"},
        {socket.AF_INET6: "2001:db8::41"},
        {},
    ],
)
def test_system_resolver_queries_both_families_independently(monkeypatch, available):
    seen = []

    def lookup(host, port, family, socktype, proto):
        seen.append(family)
        if family not in available:
            raise socket.gaierror(socket.EAI_NONAME, "no address for this family")
        return [(family, socktype, proto, "", (available[family], port))]

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    if available:
        assert gw._system_getaddrinfo("example.org", 443) == list(available.values())
    else:
        with pytest.raises(socket.gaierror):
            gw._system_getaddrinfo("example.org", 443)
    assert seen == [socket.AF_INET, socket.AF_INET6]


async def test_concurrent_lookups_of_one_name_share_one_query(monkeypatch):
    calls: list[str] = []

    def slow(host, port):
        calls.append(host)
        time.sleep(0.05)
        return ["93.184.216.34"]

    monkeypatch.setattr(gw, "_system_getaddrinfo", slow)
    resolver = gw.Resolver()
    try:
        answers = await asyncio.gather(
            *(resolver.resolve("example.org", 443, 5.0) for _ in range(8))
        )
        assert calls == ["example.org"]
        assert all(a == ["93.184.216.34"] for a in answers)
        assert await resolver.resolve("example.org", 443, 5.0) == ["93.184.216.34"]
        assert calls == ["example.org"]
    finally:
        resolver.close()


async def test_a_failed_lookup_is_not_cached(monkeypatch):
    outcomes = iter([socket.gaierror("nope"), ["93.184.216.34"]])

    def flaky(host, port):
        result = next(outcomes)
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(gw, "_system_getaddrinfo", flaky)
    resolver = gw.Resolver()
    try:
        with pytest.raises(socket.gaierror):
            await resolver.resolve("example.org", 443, 5.0)
        assert await resolver.resolve("example.org", 443, 5.0) == ["93.184.216.34"]
    finally:
        resolver.close()


async def test_a_zero_ttl_resolves_every_time(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(gw, "dns_cache_seconds", lambda: 0)
    monkeypatch.setattr(
        gw, "_system_getaddrinfo", lambda h, p: calls.append(h) or ["93.184.216.34"]
    )
    resolver = gw.Resolver()
    try:
        await resolver.resolve("example.org", 443, 5.0)
        await resolver.resolve("example.org", 443, 5.0)
        assert calls == ["example.org", "example.org"]
    finally:
        resolver.close()


async def test_a_cached_private_answer_is_still_refused_on_every_connect(
    monkeypatch,
):
    calls: list[str] = []

    def rebinding(host, port):
        calls.append(host)
        return ["192.168.1.20"]

    monkeypatch.setattr(gw, "_system_getaddrinfo", rebinding)
    gateway = gw.Gateway()
    try:
        for _ in range(2):
            with pytest.raises(gw.RequestError) as err:
                await gateway._connect(gw.Target("CONNECT", "rebind.example", 443))
            assert err.value.code == "address_not_public"
        assert calls == ["rebind.example"]
        assert gateway.stats.refused_range == 2
    finally:
        await gateway.close()


async def test_a_dead_first_address_falls_back_after_the_stagger(monkeypatch):
    opened: list[str] = []
    cancelled: list[str] = []

    async def fake_open(address, port, timeout):
        opened.append(address)
        if address == "2001:db8::1":
            try:
                await asyncio.sleep(timeout)
            except asyncio.CancelledError:
                cancelled.append(address)
                raise
            raise TimeoutError
        return ("reader", SimpleNamespace(close=lambda: None))

    monkeypatch.setattr(gw, "_open_one", fake_open)
    started = time.monotonic()
    result = await gw.open_staggered(
        ["2001:db8::1", "93.184.216.34"], 443, delay=0.05, timeout=10.0
    )
    assert result[0] == "reader"
    assert time.monotonic() - started < 1.0
    assert opened == ["2001:db8::1", "93.184.216.34"]
    assert cancelled == ["2001:db8::1"]


async def test_a_refused_address_starts_the_next_at_once(monkeypatch):
    async def fake_open(address, port, timeout):
        if address == "a":
            raise ConnectionRefusedError
        return ("ok", SimpleNamespace(close=lambda: None))

    monkeypatch.setattr(gw, "_open_one", fake_open)
    started = time.monotonic()
    result = await gw.open_staggered(["a", "b"], 443, delay=5.0, timeout=10.0)
    assert result[0] == "ok" and time.monotonic() - started < 1.0


async def test_every_address_failing_raises_the_last_error(monkeypatch):
    async def fake_open(address, port, timeout):
        raise ConnectionRefusedError(address)

    monkeypatch.setattr(gw, "_open_one", fake_open)
    with pytest.raises(ConnectionRefusedError):
        await gw.open_staggered(["a", "b", "c"], 443, delay=0.0, timeout=1.0)


async def test_a_second_winner_is_closed(monkeypatch):
    closed: list[str] = []

    async def fake_open(address, port, timeout):
        await asyncio.sleep(0.02)
        return (address, SimpleNamespace(close=lambda: closed.append(address)))

    monkeypatch.setattr(gw, "_open_one", fake_open)
    result = await gw.open_staggered(["a", "b"], 443, delay=0.001, timeout=1.0)
    await asyncio.sleep(0.05)
    loser = "b" if result[0] == "a" else "a"
    assert closed in ([], [loser])


def test_families_are_interleaved():
    assert gw._interleave(["2001:db8::1", "2001:db8::2", "1.2.3.4", "5.6.7.8"]) == [
        "2001:db8::1",
        "1.2.3.4",
        "2001:db8::2",
        "5.6.7.8",
    ]


def test_zones_for_an_address_from_parsed_networks():
    inputs = _inputs(
        [],
        zone_subnets={
            "trusted": ["192.168.1.0/24", "fd00:1::/64"],
            "iot": ["192.168.20.0/24", "not-a-subnet"],
        },
    )
    assert inputs.zones_for_ip(KID_IP) == {"trusted"}
    assert inputs.zones_for_ip("fd00:1::5") == {"trusted"}
    assert inputs.zones_for_ip("::ffff:192.168.20.7") == {"iot"}
    assert inputs.zones_for_ip("10.9.9.9") == set()


def test_the_client_is_memoised_per_person_and_address():
    inputs = _inputs([])
    first = inputs.client_for("kid", KID_IP)
    assert inputs.client_for("kid", f"::ffff:{KID_IP}") is first
    assert inputs.client_for("mum", KID_IP) is not first
    assert first.signature() == first.signature()


def test_zone_networks_are_parsed_once_per_inputs():
    local = gw.LocalDestinations()
    local._at = time.monotonic()
    zones = {"iot": ["2a01:4f8:9::/64"]}
    with patch.object(gw.ipaddress, "ip_network", wraps=gw.ipaddress.ip_network) as p:
        assert local.forbids("2a01:4f8:9::5", zones)
        assert not local.forbids("93.184.216.34", zones)
        assert p.call_count == 1
        assert local.forbids("2a01:4f8:9::6", {"iot": ["2a01:4f8:9::/64"]})
        assert p.call_count == 2


def test_the_ai_catalogue_is_not_restatted_per_connect(monkeypatch):
    from api.network.ai_access import catalog as cat
    from api.network.ai_access.usage import AIUsageRecorder

    loads = []
    real = cat.load_catalog

    def counting():
        loads.append(1)
        return real()

    monkeypatch.setattr(cat, "load_catalog", counting)
    recorder = AIUsageRecorder("gateway")
    for _ in range(5):
        recorder.record("192.168.1.30", "chatgpt.com", blocked=False)
    assert len(loads) == 1


async def test_the_reader_limit_is_raised_after_the_head():
    reader = asyncio.StreamReader(limit=gw.MAX_HEAD_BYTES)
    gw._widen_reader(reader)
    assert reader._limit == gw.RELAY_CHUNK_BYTES
