from __future__ import annotations

import asyncio
import socket
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.browser import gateway as gw
from api.network.dns_filter import domain_lookup as dl
from api.network.dns_filter.models import (
    CategoryAction,
    CategoryRule,
    DomainCategory,
    DomainFilterPolicy,
    PolicyAssignment,
    PolicyAssignmentScope,
)
from api.network.dns_filter.unbound_config_generator import ScopedDomainList

KID_IP = "192.168.1.30"
OTHER_IP = "192.168.1.40"
MAC = "aa:bb:cc:dd:ee:01"
UUID = "0f0e0d0c-0b0a-4908-8706-050403020100"


def _block_policy(pid: str = "p-ads", category=DomainCategory.MALWARE):
    return DomainFilterPolicy(
        policy_id=pid,
        name=pid,
        category_rules=[CategoryRule(category=category, action=CategoryAction.BLOCK)],
    )


def _everyone(pid: str = "p-ads") -> PolicyAssignment:
    return PolicyAssignment(
        assignment_id=f"a-{pid}", policy_id=pid, scope=PolicyAssignmentScope.ALL
    )


def _source(category=DomainCategory.MALWARE, refreshed="2026-10-08T10:00:00"):
    return SimpleNamespace(
        source_id="src-1",
        category=category,
        enabled=True,
        last_refresh=refreshed,
        domain_count=2,
        updated_at=refreshed,
    )


@pytest.fixture
def category_world(monkeypatch):
    from api.network.dns_filter.category_manager import category_manager

    dl.category_domain_cache._entries.clear()
    state = {"sources": [_source()], "reads": 0}

    async def get_domains(category):
        state["reads"] += 1
        return {"ads.example", "tracker.example"}

    async def list_sources(category=None):
        return list(state["sources"])

    monkeypatch.setattr(category_manager, "get_category_domains", get_domains)
    monkeypatch.setattr(category_manager, "list_category_sources", list_sources)
    monkeypatch.setattr(
        category_manager,
        "_build_zone_inputs",
        AsyncMock(return_value=({}, {}, {})),
    )
    monkeypatch.setattr(
        dl,
        "load_scoped_inputs",
        AsyncMock(return_value=([], [_block_policy()], [_everyone()])),
    )
    yield state
    dl.category_domain_cache._entries.clear()


async def test_category_sets_are_read_once_per_load_not_per_verdict(category_world):
    inputs = await dl.LookupInputs.load()
    assert category_world["reads"] == 1
    for host in ("ads.example", "www.tracker.example", "news.example"):
        await dl.decide_for_person(host, "kid", KID_IP, inputs)
    assert category_world["reads"] == 1
    verdict = await dl.decide_for_person("x.ads.example", "kid", KID_IP, inputs)
    assert verdict.blocked and verdict.source == "category:malware"


async def test_category_sets_are_reread_only_when_a_source_changed(category_world):
    first = await dl.LookupInputs.load()
    second = await dl.LookupInputs.load()
    assert category_world["reads"] == 1
    assert first.revision == second.revision
    category_world["sources"] = [_source(refreshed="2026-10-08T11:00:00")]
    third = await dl.LookupInputs.load()
    assert category_world["reads"] == 2
    assert third.revision != second.revision


async def test_a_one_off_lookup_still_reads_the_category_itself():
    from api.network.dns_filter.category_manager import category_manager

    client = dl._Client(set(), None, {"kid"})
    with patch.object(
        category_manager,
        "get_category_domains",
        AsyncMock(return_value={"ads.example"}),
    ) as read:
        verdict = await dl._decide(
            "ads.example", client, [], [_block_policy()], [_everyone()]
        )
    assert verdict["blocked"] is True
    read.assert_awaited_once()


def _inputs(lists, policies=(), assignments=(), **kw) -> dl.LookupInputs:
    return dl.LookupInputs(
        list(lists),
        list(policies),
        list(assignments),
        kw.pop("zone_subnets", {"trusted": ["192.168.1.0/24"]}),
        kw.pop("members_by_role", {}),
        **kw,
    )


async def test_a_device_rule_by_mac_reaches_the_gateway():
    device_list = ScopedDomainList(
        name="ai-device",
        tag="gd_ai",
        scope="device",
        targets=[MAC],
        blacklist={"chatgpt.com"},
    )
    inputs = _inputs([device_list], device_ips={MAC.upper(): KID_IP})
    on_device = await dl.decide_for_person("chatgpt.com", "kid", KID_IP, inputs)
    elsewhere = await dl.decide_for_person("chatgpt.com", "kid", OTHER_IP, inputs)
    assert on_device.blocked and on_device.source == "device:ai-device"
    assert not elsewhere.blocked


async def test_a_device_policy_by_certificate_uuid_reaches_the_gateway():
    assignment = PolicyAssignment(
        assignment_id="d1",
        policy_id="p-ads",
        scope=PolicyAssignmentScope.DEVICE,
        device_uuid=UUID,
    )
    inputs = _inputs(
        [],
        [_block_policy()],
        [assignment],
        device_ips={UUID: KID_IP, MAC: KID_IP},
        category_domains={"malware": frozenset({"ads.example"})},
    )
    assert (await dl.decide_for_person("ads.example", "kid", KID_IP, inputs)).blocked
    assert not (
        await dl.decide_for_person("ads.example", "kid", OTHER_IP, inputs)
    ).blocked


async def test_a_zone_exemption_of_any_device_key_is_honoured():
    zone_list = ScopedDomainList(
        name="zone-trusted",
        tag="gz_t",
        scope="zone",
        targets=["trusted"],
        blacklist={"games.example"},
        excluded_devices=[MAC],
    )
    inputs = _inputs([zone_list], device_ips={MAC: KID_IP, UUID: KID_IP})
    assert not (
        await dl.decide_for_person("games.example", "kid", KID_IP, inputs)
    ).blocked
    assert (
        await dl.decide_for_person("games.example", "kid", OTHER_IP, inputs)
    ).blocked


async def test_the_shared_address_rule_applies_through_the_gateway():
    zone_list = ScopedDomainList(
        name="zone-trusted",
        tag="gz_t",
        scope="zone",
        targets=["trusted"],
        blacklist={"videos.example"},
    )
    kid_allow = ScopedDomainList(
        name="user-kid",
        tag="gu_kid",
        scope="user",
        targets=["kid"],
        whitelist={"videos.example"},
    )
    parent_block = ScopedDomainList(
        name="user-parent",
        tag="gu_parent",
        scope="user",
        targets=["parent"],
        blacklist={"shop.example"},
    )
    lists = [zone_list, kid_allow, parent_block]
    alone = _inputs(lists, user_device_ips={"kid": [KID_IP]})
    shared = _inputs(lists, user_device_ips={"kid": [KID_IP], "parent": [KID_IP]})

    assert not (
        await dl.decide_for_person("videos.example", "kid", KID_IP, alone)
    ).blocked
    assert not (
        await dl.decide_for_person("shop.example", "kid", KID_IP, alone)
    ).blocked
    assert (await dl.decide_for_person("videos.example", "kid", KID_IP, shared)).blocked
    assert (await dl.decide_for_person("shop.example", "kid", KID_IP, shared)).blocked


async def test_an_ipv4_mapped_client_address_is_the_same_address():
    device_list = ScopedDomainList(
        name="ai-device",
        tag="gd_ai",
        scope="device",
        targets=[MAC],
        blacklist={"chatgpt.com"},
    )
    inputs = _inputs([device_list], device_ips={MAC: KID_IP})
    verdict = await dl.decide_for_person(
        "chatgpt.com", "kid", f"::ffff:{KID_IP}", inputs
    )
    assert verdict.blocked
    assert verdict.zone_id == "trusted"


def _principal(via="token", serial=None):
    return gw.Principal(username="kid", session_id="s1", via=via, serial=serial)


async def test_verdicts_survive_an_unchanged_reload_and_clear_on_a_change(
    monkeypatch,
):
    block = ScopedDomainList(
        name="g", tag="gg", scope="zone", targets=["trusted"], blacklist={"a.example"}
    )
    changed_inputs = _inputs([block])
    loads = [_inputs([]), _inputs([]), changed_inputs, changed_inputs]
    monkeypatch.setattr(dl.LookupInputs, "load", AsyncMock(side_effect=loads))
    monkeypatch.setattr(gw, "inputs_ttl_seconds", lambda: 0)
    decided = []
    real = dl.decide_for_person

    async def counting(*args):
        decided.append(args[0])
        return await real(*args)

    monkeypatch.setattr(dl, "decide_for_person", counting)
    cache = gw.VerdictCache()
    changed = []
    cache.add_listener(lambda: changed.append(True))

    async def settle():
        for _ in range(5):
            await asyncio.sleep(0)

    assert not (await cache.judge("a.example", _principal(), KID_IP)).blocked
    assert not (await cache.judge("a.example", _principal(), KID_IP)).blocked
    await settle()
    assert not (await cache.judge("a.example", _principal(), KID_IP)).blocked
    assert decided == ["a.example"]
    assert changed == []
    await settle()
    assert changed == [True]
    assert (await cache.judge("a.example", _principal(), KID_IP)).blocked
    assert decided == ["a.example", "a.example"]


async def test_a_reload_never_makes_a_judge_wait(monkeypatch):
    release = asyncio.Event()
    first = _inputs([])

    async def load():
        if load.calls:
            await release.wait()
        load.calls += 1
        return first

    load.calls = 0
    monkeypatch.setattr(dl.LookupInputs, "load", load)
    cache = gw.VerdictCache()
    await cache.warm()
    monkeypatch.setattr(gw, "inputs_ttl_seconds", lambda: 0)
    started = time.monotonic()
    verdict = await asyncio.wait_for(
        cache.judge("b.example", _principal(), KID_IP), timeout=1
    )
    assert not verdict.blocked
    assert time.monotonic() - started < 0.5
    assert cache._reload is not None and not cache._reload.done()
    release.set()
    await cache._reload


class _SSL:
    def getpeercert(self, binary_form=False):
        return b"der-bytes"


async def test_a_certificate_principal_is_cached_and_still_checked_for_revocation(
    monkeypatch,
):
    auth = gw.Authenticator()
    verify = AsyncMock(return_value=(_principal("certificate", "123"), True))
    monkeypatch.setattr(auth, "_verify_certificate", verify)
    live = {"value": {"session_id": "s1"}}

    async def session_for_serial(serial, *, expected_thumbprint=None):
        assert serial == "123"
        return live["value"]

    monkeypatch.setattr("api.browser.certs.session_for_serial", session_for_serial)

    first = await auth.from_certificate(_SSL(), KID_IP)
    second = await auth.from_certificate(_SSL(), KID_IP)
    assert first is not None and second == first
    assert verify.await_count == 1
    await auth.from_certificate(_SSL(), OTHER_IP)
    assert verify.await_count == 2

    live["value"] = None
    assert await auth.from_certificate(_SSL(), KID_IP) is None


async def test_forget_session_drops_cached_principals(monkeypatch):
    auth = gw.Authenticator()
    monkeypatch.setattr(
        auth,
        "_verify_certificate",
        AsyncMock(return_value=(_principal("certificate", "123"), True)),
    )
    await auth.from_certificate(_SSL(), KID_IP)
    assert auth._cert_cache
    auth.forget_session("s1")
    assert not auth._cert_cache


async def test_principal_alive_asks_the_session_not_the_token(monkeypatch):
    from api.browser import store

    auth = gw.Authenticator()
    session = {"value": {"session_id": "s1", "username": "kid", "user_uuid": "u-kid"}}
    monkeypatch.setattr(
        store.db,
        "get_user_by_username",
        AsyncMock(return_value={"uuid": "u-kid", "is_active": True}),
    )
    monkeypatch.setattr(
        store, "get_session", AsyncMock(side_effect=lambda s: session["value"])
    )
    assert await auth.principal_alive(_principal()) is True
    session["value"] = {"session_id": "s1", "revoked": True}
    assert await auth.principal_alive(_principal()) is False
    monkeypatch.setattr(store, "get_session", AsyncMock(side_effect=OSError("redis")))
    assert await auth.principal_alive(_principal()) is None


class _Auth:
    def __init__(self):
        self.alive: bool | None = True

    async def from_certificate(self, ssl_object, ip=None):
        return None

    async def from_header(self, value, ip):
        return _principal() if value == "Bearer good" else None

    async def note_alive(self, principal, ip):
        return None

    async def principal_alive(self, principal):
        return self.alive

    def forget_session(self, session_id):
        return None


class _Verdicts:
    def __init__(self):
        self.blocked: set[str] = set()

    async def judge(self, host, principal, ip):
        return gw.Verdict(
            host in self.blocked, "role:child" if host in self.blocked else None
        )

    def zone_subnets(self):
        return {}


async def _echo():
    async def handle(reader, writer):
        try:
            while data := await reader.read(4096):
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


@pytest.fixture
async def tunnel(monkeypatch):
    monkeypatch.setattr(gw, "address_is_public", lambda a: True)
    monkeypatch.setattr(gw, "allow_ip_literals", lambda: True)
    monkeypatch.setattr(gw.LocalDestinations, "forbids", lambda self, a, z: False)
    monkeypatch.setattr(gw, "_check_fraud", lambda *_args: None)
    echo, echo_port = await _echo()
    monkeypatch.setattr(gw, "allowed_ports", lambda: frozenset({echo_port}))
    gateway = gw.Gateway()
    gateway.auth = _Auth()
    gateway.verdicts = _Verdicts()
    server = await gateway.serve("127.0.0.1", 0, None)
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(
        f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n"
        "Proxy-Authorization: Bearer good\r\n\r\n".encode()
    )
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
    assert head.startswith(b"HTTP/1.1 200 ")
    for _ in range(50):
        if gateway._tunnels:
            break
        await asyncio.sleep(0.01)
    try:
        yield gateway, reader, writer
    finally:
        writer.close()
        await gateway.close()
        echo.close()


async def _closed(reader) -> bool:
    try:
        return await asyncio.wait_for(reader.read(100), timeout=3) == b""
    except (ConnectionError, TimeoutError):
        return True


async def test_an_open_tunnel_stays_while_nothing_changed(tunnel):
    gateway, reader, writer = tunnel
    assert await gateway.supervise_once() == 0
    writer.write(b"ping")
    await writer.drain()
    assert await asyncio.wait_for(reader.readexactly(4), timeout=3) == b"ping"


async def test_an_open_tunnel_closes_when_its_host_becomes_blocked(tunnel):
    gateway, reader, _writer = tunnel
    gateway.verdicts.blocked.add("127.0.0.1")
    assert await gateway.supervise_once() == 1
    assert await _closed(reader)
    assert gateway.stats.closed == {"blocked": 1}
    assert "closed=blocked:1" in gateway.stats.line()


async def test_an_open_tunnel_closes_when_its_session_is_revoked(tunnel):
    gateway, reader, _writer = tunnel
    gateway.auth.alive = False
    assert await gateway.supervise_once() == 1
    assert await _closed(reader)
    assert gateway.stats.closed == {"revoked": 1}


async def test_an_unanswerable_session_check_keeps_the_tunnel(tunnel):
    gateway, _reader, _writer = tunnel
    gateway.auth.alive = None
    assert await gateway.supervise_once() == 0


async def test_an_open_tunnel_closes_at_its_maximum_age(tunnel, monkeypatch):
    gateway, reader, _writer = tunnel
    monkeypatch.setattr(gw, "tunnel_max_seconds", lambda: 60)
    (only,) = gateway._tunnels
    only.opened_at -= 61
    assert await gateway.supervise_once() == 1
    assert await _closed(reader)
    assert gateway.stats.closed == {"max_age": 1}


async def test_an_inputs_change_wakes_the_supervisor(monkeypatch):
    gateway = gw.Gateway()
    monkeypatch.setattr(gw, "revalidate_seconds", lambda: 600)
    calls = []

    async def once():
        calls.append(True)
        return 0

    monkeypatch.setattr(gateway, "supervise_once", once)
    task = asyncio.create_task(gateway.supervise())
    try:
        for callback in gateway.verdicts._listeners:
            callback()
        for _ in range(20):
            if calls:
                break
            await asyncio.sleep(0.01)
        assert calls
    finally:
        task.cancel()


def test_the_tunnel_limits_read_system_conf():
    values = {
        "BROWSER_GATEWAY_TUNNEL_MAX_SECONDS": 900,
        "BROWSER_GATEWAY_REVALIDATE_SECONDS": 1,
    }
    with patch.object(
        gw, "_get_system_value", side_effect=lambda k, d=None, t=str: values.get(k, d)
    ):
        assert gw.tunnel_max_seconds() == 900
        assert gw.revalidate_seconds() == 5
    with patch.object(gw, "_get_system_value", side_effect=lambda k, d=None, t=str: d):
        assert gw.tunnel_max_seconds() == 3600
        assert gw.revalidate_seconds() == 30


WAN_V4 = "81.2.69.160"
PD_PREFIX_HOST = "2a01:4f8:1:2::10"


@pytest.fixture
def interfaces(monkeypatch):
    monkeypatch.setattr(
        gw,
        "_interface_table",
        lambda: [
            ("lo", "127.0.0.1", "255.0.0.0"),
            ("br-lan", "192.168.1.1", "255.255.255.0"),
            ("br-lan", "2a01:4f8:1:2::1", "ffff:ffff:ffff:ffff::"),
            ("br-lan", "fe80::1%br-lan", "ffff:ffff:ffff:ffff::"),
            ("eth0", WAN_V4, "255.255.255.0"),
            ("eth0", "2a01:4f8:ffff::5", "ffff:ffff:ffff:ffff::"),
        ],
    )
    monkeypatch.setattr(gw, "_wan_interface", lambda: "eth0")


@pytest.mark.parametrize(
    "address,forbidden",
    [
        (PD_PREFIX_HOST, True),
        ("2a01:4f8:1:2::1", True),
        (WAN_V4, True),
        (f"::ffff:{WAN_V4}", True),
        ("81.2.69.161", False),
        ("2a01:4f8:ffff::6", False),
        ("2a01:4f8:9::5", True),
        ("93.184.216.34", False),
        ("not-an-address", True),
    ],
)
def test_local_destinations(interfaces, address, forbidden):
    zones = {"iot": ["2a01:4f8:9::/64"], "trusted": ["192.168.1.0/24"]}
    assert gw.LocalDestinations().forbids(address, zones) is forbidden


def test_without_an_interface_table_zone_subnets_still_apply(monkeypatch):
    def broken():
        raise RuntimeError("no psutil")

    monkeypatch.setattr(gw, "_interface_table", broken)
    local = gw.LocalDestinations()
    assert local.forbids("2a01:4f8:9::5", {"iot": ["2a01:4f8:9::/64"]})
    assert not local.forbids("93.184.216.34", {"iot": ["2a01:4f8:9::/64"]})


async def test_a_name_resolving_to_the_router_wan_address_is_refused(
    interfaces, monkeypatch
):
    gateway = gw.Gateway()

    def fake_getaddrinfo(host, port):
        return [WAN_V4]

    monkeypatch.setattr(gw, "_system_getaddrinfo", fake_getaddrinfo)
    with pytest.raises(gw.RequestError) as err:
        await gateway._connect(gw.Target("CONNECT", "rebind.example", 443))
    assert err.value.code == "address_not_public"
    assert gateway.stats.refused_range == 1


class _NoEofWriter:

    def __init__(self):
        self.data = b""

    def write(self, data):
        self.data += data

    async def drain(self):
        return None

    def can_write_eof(self):
        return False


async def test_a_direction_that_cannot_half_close_ends_the_tunnel():
    origin = asyncio.StreamReader()
    origin.feed_data(b"answer")
    origin.feed_eof()
    client_side = _NoEofWriter()
    never = asyncio.StreamReader()
    other = _NoEofWriter()
    started = time.monotonic()
    await asyncio.wait_for(
        gw._relay(gw._pipe(origin, client_side, 300), gw._pipe(never, other, 300)),
        timeout=2,
    )
    assert client_side.data == b"answer"
    assert time.monotonic() - started < 1


async def test_a_half_close_keeps_the_other_direction():
    class _EofWriter(_NoEofWriter):
        eof = False

        def can_write_eof(self):
            return True

        def write_eof(self):
            self.eof = True

    client = asyncio.StreamReader()
    client.feed_eof()
    origin = asyncio.StreamReader()
    upstream, downstream = _EofWriter(), _NoEofWriter()

    async def answer_later():
        await asyncio.sleep(0.1)
        origin.feed_data(b"late")
        origin.feed_eof()

    feeder = asyncio.create_task(answer_later())
    await asyncio.wait_for(
        gw._relay(gw._pipe(client, upstream, 5), gw._pipe(origin, downstream, 5)),
        timeout=3,
    )
    await feeder
    assert upstream.eof is True
    assert downstream.data == b"late"


async def test_idle_counts_both_directions():
    activity = gw._Activity()
    quiet = asyncio.StreamReader()

    async def busy_other_direction():
        for _ in range(6):
            await asyncio.sleep(0.1)
            activity.last = time.monotonic()

    other = asyncio.create_task(busy_other_direction())
    started = time.monotonic()
    result = await asyncio.wait_for(
        gw._pipe(quiet, _NoEofWriter(), 0.3, activity), timeout=3
    )
    await other
    elapsed = time.monotonic() - started
    assert result is False
    assert elapsed >= 0.6
