from __future__ import annotations

import asyncio
import logging
import socket
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.browser import gateway as gw


class _Auth:
    async def from_certificate(self, ssl_object, ip=None):
        return None

    async def from_header(self, value, ip):
        if value == "Bearer good":
            return gw.Principal(username="kid", session_id="s1")
        return None

    async def note_alive(self, principal, ip):
        return None


class _Verdicts:
    def __init__(self):
        self.asked: list[str] = []

    async def judge(self, host, principal, ip):
        self.asked.append(host)
        return gw.Verdict(False)


@pytest.fixture
async def gateway(monkeypatch):
    monkeypatch.setattr(gw, "address_is_public", lambda a: True)
    monkeypatch.setattr(gw, "head_timeout_seconds", lambda: 1)
    monkeypatch.setattr(gw, "connect_timeout_seconds", lambda: 2)
    monkeypatch.setattr(gw, "refusal_log_interval_seconds", lambda: 60)
    g = gw.Gateway()
    g.auth = _Auth()
    g.verdicts = _Verdicts()
    server = await g.serve("127.0.0.1", 0, None)
    port = server.sockets[0].getsockname()[1]
    try:
        yield g, port
    finally:
        await g.close()


async def _exchange(port: int, raw: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    if raw:
        writer.write(raw)
        await writer.drain()
    try:
        return await asyncio.wait_for(reader.read(4096), timeout=5)
    finally:
        writer.close()


def _refusal_lines(caplog) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if r.levelno == logging.INFO and "gateway: refused" in r.getMessage()
    ]


async def _settle(g: gw.Gateway) -> None:
    for _ in range(50):
        if g.stats.active == 0:
            return
        await asyncio.sleep(0.02)


def _closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


async def test_a_silent_client_counts_and_logs_head_timeout(gateway, caplog):
    g, port = gateway
    caplog.set_level(logging.INFO, logger=gw._logger.name)
    answer = await _exchange(port, b"")
    await _settle(g)
    assert answer.startswith(b"HTTP/1.1 408 ")
    assert b"X-GADNET-Error: head_timeout" in answer
    assert g.stats.refused == {"head_timeout": 1}
    lines = _refusal_lines(caplog)
    assert len(lines) == 1
    assert "head_timeout (408) from 127.0.0.1" in lines[0]


async def test_an_unresolvable_host_counts_resolve_failed(gateway, caplog):
    g, port = gateway
    caplog.set_level(logging.INFO, logger=gw._logger.name)

    def no_such_name(*_a, **_k):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    with patch.object(gw, "_system_getaddrinfo", side_effect=no_such_name):
        answer = await _exchange(
            port,
            b"CONNECT nowhere.example:443 HTTP/1.1\r\nHost: nowhere.example:443\r\n"
            b"Proxy-Authorization: Bearer good\r\n\r\n",
        )
    await _settle(g)
    assert answer.startswith(b"HTTP/1.1 502 ")
    assert g.stats.refused == {"resolve_failed": 1}
    lines = _refusal_lines(caplog)
    assert len(lines) == 1 and "resolve_failed (502)" in lines[0]
    assert "user=kid" in lines[0]
    assert "nowhere.example" not in lines[0]


async def test_a_refused_upstream_connect_counts_connect_failed(gateway):
    g, port = gateway
    dead = _closed_port()

    def loopback(host, p):
        return ["127.0.0.1"]

    with (
        patch.object(gw, "_system_getaddrinfo", side_effect=loopback),
        patch.object(gw, "allowed_ports", lambda: frozenset({dead})),
    ):
        answer = await _exchange(
            port,
            f"CONNECT up.example:{dead} HTTP/1.1\r\nHost: up.example:{dead}\r\n"
            "Proxy-Authorization: Bearer good\r\n\r\n".encode(),
        )
    await _settle(g)
    assert answer.startswith(b"HTTP/1.1 502 ")
    assert b"X-GADNET-Error: connect_failed" in answer
    assert g.stats.refused == {"connect_failed": 1}
    assert g.stats.tunnels == 0


async def test_a_garbled_head_counts_bad_request(gateway):
    g, port = gateway
    answer = await _exchange(port, b"GARBAGE\r\n\r\n")
    await _settle(g)
    assert answer.startswith(b"HTTP/1.1 400 ")
    assert b"X-GADNET-Error: bad_request" in answer
    assert g.stats.refused == {"bad_request": 1}


async def test_a_name_the_normaliser_refuses_counts_invalid_host(gateway, monkeypatch):
    g, port = gateway
    monkeypatch.setattr(
        "api.network.dns_filter.parsers.normalize_domain", lambda _h: ""
    )
    answer = await _exchange(
        port,
        b"CONNECT weird.example:443 HTTP/1.1\r\nHost: weird.example:443\r\nProxy-Authorization: Bearer good\r\n\r\n",
    )
    await _settle(g)
    assert answer.startswith(b"HTTP/1.1 403 ")
    assert g.stats.refused == {"invalid_host": 1}


async def test_the_relay_self_test_is_counted_apart_and_never_resolved(gateway):
    g, port = gateway
    lookup = MagicMock(side_effect=AssertionError("self-test must not resolve"))
    with patch.object(gw, "_system_getaddrinfo", lookup):
        answer = await _exchange(
            port,
            b"CONNECT relay-selftest.invalid:443 HTTP/1.1\r\nHost: relay-selftest.invalid:443\r\n"
            b"Proxy-Authorization: Bearer good\r\n\r\n",
        )
    await _settle(g)
    assert answer.startswith(b"HTTP/1.1 502 ")
    assert b"X-GADNET-Error: resolve_failed" in answer
    assert g.stats.selftest == 1
    assert g.stats.refused == {}
    assert g.verdicts.asked == []
    lookup.assert_not_called()


async def test_a_self_test_without_credentials_is_still_407(gateway):
    g, port = gateway
    answer = await _exchange(
        port,
        b"CONNECT relay-selftest.invalid:443 HTTP/1.1\r\nHost: relay-selftest.invalid:443\r\n\r\n",
    )
    await _settle(g)
    assert answer.startswith(b"HTTP/1.1 407 ")
    assert g.stats.selftest == 0
    assert g.stats.refused_auth == 1


async def test_refusal_lines_are_rate_limited_per_code_and_address(gateway, caplog):
    g, port = gateway
    caplog.set_level(logging.INFO, logger=gw._logger.name)
    for _ in range(3):
        await _exchange(port, b"GARBAGE\r\n\r\n")
    await _settle(g)
    assert g.stats.refused == {"bad_request": 3}
    assert len(_refusal_lines(caplog)) == 1
    assert "refused=bad_request:3" in g.stats.line()
    assert "selftest=0" in g.stats.line()


def test_held_back_refusals_are_counted_into_the_next_line(monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger=gw._logger.name)
    clock = [100.0]
    monkeypatch.setattr(gw.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(gw, "refusal_log_interval_seconds", lambda: 60)
    log = gw.RefusalLog()
    assert log.note("head_timeout", 408, "192.0.2.5") is True
    assert log.note("head_timeout", 408, "192.0.2.5") is False
    assert log.note("head_timeout", 408, "192.0.2.6") is True
    clock[0] += 61
    assert log.note("head_timeout", 408, "192.0.2.5") is True
    lines = _refusal_lines(caplog)
    assert len(lines) == 3
    assert "(+1 more since the last line)" in lines[-1]


def test_interval_zero_logs_every_refusal(monkeypatch):
    monkeypatch.setattr(gw, "refusal_log_interval_seconds", lambda: 0)
    log = gw.RefusalLog()
    assert all(log.note("bad_request", 400, "192.0.2.5") for _ in range(3))


def test_every_request_error_carries_a_code():
    assert gw.RequestError(400, "Bad Request").code == "bad_request"
    assert gw.RequestError(408, "Request Timeout").code == "head_timeout"
    assert gw.RequestError(431, "Too Large").code == "head_too_large"
    assert (
        gw.RequestError(502, "Bad Gateway", "connect_failed").code == "connect_failed"
    )


def test_the_refusal_log_interval_reads_system_conf():
    with patch.object(gw, "_get_system_value", return_value="5"):
        assert gw.refusal_log_interval_seconds() == 5
    with patch.object(gw, "_get_system_value", return_value="999999"):
        assert gw.refusal_log_interval_seconds() == 3600


class _ZoneStore:

    def __init__(self, zones: list[dict]):
        self.rows = {f"network_zone:{z['zone_id']}": z for z in zones}

    async def smembers(self, key):
        return set(self.rows) if key == "index:network_zone" else set()

    async def keys(self, pattern, user_context=None):
        return list(self.rows)

    async def get(self, key, *a, **k):
        return self.rows.get(key)

    async def mget(self, keys):
        return [None] * len(keys)


_GUEST = {
    "zone_id": "guest",
    "zone_name": "Guest",
    "zone_type": "guest",
    "vlan_id": 20,
    "subnet": "192.168.25.0/24",
    "interface_name": "br-guest",
    "bridge_name": "br-guest",
    "created_at": "2026-10-01T18:00:00+00:00",
    "last_modified": "2026-10-01T18:00:00+00:00",
}


@pytest.fixture
def fresh_zone_manager(monkeypatch):
    from api.network.dns_filter.category_manager import CategoryManager
    from api.network.dns_filter.conditional_manager import conditional_block_manager
    from api.network.zones import manager as zm_mod

    zm = zm_mod.ZoneManager()
    monkeypatch.setattr(zm_mod, "zone_manager", zm)
    monkeypatch.setattr(zm_mod, "db", _ZoneStore([_GUEST]))
    monkeypatch.setattr(conditional_block_manager, "_is_flat_mode", lambda: False)
    noop = AsyncMock(return_value=None)
    monkeypatch.setattr(CategoryManager, "_add_session_ips", noop)
    monkeypatch.setattr(CategoryManager, "_add_browser_session_ips", noop)
    monkeypatch.setattr(CategoryManager, "list_policies", AsyncMock(return_value=[]))
    return zm


async def _load_inputs(lists):
    from api.network.dns_filter import domain_lookup

    with patch.object(
        domain_lookup, "load_scoped_inputs", AsyncMock(return_value=(lists, [], []))
    ):
        return await domain_lookup.LookupInputs.load()


async def test_without_the_mirror_the_gateway_sees_no_zone(fresh_zone_manager):
    inputs = await _load_inputs([])
    assert inputs.zone_subnets == {}
    assert inputs.zones_for_ip("192.168.25.7") == set()


async def test_the_mirror_gives_the_gateway_the_zone_set(fresh_zone_manager, caplog):
    caplog.set_level(logging.INFO)
    assert await gw.mirror_zones() is True
    assert fresh_zone_manager.is_initialized
    inputs = await _load_inputs([])
    assert inputs.zone_subnets == {"guest": ["192.168.25.0/24"]}
    assert inputs.zones_for_ip("192.168.25.7") == {"guest"}
    assert not any("not initialized" in r.getMessage() for r in caplog.records)


async def test_a_zone_list_blocks_for_a_person_in_that_zone(fresh_zone_manager):
    from api.network.dns_filter.domain_lookup import decide_for_person
    from api.network.dns_filter.unbound_config_generator import ScopedDomainList

    guest_list = ScopedDomainList(
        name="guest-blocks",
        tag="z_guest_blocks",
        scope="zone",
        targets=["guest"],
        blacklist={"zoneblocked.example"},
    )
    await gw.mirror_zones()
    inputs = await _load_inputs([guest_list])
    in_zone = await decide_for_person(
        "www.zoneblocked.example", "kid", "192.168.25.7", inputs
    )
    elsewhere = await decide_for_person(
        "www.zoneblocked.example", "kid", "192.168.99.9", inputs
    )
    assert in_zone.blocked is True
    assert elsewhere.blocked is False


async def test_the_mirror_follows_zones_the_web_process_adds(fresh_zone_manager):
    from api.network.zones import manager as zm_mod

    await gw.mirror_zones()
    store = zm_mod.db
    store.rows["network_zone:iot"] = {
        **_GUEST,
        "zone_id": "iot",
        "zone_name": "IoT",
        "zone_type": "iot",
        "subnet": "192.168.30.0/24",
    }
    inputs = await _load_inputs([])
    assert inputs.zones_for_ip("192.168.30.10") == {"iot"}


async def test_a_mirror_failure_degrades_without_raising(monkeypatch):
    from api.network.zones import manager as zm_mod

    broken = zm_mod.ZoneManager()
    monkeypatch.setattr(
        broken, "soft_initialize", AsyncMock(side_effect=RuntimeError("no redis"))
    )
    monkeypatch.setattr(zm_mod, "zone_manager", broken)
    assert await gw.mirror_zones() is False


def test_the_process_mirrors_zones_before_it_listens():
    import inspect

    src = inspect.getsource(gw._run)
    assert src.index("await mirror_zones()") < src.index("gateway.serve(")
