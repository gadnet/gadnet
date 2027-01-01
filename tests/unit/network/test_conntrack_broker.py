from __future__ import annotations

import asyncio
import importlib.util
import socket
import struct
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

ROOT = Path(__file__).resolve().parents[3]
NETWORK_SCRIPTS = ROOT / "router/scripts/network"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


netlink = load("conntrack_native_test", NETWORK_SCRIPTS / "conntrack_netlink.py")
with pytest.MonkeyPatch.context() as patch:
    patch.setitem(sys.modules, "conntrack_netlink", netlink)
    broker = load("conntrack_service_test", NETWORK_SCRIPTS / "conntrack-broker.py")


@pytest.fixture(autouse=True)
def event_mode_file(monkeypatch, tmp_path):
    path = tmp_path / "nf_conntrack_events"
    path.write_text("2")
    monkeypatch.setattr(broker, "EVENT_MODE_PATH", path)
    return path


def entries(v4, v6=b""):
    result = {b"4": netlink.Entry(b"4", socket.AF_INET, v4, 0, 0)}
    if v6:
        result[b"6"] = netlink.Entry(b"6", socket.AF_INET6, v6, 0, 0)
    return result


def attr(kind, data):
    size = len(data) + 4
    return struct.pack("=HH", size, kind) + data + b"\0" * (-size % 4)


def tuple_data(family, source, destination, sport, dport):
    first = 1 if family == socket.AF_INET else 3
    addresses = attr(first, socket.inet_pton(family, source)) + attr(
        first + 1, socket.inet_pton(family, destination)
    )
    protocol = (
        attr(1, b"\x06")
        + attr(2, struct.pack("!H", sport))
        + attr(3, struct.pack("!H", dport))
    )
    return attr(1 | 0x8000, addresses) + attr(2 | 0x8000, protocol)


def payload(family=socket.AF_INET, counters=True):
    source, destination, translated = (
        ("192.0.2.10", "198.51.100.1", "203.0.113.1")
        if family == socket.AF_INET
        else ("2001:db8::10", "2001:db8:1::1", "2001:db8::10")
    )
    data = struct.pack("!BBH", family, 0, 0)
    data += attr(1 | 0x8000, tuple_data(family, source, destination, 1234, 443))
    data += attr(2 | 0x8000, tuple_data(family, destination, translated, 443, 2345))
    if counters:
        data += attr(9 | 0x8000, attr(2, struct.pack("!Q", 1234567890123)))
        data += attr(10 | 0x8000, attr(2, struct.pack("!Q", 456)))
    return data


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6])
def test_native_tuples_and_counters_match_production_parser(family):
    from api.network.traffic_accounting.parser import parse_conntrack_extended

    line = netlink.extended_line(payload(family)).decode()
    flows = parse_conntrack_extended(line)
    assert len(flows) == 1
    flow = flows[0]
    assert flow.orig_src == (
        "192.0.2.10" if family == socket.AF_INET else "2001:db8::10"
    )
    assert (flow.orig_sport, flow.orig_dport) == (1234, 443)
    assert (flow.orig_bytes, flow.reply_bytes) == (1234567890123, 456)
    if family == socket.AF_INET:
        from api.network.dynamic_hairpin import mappings_from_dump

        mappings = mappings_from_dump(line, ["192.0.2.0/24"], {"203.0.113.1"}, 8)
        assert len(mappings) == 1
        assert mappings[0].mapped_port == 2345
        assert mappings[0].internal == flow.orig_src


def test_no_counters_still_returns_complete_mapping():
    line = netlink.extended_line(payload(counters=False)).decode()
    assert line.count("bytes=0") == 2
    assert "dst=203.0.113.1" in line


def test_flow_identity_survives_event_counter_merge():
    entry = netlink.decode_entry(
        payload() + attr(12, struct.pack("!I", 42)) + attr(18, struct.pack("!H", 5))
    )
    assert entry.line.endswith(b"bytes=456 id=42 zone=5\n")
    update = entry._replace(reply_bytes=467)
    assert netlink.merge_entry(entry, update).line.endswith(b"bytes=467 id=42 zone=5\n")


@pytest.mark.asyncio
async def test_pre_subscription_snat_is_refreshed_without_destroy_event(monkeypatch):
    entry = netlink.decode_entry(payload())
    assert entry.source_nat
    readings = iter([{entry.key: entry}, {entry.key: entry}, {}])
    monkeypatch.setattr(broker, "read_entries", lambda: next(readings))
    monkeypatch.setattr(broker, "CACHE_SECONDS", 0)
    instance = broker.SnapshotBroker()
    instance.events_healthy = True
    await instance.get_snapshot("ipv4")
    assert instance.unobserved_snat == {entry.key}
    await instance.get_snapshot("all")
    assert instance.unobserved_snat == {entry.key}
    assert (await instance.get_snapshot("ipv4"))[1] == b""
    assert instance.dumps == 3
    assert not instance.unobserved_snat


@pytest.mark.asyncio
async def test_observed_snat_can_use_event_mirror_without_repeated_dump(monkeypatch):
    entry = netlink.decode_entry(payload())
    monkeypatch.setattr(broker, "read_entries", lambda: {entry.key: entry})
    monkeypatch.setattr(broker, "CACHE_SECONDS", 0)
    instance = broker.SnapshotBroker()
    instance.events_healthy = True
    await instance.get_snapshot("ipv4")
    instance.apply_event(0x100, entry)
    assert not instance.unobserved_snat
    assert (await instance.get_snapshot("ipv4"))[1] == entry.line
    assert instance.dumps == 1


@pytest.mark.parametrize("data", [b"x", b"\x03\x00\x01\x00", b"\x10\x00\x01\x00abc"])
def test_malformed_attributes_are_rejected(data):
    with pytest.raises(ValueError):
        netlink.attributes(data)


def test_truncated_multipart_message_is_rejected():
    packet = struct.pack("=IHHII", 32, 0x100, 0, 1, 0) + b"1234"
    with pytest.raises(ValueError):
        list(netlink.messages(packet))


@pytest.mark.asyncio
async def test_concurrent_consumers_share_one_kernel_dump(monkeypatch):
    calls = []

    def read():
        calls.append(1)
        return entries(b"ipv4\n", b"ipv6\n")

    monkeypatch.setattr(broker, "read_entries", read)
    instance = broker.SnapshotBroker()
    results = await asyncio.gather(
        *(instance.get_snapshot(family) for family in ["all", "ipv4"] * 4)
    )
    assert len(calls) == 1
    assert results[0][1] == b"ipv4\nipv6\n"
    assert results[1][1] == b"ipv4\n"


@pytest.mark.asyncio
async def test_event_invalidation_waits_for_complete_resync(monkeypatch):
    readings = iter([entries(b"before"), entries(b"after")])
    monkeypatch.setattr(broker, "read_entries", lambda: next(readings))
    monkeypatch.setattr(broker, "CACHE_SECONDS", 0.01)
    instance = broker.SnapshotBroker()
    old, _ = await instance.get_snapshot("all")
    await instance.invalidate()
    new, raw = await instance.get_snapshot("all")
    assert new > old
    assert raw == b"after"
    assert instance.dumps == 2


@pytest.mark.asyncio
async def test_failed_resync_never_serves_old_snapshot(monkeypatch):
    monkeypatch.setattr(broker, "read_entries", lambda: entries(b"stale"))
    monkeypatch.setattr(broker, "CACHE_SECONDS", 0)
    instance = broker.SnapshotBroker()
    await instance.get_snapshot("all")

    def failed():
        raise OSError("Interrupted dump")

    monkeypatch.setattr(broker, "read_entries", failed)
    await instance.invalidate()
    with pytest.raises(OSError):
        await instance.get_snapshot("all")
    assert instance.snapshot is None


@pytest.mark.asyncio
async def test_unix_client_and_missing_service_fallback(monkeypatch, tmp_path):
    from api.network import conntrack_broker as client

    path = str(tmp_path / "broker.sock")
    monkeypatch.setattr(client, "SOCKET_PATH", path)
    monkeypatch.setattr(client, "_get_system_value", lambda *args: True)
    assert await client.snapshot() is None
    monkeypatch.setattr(broker, "read_entries", lambda: entries(b"v4\n", b"v6\n"))
    instance = broker.SnapshotBroker()
    async with await asyncio.start_unix_server(instance.serve, path=path, limit=128):
        result = await client.snapshot("ipv4")
        assert result.raw == b"v4\n"
        both = await client.snapshot()
        assert both.raw == b"v4\nv6\n"
        assert instance.dumps == 1


@pytest.mark.asyncio
async def test_disabled_broker_does_not_open_socket(monkeypatch):
    from api.network import conntrack_broker as client

    monkeypatch.setattr(client, "_get_system_value", lambda *args: False)
    request = AsyncMock()
    monkeypatch.setattr(client, "_request", request)
    assert await client.snapshot() is None
    request.assert_not_called()


@pytest.mark.asyncio
async def test_shared_accounting_read_does_not_spawn_conntrack(monkeypatch):
    from api.network import conntrack_broker as client
    from api.network.traffic_accounting import collector as accounting

    monkeypatch.setattr(
        client, "snapshot", AsyncMock(return_value=client.Snapshot(1, b"raw"))
    )
    command = AsyncMock(side_effect=AssertionError("No subprocess expected"))
    monkeypatch.setattr(accounting, "run_command_with_timeout", command)
    assert await accounting._TrafficAccountingCollector()._run_conntrack() == "raw"
    command.assert_not_called()


@pytest.mark.asyncio
async def test_new_update_destroy_changes_hairpin_without_full_dump(monkeypatch):
    entry = netlink.decode_entry(payload())
    monkeypatch.setattr(broker, "read_entries", lambda: {entry.key: entry})
    instance = broker.SnapshotBroker()
    instance.events_healthy = True
    await instance.get_snapshot("ipv4")
    updated = entry._replace(
        line=entry.line.replace(b"dport=2345", b"dport=3456"),
        orig_bytes=10,
        reply_bytes=20,
    )
    instance.apply_event(0x100, updated)
    _generation, raw = await instance.get_snapshot("ipv4")
    assert b"dport=3456" in raw
    assert b"bytes=1234567890123" in raw
    instance.apply_event(0x102, updated)
    _generation, raw = await instance.get_snapshot("ipv4")
    assert raw == b""
    assert instance.dumps == 1


@pytest.mark.asyncio
async def test_destroy_during_dump_is_replayed(monkeypatch):
    import threading

    entry = netlink.decode_entry(payload())
    started, release = threading.Event(), threading.Event()

    def read():
        started.set()
        assert release.wait(2)
        return {entry.key: entry}

    monkeypatch.setattr(broker, "read_entries", read)
    instance = broker.SnapshotBroker()
    task = asyncio.create_task(instance.get_snapshot("ipv4"))
    assert await asyncio.to_thread(started.wait, 2)
    instance.pending.append((0x102, entry))
    release.set()
    assert (await task)[1] == b""


@pytest.mark.asyncio
async def test_event_queue_overflow_during_dump_rejects_snapshot(monkeypatch):
    instance = broker.SnapshotBroker()

    def read():
        instance.pending_overflow = True
        return entries(b"partial")

    monkeypatch.setattr(broker, "read_entries", read)
    with pytest.raises(OSError, match="events lost"):
        await instance.get_snapshot("all")
    assert instance.entries is None
    assert instance.snapshot is None


@pytest.mark.asyncio
@pytest.mark.parametrize("response", [b"ERROR\n", b"OK 1 99999999\n", b"OK 1 10\nabc"])
async def test_client_rejects_bad_or_incomplete_response(
    monkeypatch, tmp_path, response
):
    from api.network import conntrack_broker as client

    async def serve(reader, writer):
        await reader.readline()
        writer.write(response)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    path = str(tmp_path / "bad.sock")
    monkeypatch.setattr(client, "SOCKET_PATH", path)
    monkeypatch.setattr(client, "_get_system_value", lambda *args: True)
    async with await asyncio.start_unix_server(serve, path=path):
        assert await client.snapshot() is None


@pytest.mark.parametrize(
    "mode,enabled",
    [("0", False), ("1", True), ("2", True), ("3", False), ("bad", False)],
)
def test_kernel_event_mode_is_read_conservatively(event_mode_file, mode, enabled):
    event_mode_file.write_text(mode)
    assert broker.read_event_mode() is enabled


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["0", "bad", None])
async def test_mode_loss_invalidates_view_and_keeps_polling(
    monkeypatch, event_mode_file, mode
):
    readings = iter([{}, entries(b"new"), entries(b"latest")])
    monkeypatch.setattr(broker, "read_entries", lambda: next(readings))
    monkeypatch.setattr(broker, "CACHE_SECONDS", 0)
    instance = broker.SnapshotBroker()
    instance.events_healthy = True
    assert (await instance.get_snapshot("ipv4"))[1] == b""
    assert instance.kernel_events_enabled
    if mode is None:
        event_mode_file.unlink()
    else:
        event_mode_file.write_text(mode)
    assert (await instance.get_snapshot("ipv4"))[1] == b"new"
    assert not instance.kernel_events_enabled
    assert (await instance.get_snapshot("ipv4"))[1] == b"latest"
    assert instance.dumps == 3


@pytest.mark.asyncio
async def test_reenabling_events_requires_fresh_snapshot(monkeypatch, event_mode_file):
    event_mode_file.write_text("0")
    readings = iter([entries(b"old"), entries(b"fresh")])
    monkeypatch.setattr(broker, "read_entries", lambda: next(readings))
    monkeypatch.setattr(broker, "CACHE_SECONDS", 0)
    instance = broker.SnapshotBroker()
    instance.events_healthy = True
    await instance.get_snapshot("ipv4")
    event_mode_file.write_text("2")
    assert (await instance.get_snapshot("ipv4"))[1] == b"fresh"
    assert instance.kernel_events_enabled


class EventSocket:
    def __init__(self, sock, sender=0):
        self.sock = sock
        self.sender = sender

    def fileno(self):
        return self.sock.fileno()

    def recvmsg(self, size):
        packet, ancillary, flags, _address = self.sock.recvmsg(size)
        return packet, ancillary, flags, (self.sender, 0)


@pytest.mark.asyncio
async def test_truncated_datagram_rejects_even_complete_first_message(monkeypatch):
    data = payload()
    frame = struct.pack("=IHHII", 16 + len(data), 0x100, 0, 0, 0) + data
    monkeypatch.setattr(broker, "EVENT_RECV_BYTES", len(frame))
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        right.setblocking(False)
        left.send(frame * 2)
        with pytest.raises(OSError, match="Truncated"):
            await broker.receive_event(EventSocket(right))
    finally:
        left.close()
        right.close()


@pytest.mark.asyncio
async def test_cancelled_event_read_does_not_consume_next_datagram():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        right.setblocking(False)
        view = EventSocket(right)
        task = asyncio.create_task(broker.receive_event(view))
        await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        left.send(b"next")
        assert await asyncio.wait_for(broker.receive_event(view), timeout=1) == b"next"
        left.send(b"untrusted")
        with pytest.raises(OSError, match="Untrusted"):
            await broker.receive_event(EventSocket(right, sender=123))
    finally:
        left.close()
        right.close()


@pytest.mark.asyncio
async def test_slow_disconnected_client_releases_capacity(monkeypatch):
    monkeypatch.setattr(broker, "CLOSE_TIMEOUT_SECONDS", 0.01)
    reader = asyncio.StreamReader()
    reader.feed_data(b"STATS\n")

    async def never_closed():
        await asyncio.Future()

    def write(data):
        if data == b"ERROR\n":
            raise BrokenPipeError

    writer = SimpleNamespace(
        write=write,
        drain=AsyncMock(side_effect=TimeoutError),
        close=Mock(),
        wait_closed=never_closed,
        transport=SimpleNamespace(abort=Mock()),
    )
    instance = broker.SnapshotBroker()
    await asyncio.wait_for(instance.serve(reader, writer), timeout=0.5)
    assert instance.clients == 0
    writer.transport.abort.assert_called_once()
    writer.close.assert_called_once()


def test_kernel_probe_refuses_host_namespace_before_commands(monkeypatch):
    monkeypatch.syspath_prepend(str(NETWORK_SCRIPTS))
    monkeypatch.setitem(sys.modules, "conntrack_netlink", netlink)
    benchmark = load(
        "conntrack_probe_safety_test",
        ROOT / "scripts/tools/benchmark_conntrack_netlink.py",
    )
    monkeypatch.setattr(benchmark.os, "geteuid", lambda: 0)
    monkeypatch.setattr(benchmark.os, "readlink", lambda _path: "same-netns")
    command = Mock(side_effect=AssertionError("Host commands must never run"))
    monkeypatch.setattr(benchmark.subprocess, "run", command)
    with pytest.raises(RuntimeError, match="unshare"):
        benchmark.kernel_probe()
    command.assert_not_called()
