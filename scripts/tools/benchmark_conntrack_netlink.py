#!/usr/bin/env python3

from __future__ import annotations

import argparse
import asyncio
import contextlib
import importlib
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

project_root = Path(__file__).resolve().parents[2]
network_dir = project_root / "router/scripts/network"
if not network_dir.is_dir():
    network_dir = project_root / "scripts/network"
sys.path.insert(0, str(network_dir))
from conntrack_netlink import read_snapshot  # noqa: E402


def cli_dump():
    result = subprocess.run(
        ["conntrack", "-L", "-f", "ipv4", "-o", "extended"],
        capture_output=True,
        timeout=10,
    )
    if result.returncode not in (0, 1):
        raise RuntimeError("conntrack-tools dump failed")
    return result.stdout


def tuples(raw):
    result = {}
    for line in raw.decode("ascii").splitlines():
        values = {}
        words = line.split()
        for word in words:
            if "=" in word:
                key, value = word.split("=", 1)
                values.setdefault(key, []).append(value)
        if all(
            len(values.get(key, [])) == 2
            for key in ("src", "dst", "sport", "dport", "bytes")
        ):
            identity = tuple(values[k][0] for k in ("src", "dst", "sport", "dport"))
            result[identity] = tuple(
                values[k][i]
                for k in ("src", "dst", "sport", "dport", "bytes")
                for i in (0, 1)
            )
    return result


def kernel_probe():
    if os.geteuid() != 0 or os.readlink("/proc/self/ns/net") == os.readlink(
        "/proc/1/ns/net"
    ):
        raise RuntimeError("Run as root under unshare -n")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    Path("/proc/sys/net/netfilter/nf_conntrack_acct").write_text("1")
    subprocess.run(
        ["nft", "-f", "-"],
        input="table inet ct_probe {\nchain out {\ntype filter hook output priority 0;\nct state new,established counter accept\n}\n}\n",
        text=True,
        check=True,
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server, socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM
    ) as client:
        server.bind(("127.0.0.1", 0))
        client.bind(("127.0.0.2", 0))
        server.settimeout(2)
        client.settimeout(2)
        for _ in range(3):
            client.sendto(b"x" * 20, server.getsockname())
            data, source = server.recvfrom(128)
            server.sendto(data, source)
            assert client.recvfrom(128)[0] == data
        native4, _native6 = read_snapshot()
        expected = tuples(cli_dump())
        actual = tuples(native4)
        identity = (
            "127.0.0.2",
            "127.0.0.1",
            str(client.getsockname()[1]),
            str(server.getsockname()[1]),
        )
        assert identity in expected and identity in actual, "Generated flow missing"
        assert (
            expected[identity] == actual[identity]
        ), "Native tuples/counters differ from conntrack-tools"
        assert int(actual[identity][-2]) > 0 and int(actual[identity][-1]) > 0
    return {"isolated_udp_tuple_and_counter_parity": True}


def broker_request(command):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect("/run/gadnet-conntrack/broker.sock")
        sock.sendall(command.encode("ascii") + b"\n")
        with sock.makefile("rb") as stream:
            fields = stream.readline(128).split()
            assert len(fields) == 3 and fields[0] == b"OK"
            size = int(fields[2])
            assert 0 <= size <= 16 * 1024 * 1024
            payload = stream.read(size)
            assert len(payload) == size
            return payload


async def event_probe():
    module = importlib.import_module("conntrack-broker")
    instance = module.SnapshotBroker()
    watcher = asyncio.create_task(instance.watch_events())
    try:
        for _ in range(200):
            if instance.events_healthy:
                break
            await asyncio.sleep(0.01)
        assert instance.events_healthy, "Kernel events unavailable"
        await instance.get_snapshot("ipv4")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server, socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM
        ) as client:
            server.bind(("127.0.0.1", 0))
            client.bind(("127.0.0.2", 0))
            server.settimeout(2)
            client.settimeout(2)
            client.sendto(b"event", server.getsockname())
            data, source = server.recvfrom(128)
            server.sendto(data, source)
            client.recvfrom(128)
            identity = (
                "127.0.0.2",
                "127.0.0.1",
                str(client.getsockname()[1]),
                str(server.getsockname()[1]),
            )
            for _ in range(200):
                await asyncio.sleep(0.01)
                if identity in tuples((await instance.get_snapshot("ipv4"))[1]):
                    break
            else:
                raise AssertionError("NEW event not reflected")
            assert instance.dumps == 1, "Event caused a redundant full dump"
            subprocess.run(
                [
                    "conntrack",
                    "-D",
                    "-f",
                    "ipv4",
                    "-p",
                    "udp",
                    "--orig-src",
                    "127.0.0.2",
                    "--sport",
                    str(client.getsockname()[1]),
                ],
                capture_output=True,
                timeout=5,
                check=True,
            )
            for _ in range(200):
                await asyncio.sleep(0.01)
                if identity not in tuples((await instance.get_snapshot("ipv4"))[1]):
                    break
            else:
                raise AssertionError("DESTROY event not reflected")
            assert instance.dumps == 1
            await instance.invalidate()
            assert identity not in tuples((await instance.get_snapshot("ipv4"))[1])
            assert instance.dumps == 2
        return {"kernel_new_destroy_and_resync": True, "event_count": instance.events}
    finally:
        watcher.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await watcher


async def event_mode_probe():
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("Use unshare -n")
    module = importlib.import_module("conntrack-broker")
    path = module.EVENT_MODE_PATH
    original = path.read_text()
    instance = module.SnapshotBroker()
    watcher = asyncio.create_task(instance.watch_events())
    try:
        for _ in range(200):
            if instance.events_healthy:
                break
            await asyncio.sleep(0.01)
        assert instance.events_healthy
        path.write_text("0")
        await instance.get_snapshot("ipv4")
        assert not instance.kernel_events_enabled
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server, socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM
        ) as client:
            server.bind(("127.0.0.1", 0))
            client.bind(("127.0.0.2", 0))
            server.settimeout(2)
            client.settimeout(2)
            identity = (
                "127.0.0.2",
                "127.0.0.1",
                str(client.getsockname()[1]),
                str(server.getsockname()[1]),
            )
            client.sendto(b"poll", server.getsockname())
            data, source = server.recvfrom(128)
            server.sendto(data, source)
            client.recvfrom(128)
            await asyncio.sleep(module.CACHE_SECONDS + 0.05)
            assert identity in tuples((await instance.get_snapshot("ipv4"))[1])
            subprocess.run(
                [
                    "conntrack",
                    "-D",
                    "-f",
                    "ipv4",
                    "-p",
                    "udp",
                    "--orig-src",
                    "127.0.0.2",
                    "--sport",
                    str(client.getsockname()[1]),
                ],
                capture_output=True,
                timeout=5,
                check=True,
            )
            await asyncio.sleep(module.CACHE_SECONDS + 0.05)
            assert identity not in tuples((await instance.get_snapshot("ipv4"))[1])
            path.write_text("2")
            await asyncio.sleep(module.CACHE_SECONDS + 0.05)
            await instance.get_snapshot("ipv4")
            assert instance.kernel_events_enabled
            dumps = instance.dumps
            client.sendto(b"events", server.getsockname())
            data, source = server.recvfrom(128)
            server.sendto(data, source)
            client.recvfrom(128)
            for _ in range(200):
                await asyncio.sleep(0.01)
                if identity in tuples((await instance.get_snapshot("ipv4"))[1]):
                    break
            else:
                raise AssertionError("Events did not resume after mode 0 -> 2")
            assert instance.dumps == dumps
        return {"kernel_events_disabled_polling": True, "kernel_events_reenabled": True}
    finally:
        path.write_text(original)
        watcher.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await watcher


async def slow_client_probe():
    module = importlib.import_module("conntrack-broker")
    instance = module.SnapshotBroker()
    payload = b"x" * (1024 * 1024)

    async def large_snapshot(_family):
        return 0, payload

    async def serve(reader, writer):
        writer.get_extra_info("socket").setsockopt(
            socket.SOL_SOCKET, socket.SO_SNDBUF, 4096
        )
        await instance.serve(reader, writer)

    instance.get_snapshot = large_snapshot
    with tempfile.TemporaryDirectory(prefix="gadnet-broker-backpressure-") as work:
        path = str(Path(work) / "broker.sock")
        async with await asyncio.start_unix_server(serve, path=path):
            with socket.socket(socket.AF_UNIX) as client:
                client.connect(path)
                client.sendall(b"SNAPSHOT ipv4\n")
                for _ in range(100):
                    if instance.clients:
                        break
                    await asyncio.sleep(0.01)
                assert instance.clients == 1
                started = time.monotonic()
                while instance.clients and time.monotonic() - started < 8:
                    await asyncio.sleep(0.02)
                elapsed = time.monotonic() - started
                assert (
                    instance.clients == 0
                ), "Slow client permanently occupied a broker slot"
            reader, writer = await asyncio.open_unix_connection(path)
            try:
                writer.write(b"STATS\n")
                await writer.drain()
                header = (await asyncio.wait_for(reader.readline(), timeout=2)).split()
                assert header[0] == b"OK"
                json.loads(await reader.readexactly(int(header[2])))
            finally:
                writer.close()
                await writer.wait_closed()
    return {"slow_client_released": True, "slow_client_release_ms": elapsed * 1000}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--isolated", action="store_true")
    parser.add_argument("--broker", action="store_true")
    parser.add_argument("--samples", type=int, default=7)
    args = parser.parse_args()
    assert 1 <= args.samples <= 30
    result = kernel_probe() if args.isolated else {}
    if args.isolated:
        result.update(asyncio.run(event_probe()))
        result.update(asyncio.run(event_mode_probe()))
        result.update(asyncio.run(slow_client_probe()))
    native_times, cli_times, broker_times = [], [], []
    for _ in range(args.samples):
        start = time.perf_counter()
        ipv4, ipv6 = read_snapshot()
        native_times.append((time.perf_counter() - start) * 1000)
        start = time.perf_counter()
        cli_dump()
        cli_times.append((time.perf_counter() - start) * 1000)
        if args.broker:
            start = time.perf_counter()
            broker_request("SNAPSHOT all")
            broker_times.append((time.perf_counter() - start) * 1000)
    result.update(
        native_dual_stack_median_ms=statistics.median(native_times),
        cli_ipv4_median_ms=statistics.median(cli_times),
        native_ipv4_flows=ipv4.count(b"\n"),
        native_ipv6_flows=ipv6.count(b"\n"),
        samples=args.samples,
    )
    if broker_times:
        result["broker_median_ms"] = statistics.median(broker_times)
        result["broker_stats"] = json.loads(broker_request("STATS"))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
