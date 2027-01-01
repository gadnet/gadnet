"""Compare zone shaping in an empty, private network/mount namespace.

Uses a synthetic 20/10 Mbps WAN, one IPv4 client and TCP stream, and UDP echo
latency. It measures neither physical-router performance nor aggregate WAN SQM.
Run in a disposable container with --init, then unshare network and mounts and
mount namespace-specific sysfs before invoking this script.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import re
import select
import socket
import statistics
import struct
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

CLIENT = "qos-client"
SERVER = "qos-server"
TARGET = "198.18.0.2"
ECHO_PORT = 9999
SCRIPT = str(Path(__file__).resolve())


def run(*args: str, timeout: float = 10) -> str:
    return subprocess.run(
        args, check=True, capture_output=True, text=True, timeout=timeout
    ).stdout


def summarize_latency(sent: int, samples: list[float]) -> dict[str, Any]:
    if (
        sent < len(samples)
        or sent < 0
        or any(not math.isfinite(x) or x < 0 for x in samples)
    ):
        raise ValueError("Invalid latency observations")
    ordered = sorted(samples)
    return {
        "sent": sent,
        "received": len(samples),
        "lost": sent - len(samples),
        "loss_percent": 100 * (sent - len(samples)) / sent if sent else None,
        "median_ms": statistics.median(ordered) if ordered else None,
        "p95_ms": ordered[math.ceil(0.95 * len(ordered)) - 1] if ordered else None,
        "max_ms": max(ordered) if ordered else None,
        "samples_ms": samples,
    }


def udp_server() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((TARGET, ECHO_PORT))
        while True:
            payload, peer = sock.recvfrom(64)
            sock.sendto(payload, peer)


def udp_client(duration: float) -> dict[str, Any]:
    interval, timeout = 0.1, 2.0
    pending: dict[int, float] = {}
    samples: list[float] = []
    start = time.monotonic()
    next_send, stop = start, start + duration
    sent = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((TARGET, ECHO_PORT))
        while time.monotonic() < stop or pending:
            now = time.monotonic()
            if now >= next_send and now < stop:
                sock.send(struct.pack("!I", sent))
                pending[sent] = now
                sent += 1
                next_send = now + interval
            for sequence, emitted in list(pending.items()):
                if now - emitted >= timeout:
                    del pending[sequence]
            if now >= stop and not pending:
                break
            wait = min(0.05, max(0, next_send - now)) if now < stop else 0.05
            if select.select([sock], [], [], wait)[0]:
                payload = sock.recv(64)
                if len(payload) == 4:
                    sequence = struct.unpack("!I", payload)[0]
                    if sequence in pending:
                        samples.append(
                            (time.monotonic() - pending.pop(sequence)) * 1000
                        )
    return summarize_latency(sent, samples)


def _bottleneck(namespace: str | None, device: str, mbps: int) -> None:
    prefix = ["ip", "netns", "exec", namespace] if namespace else []
    run(
        *prefix,
        "tc",
        "qdisc",
        "replace",
        "dev",
        device,
        "root",
        "handle",
        "10:",
        "htb",
        "default",
        "1",
    )
    run(
        *prefix,
        "tc",
        "class",
        "replace",
        "dev",
        device,
        "parent",
        "10:",
        "classid",
        "10:1",
        "htb",
        "rate",
        f"{mbps}mbit",
        "ceil",
        f"{mbps}mbit",
        "quantum",
        "1500",
    )
    run(
        *prefix,
        "tc",
        "qdisc",
        "replace",
        "dev",
        device,
        "parent",
        "10:1",
        "handle",
        "20:",
        "bfifo",
        "limit",
        str(mbps * 12500),
    )


def _setup(created: list[str]) -> None:
    for namespace in (CLIENT, SERVER):
        run("ip", "netns", "add", namespace)
        created.append(namespace)
        run("ip", "-n", namespace, "link", "set", "lo", "up")
    run(
        "ip",
        "link",
        "add",
        "br-lan",
        "type",
        "bridge",
        "stp_state",
        "0",
        "forward_delay",
        "0",
    )
    run("ip", "link", "add", "qos-port", "type", "veth", "peer", "name", "client0")
    run("ip", "link", "set", "client0", "netns", CLIENT)
    run("ip", "link", "set", "qos-port", "master", "br-lan")
    run("ip", "addr", "add", "192.168.1.1/24", "dev", "br-lan")
    for dev in ("br-lan", "qos-port", "lo"):
        run("ip", "link", "set", dev, "up")
    run("ip", "-n", CLIENT, "addr", "add", "192.168.1.51/24", "dev", "client0")
    run("ip", "-n", CLIENT, "link", "set", "client0", "up")
    run("ip", "-n", CLIENT, "route", "add", "default", "via", "192.168.1.1")
    run("ip", "link", "add", "wan0", "type", "veth", "peer", "name", "server0")
    run("ip", "link", "set", "server0", "netns", SERVER)
    run("ip", "addr", "add", "198.18.0.1/24", "dev", "wan0")
    run("ip", "link", "set", "wan0", "up")
    run("ip", "-n", SERVER, "addr", "add", f"{TARGET}/24", "dev", "server0")
    run("ip", "-n", SERVER, "link", "set", "server0", "up")
    run("ip", "-n", SERVER, "route", "add", "192.168.1.0/24", "via", "198.18.0.1")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
    _bottleneck(None, "wan0", 10)
    _bottleneck(SERVER, "server0", 20)


def _start(namespace: str, command: list[str]) -> subprocess.Popen[str]:
    return subprocess.Popen(
        ["ip", "netns", "exec", namespace, *command],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def _stop(process: subprocess.Popen[str]) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
    for stream in (process.stdout, process.stderr):
        if stream is not None:
            stream.close()


def _latency(duration: float) -> dict[str, Any]:
    return json.loads(
        run(
            "ip",
            "netns",
            "exec",
            CLIENT,
            sys.executable,
            SCRIPT,
            "--udp-client",
            str(duration),
            timeout=duration + 5,
        )
    )


async def _loaded_case(direction: str, seconds: int) -> dict[str, Any]:
    server = _start(SERVER, ["iperf3", "-s", "-1", "-B", TARGET])
    process = None
    try:
        await asyncio.sleep(0.3)
        args = ["iperf3", "-c", TARGET, "-t", str(seconds), "-O", "2", "-J"]
        if direction == "download":
            args.append("-R")
        process = _start(CLIENT, args)
        await asyncio.sleep(2)
        latency = await asyncio.to_thread(_latency, seconds - 1)
        stdout, stderr = await asyncio.to_thread(
            process.communicate, timeout=seconds + 5
        )
        load = json.loads(stdout)
        if process.returncode != 0 or load.get("error"):
            raise RuntimeError(f"Transfer failed: {load.get('error') or stderr}")
        received = load["end"]["sum_received"]
        if received["bytes"] <= 0 or received["bits_per_second"] <= 0:
            raise RuntimeError("No measured transfer; loaded latency is invalid")
        server_stdout, server_stderr = await asyncio.to_thread(
            server.communicate, timeout=3
        )
        if server.returncode != 0:
            raise RuntimeError(f"Transfer server failed: {server_stderr}")
        return {
            "direction": direction,
            "latency": latency,
            "received_mbps": received["bits_per_second"] / 1e6,
            "received_bytes": received["bytes"],
            "iperf": load,
            "server_log": server_stdout,
        }
    finally:
        if process is not None:
            _stop(process)
        _stop(server)


def _class_bytes(device: str) -> int:
    output = run("tc", "-s", "class", "show", "dev", device, "classid", "1:20")
    match = re.search(r"Sent (\d+) bytes", output)
    if not match:
        raise RuntimeError(f"No shaped class counter on {device}")
    return int(match.group(1))


async def benchmark(seconds: int) -> dict[str, Any]:
    if os.geteuid() != 0 or os.readlink("/proc/self/ns/net") == os.readlink(
        "/proc/1/ns/net"
    ):
        raise RuntimeError("Refusing the PID-1 network namespace or non-root execution")
    if {link["ifname"] for link in json.loads(run("ip", "-j", "link", "show"))} != {
        "lo"
    }:
        raise RuntimeError("Refusing a non-empty test network namespace")
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    import tests.conftest  # noqa: F401
    from tests.unit.network.test_zone_qos_shaping import _zone

    from api.network.zones.services import qos_service as qos

    async def execute(
        cmd: list[str], ignore_errors: bool = False
    ) -> tuple[int, str, str]:
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=10)
        return result.returncode, result.stdout, result.stderr

    created: list[str] = []
    servers: list[subprocess.Popen[str]] = []
    phases = []
    try:
        _setup(created)
        servers.append(_start(SERVER, [sys.executable, SCRIPT, "--udp-server"]))
        await asyncio.sleep(0.4)
        warmup = await asyncio.to_thread(_latency, 0.6)
        if warmup["received"] == 0:
            raise RuntimeError("UDP echo path unavailable during neighbor warmup")
        with patch.object(qos, "_execute_validated_command", execute):
            service = qos.QoSService()
            for profile in ("unshaped", "shaped", "shaped", "unshaped"):
                await service.remove_tc_rules("br-lan")
                if profile == "shaped":
                    await service.configure_qos(
                        _zone(bandwidth_limit_mbps=18, upload_bandwidth_limit_mbps=9),
                        flat_mode=True,
                        strict=True,
                    )
                    for device, rate in (("br-lan", 18), ("ifb-lan", 9)):
                        output = run(
                            "tc", "class", "show", "dev", device, "classid", "1:20"
                        )
                        if not service._rate_in_tc_output(output, rate):
                            raise RuntimeError(
                                f"Expected {rate} Mbps class missing on {device}"
                            )
                idle = await asyncio.to_thread(_latency, 1.2)
                if idle["received"] == 0:
                    raise RuntimeError("UDP echo path unavailable")
                phase = {"profile": profile, "idle": idle, "cases": []}
                for direction in ("upload", "download"):
                    device = "ifb-lan" if direction == "upload" else "br-lan"
                    before = _class_bytes(device) if profile == "shaped" else 0
                    case = await _loaded_case(direction, seconds)
                    if profile == "shaped":
                        case["classified_bytes"] = _class_bytes(device) - before
                        if case["classified_bytes"] <= 0:
                            raise RuntimeError(
                                "Loaded traffic did not enter the expected zone class"
                            )
                    phase["cases"].append(case)
                    print(
                        json.dumps(
                            {
                                "profile": profile,
                                "direction": direction,
                                "p95_ms": case["latency"]["p95_ms"],
                                "loss_percent": case["latency"]["loss_percent"],
                                "received_mbps": case["received_mbps"],
                            }
                        ),
                        flush=True,
                    )
                phases.append(phase)
        return {
            "scope": "isolated_one_zone_ipv4_tcp_udp_echo",
            "kernel": os.uname().release,
            "created_at": datetime.now(UTC).isoformat(),
            "wan_download_mbps": 20,
            "wan_upload_mbps": 10,
            "zone_download_mbps": 18,
            "zone_upload_mbps": 9,
            "wan_queue_ms": 100,
            "transfer_seconds": seconds,
            "iperf_omit_seconds": 2,
            "latency_interval_seconds": 0.1,
            "latency_timeout_seconds": 2,
            "path_warmup_seconds": 0.6,
            "phases": phases,
        }
    finally:
        for server in servers:
            _stop(server)
        for namespace in reversed(created):
            run("ip", "netns", "del", namespace)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--udp-server", action="store_true")
    parser.add_argument("--udp-client", type=float)
    parser.add_argument("--seconds", type=int, default=8, choices=range(5, 31))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.udp_server:
        udp_server()
    elif args.udp_client is not None:
        if not 0 < args.udp_client <= 30:
            parser.error("UDP probe duration must be between 0 and 30 seconds")
        print(json.dumps(udp_client(args.udp_client)))
    else:
        result = asyncio.run(benchmark(args.seconds))
        if args.output:
            args.output.write_text(json.dumps(result, indent=2) + "\n")
        else:
            print(json.dumps(result))


if __name__ == "__main__":
    main()
