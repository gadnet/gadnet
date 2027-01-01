#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from api.network.netfilter import nft  # noqa: E402
from api.network.wireguard import kernel  # noqa: E402
from api.network.wireguard.models import KernelPlan, WireGuardConfig  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
MAC = "02:11:22:33:44:55"


def command(*args, stdin=None, ok=True):
    result = subprocess.run(
        args, input=stdin, text=True, capture_output=True, timeout=15
    )
    if ok and result.returncode:
        raise RuntimeError(f"Probe command failed: {args[:3]}: {result.stderr}")
    return result


def inside(pid, *args, **kwargs):
    return command("nsenter", "-t", str(pid), "-n", "--", *args, **kwargs)


def make_namespace():
    process = subprocess.Popen(["unshare", "-n", "--", "sleep", "600"])
    for _ in range(100):
        if os.readlink(f"/proc/{process.pid}/ns/net") != os.readlink(
            "/proc/self/ns/net"
        ):
            return process
        time.sleep(0.01)
    raise RuntimeError("Child network namespace not ready")


def link(pid, local, remote, ipv4, peer4, *, bridge=None, mac=None):
    command("ip", "link", "add", local, "type", "veth", "peer", "name", remote)
    command("ip", "link", "set", remote, "netns", str(pid))
    if bridge:
        command("ip", "link", "set", local, "master", bridge)
    else:
        command("ip", "address", "add", ipv4, "dev", local)
    command("ip", "link", "set", local, "up")
    inside(pid, "ip", "link", "set", "lo", "up")
    if mac:
        inside(pid, "ip", "link", "set", remote, "address", mac)
    inside(pid, "ip", "address", "add", peer4, "dev", remote)
    inside(pid, "ip", "link", "set", remote, "up")


def ping(pid, address, expected):
    result = (
        inside(pid, "ping", "-n", "-c", "1", "-W", "2", address, ok=False)
        if pid
        else command("ping", "-n", "-c", "1", "-W", "2", address, ok=False)
    )
    if (result.returncode == 0) != expected:
        print(command("wg", "show", "gdnwg0", "transfer").stdout, flush=True)
        print(command("ip", "-6", "neigh").stdout, flush=True)
        print(
            command("nft", "list", "chain", "inet", "gadnet", "G_WG_OUTPUT").stdout,
            flush=True,
        )
        if pid:
            print(inside(pid, "ip", "-6", "neigh").stdout, flush=True)
    assert (result.returncode == 0) == expected, (address, expected, result.stdout)


def boot_guard():
    source = (ROOT / "router/system/init.d/iptables-base").read_text()
    function = re.search(
        r"^_ib_guard_wireguard_output\(\) \{\n.*?^\}", source, re.MULTILINE | re.DOTALL
    )
    assert function
    command(
        "sh",
        "-s",
        stdin="WAN_IFACE=wan0\n" + function[0] + "\n_ib_guard_wireguard_output\n",
    )
    source = (ROOT / "scripts/lib/nft-common.sh").read_text()
    cleanup = re.search(
        r"^nft_drop_iptables_tables\(\) \{\n.*?^\}", source, re.MULTILINE | re.DOTALL
    )
    assert cleanup
    command("sh", "-s", stdin=cleanup[0] + "\nnft_drop_iptables_tables\n")


def mtu_probe(pid, mtu):
    fitting = inside(
        pid,
        "ping",
        "-n",
        "-c",
        "1",
        "-W",
        "2",
        "-M",
        "do",
        "-s",
        str(mtu - 28),
        "8.8.4.4",
        ok=False,
    )
    assert fitting.returncode == 0, fitting.stdout + fitting.stderr
    oversized = inside(
        pid,
        "ping",
        "-n",
        "-c",
        "1",
        "-W",
        "2",
        "-M",
        "do",
        "-s",
        str(mtu - 27),
        "8.8.4.4",
        ok=False,
    )
    message = (oversized.stdout + oversized.stderr).lower()
    assert (
        oversized.returncode != 0 and "mtu" in message and str(mtu) in message
    ), message
    fragmented = inside(
        pid,
        "ping",
        "-n",
        "-c",
        "1",
        "-W",
        "2",
        "-M",
        "dont",
        "-s",
        "1472",
        "8.8.4.4",
        ok=False,
    )
    assert fragmented.returncode == 0, fragmented.stdout + fragmented.stderr


async def main():
    if os.geteuid() != 0 or len(json.loads(command("ip", "-j", "link").stdout)) != 1:
        raise RuntimeError("Run this probe in a NEW, EMPTY root network namespace")
    directory = Path(os.environ["WIREGUARD_PROBE_DIR"]).resolve()
    kernel.STATE = directory

    async def runner(op, args, stdin):
        if op == "nft_list":
            return command("nft", "-j", "list", *args).stdout.encode()
        assert op == "nft_apply"
        command(
            "sh",
            str(ROOT / "scripts/security/gadnet-priv.sh"),
            "nft_apply",
            stdin=stdin.decode(),
        )
        return b""

    nft.set_runner(runner)
    children = [make_namespace() for _ in range(3)]
    protected, ordinary, peer = [p.pid for p in children]
    try:
        command("ip", "link", "set", "lo", "up")
        command("ip", "link", "add", "br-lab", "type", "bridge")
        command("ip", "link", "set", "br-lab", "up")
        command("ip", "address", "add", "10.55.0.1/24", "dev", "br-lab")
        link(protected, "client1", "eth0", "", "10.55.0.2/24", bridge="br-lab", mac=MAC)
        link(
            ordinary,
            "client2",
            "eth0",
            "",
            "10.55.0.3/24",
            bridge="br-lab",
            mac="02:11:22:33:44:66",
        )
        link(peer, "wan0", "wan1", "11.23.45.1/24", "11.23.45.2/24")
        for pid in (protected, ordinary):
            inside(pid, "ip", "route", "add", "default", "via", "10.55.0.1")
        inside(peer, "ip", "address", "add", "8.8.4.4/32", "dev", "lo")
        inside(peer, "ip", "route", "add", "10.55.0.0/24", "via", "11.23.45.1")
        command("ip", "route", "add", "default", "via", "11.23.45.2")
        command("sysctl", "-w", "net.ipv4.ip_forward=1")
        command("nft", "-f", str(ROOT / "router/system/nftables/gadnet.nft"))
        await nft.apply(
            nft.NftScript()
            .add_rule("GADNET_BASE_INPUT", "counter accept")
            .add_rule("GADNET_BASE_FORWARD", "counter accept")
        )
        client_key = command("wg", "genkey").stdout.strip()
        client_public = command("wg", "pubkey", stdin=client_key).stdout.strip()
        server_key = command("wg", "genkey").stdout.strip()
        server_public = command("wg", "pubkey", stdin=server_key).stdout.strip()
        keyfile = directory / "probe-peer.key"
        keyfile.write_text(server_key)
        keyfile.chmod(0o600)
        inside(peer, "ip", "link", "add", "serverwg", "type", "wireguard")
        inside(
            peer,
            "wg",
            "set",
            "serverwg",
            "private-key",
            str(keyfile),
            "listen-port",
            "51820",
            "peer",
            client_public,
            "allowed-ips",
            "10.64.0.2/32",
        )
        inside(peer, "ip", "address", "add", "10.64.0.1/24", "dev", "serverwg")
        inside(peer, "ip", "link", "set", "serverwg", "up")
        config = WireGuardConfig(
            enabled=True,
            private_key=client_key,
            peer_public_key=server_public,
            endpoint_ip="11.23.45.2",
            address="10.64.0.2/32",
            devices=[MAC],
        )
        result = await kernel.execute(
            "apply", KernelPlan(config=config, macs=[MAC]).stored()
        )
        ping(protected, "8.8.4.4", True)
        ping(ordinary, "8.8.4.4", True)
        ping(None, "8.8.4.4", True)
        dhcp_route = command(
            "ip",
            "route",
            "get",
            "8.8.4.4",
            "ipproto",
            "udp",
            "sport",
            "68",
            "dport",
            "67",
        ).stdout
        assert "dev wan0" in dhcp_route
        print("PASS: protected device, unselected device and router traffic work")
        if kernel.public(kernel.load())["status"]["state"] != "connected":
            print(command("ip", "-j", "-4", "rule", "show").stdout)
            print(
                command("ip", "-j", "-4", "route", "show", "table", kernel.TABLE).stdout
            )
        assert (
            kernel.public(kernel.load())["status"]["state"] == "connected"
        ), kernel.public(kernel.load())["status"]

        mtu_probe(protected, 1380)
        command("ip", "link", "set", "wan0", "mtu", "1380")
        inside(peer, "ip", "link", "set", "wan1", "mtu", "1380")
        config.mtu = 1280
        await kernel.execute("apply", KernelPlan(config=config, macs=[MAC]).stored())
        mtu_probe(protected, 1280)
        command("ip", "link", "set", "wan0", "mtu", "1500")
        inside(peer, "ip", "link", "set", "wan1", "mtu", "1500")
        config.mtu = 1380
        await kernel.execute("apply", KernelPlan(config=config, macs=[MAC]).stored())
        print(
            "PASS: MTU boundaries, ICMP fragmentation-needed and IPv4 fragmentation on a reduced-MTU WAN"
        )

        server = subprocess.Popen(
            [
                "nsenter",
                "-t",
                str(peer),
                "-n",
                "--",
                sys.executable,
                "-c",
                "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('8.8.4.4',53)); s.settimeout(5); _,a=s.recvfrom(100); s.sendto(a[0].encode(),a)",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            await asyncio.sleep(0.1)
            import socket

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(4)
                client.sendto(b"probe", ("8.8.4.4", 53))
                assert client.recv(100) == b"10.64.0.2"
        finally:
            server.wait(timeout=6)
        print("PASS: router DNS exits with tunnel address")

        command("ip", "-6", "address", "add", "fd55::1/64", "dev", "br-lab", "nodad")
        command(
            "ip", "-6", "address", "add", "2001:db8:2::1/64", "dev", "wan0", "nodad"
        )
        inside(
            peer,
            "ip",
            "-6",
            "address",
            "add",
            "2001:db8:2::2/64",
            "dev",
            "wan1",
            "nodad",
        )
        inside(
            peer, "ip", "-6", "address", "add", "2001:db8::53/128", "dev", "lo", "nodad"
        )
        inside(peer, "ip", "-6", "route", "add", "fd55::/64", "via", "2001:db8:2::1")
        command("ip", "-6", "route", "add", "default", "via", "2001:db8:2::2")
        command("sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
        for pid, address in ((protected, "fd55::2"), (ordinary, "fd55::3")):
            inside(
                pid,
                "ip",
                "-6",
                "address",
                "add",
                address + "/64",
                "dev",
                "eth0",
                "nodad",
            )
            inside(pid, "ip", "-6", "route", "add", "default", "via", "fd55::1")
        await kernel.barrier(KernelPlan(config=WireGuardConfig()))
        await asyncio.sleep(1.2)
        ping(peer, "2001:db8:2::1", True)
        ping(ordinary, "2001:db8::53", True)
        await kernel.barrier(kernel.load())
        ping(ordinary, "2001:db8::53", True)
        ping(protected, "2001:db8::53", False)
        ping(None, "2001:db8::53", False)
        print(
            "PASS: IPv6 is blocked for selected device and router; ordinary device still works"
        )

        command("nft", "flush", "chain", "inet", "gadnet", "G_WG_OUTPUT")
        status = kernel.public(kernel.load())["status"]
        assert status["state"] == "degraded" and not status["kill_switch"]
        await kernel.barrier(kernel.load())
        command("ip", "link", "set", "gdnwg0", "mtu", "1360")
        assert not kernel.public(kernel.load())["status"]["tunnel_verified"]
        command("ip", "link", "set", "gdnwg0", "mtu", "1380")
        command("ip", "route", "add", "blackhole", "1.1.1.1/32", "table", kernel.TABLE)
        assert not kernel.public(kernel.load())["status"]["routing_verified"]
        command("ip", "route", "del", "blackhole", "1.1.1.1/32", "table", kernel.TABLE)
        assert kernel.public(kernel.load())["status"]["state"] == "connected"
        print(
            "PASS: status detects missing OUTPUT rules, altered MTU and shadow routes"
        )

        boot_guard()
        await kernel.barrier(KernelPlan(config=WireGuardConfig()))
        command("ip", "link", "del", "gdnwg0")
        for priority in kernel.PRIORITIES:
            command("ip", "rule", "del", "priority", priority)
        command("ip", "-4", "route", "flush", "table", kernel.TABLE)
        ping(None, "8.8.4.4", False)
        ping(None, "2001:db8::53", False)
        ping(None, "10.55.0.2", True)
        original_tunnel = kernel.tunnel

        def unavailable(_):
            raise RuntimeError("simulated missing WireGuard tool")

        kernel.tunnel = unavailable
        try:
            try:
                await kernel.execute("boot", {})
            except RuntimeError:
                pass
            else:
                raise AssertionError(
                    "Boot must fail when the tunnel cannot be restored"
                )
        finally:
            kernel.tunnel = original_tunnel
        ping(None, "8.8.4.4", False)
        ping(None, "2001:db8::53", False)
        await kernel.execute("boot", {})
        for _ in range(12):
            if (
                inside(
                    protected, "ping", "-n", "-c", "1", "-W", "2", "8.8.4.4", ok=False
                ).returncode
                == 0
            ):
                break
        ping(protected, "8.8.4.4", True)
        ping(None, "8.8.4.4", True)
        assert kernel.public(kernel.load())["status"]["state"] == "connected"
        print(
            "PASS: cold restart, boot helper failure, retained OUTPUT guard and recovery"
        )

        command("ip", "link", "del", "gdnwg0")
        status = kernel.public(kernel.load())["status"]
        assert status["state"] == "degraded" and not status["tunnel_verified"]
        assert status["kill_switch"]
        ping(protected, "8.8.4.4", False)
        ping(None, "8.8.4.4", False)
        ping(ordinary, "8.8.4.4", True)
        for priority in (
            kernel.DHCP_PRIORITY,
            kernel.PRIORITY,
            kernel.VPN_PRIORITY,
            kernel.BYPASS_PRIORITY,
            kernel.LOCAL_MAIN_PRIORITY,
            kernel.LOCAL_VPN_PRIORITY,
        ):
            command("ip", "rule", "del", "priority", priority)
        assert not kernel.public(kernel.load())["status"]["routing_verified"]
        ping(protected, "8.8.4.4", False)
        ping(None, "8.8.4.4", False)
        print("PASS: no direct fallback after lost link or deleted routing rules")
        await kernel.execute("boot", {})
        ping(protected, "8.8.4.4", True)
        inside(peer, "ip", "link", "set", "serverwg", "down")
        ping(protected, "8.8.4.4", False)
        ping(None, "8.8.4.4", False)
        ping(ordinary, "8.8.4.4", True)
        inside(peer, "ip", "link", "set", "serverwg", "up")
        for _ in range(12):
            if (
                inside(
                    protected, "ping", "-n", "-c", "1", "-W", "2", "8.8.4.4", ok=False
                ).returncode
                == 0
            ):
                break
        ping(protected, "8.8.4.4", True)
        print("PASS: lost peer cannot trigger fallback; unselected device stays online")
        config.scope = "all"
        await kernel.execute("apply", KernelPlan(config=config).stored())
        ping(ordinary, "8.8.4.4", True)
        ping(ordinary, "2001:db8::53", False)
        print("PASS: global policy includes previously unselected device")
        boot_guard()
        await kernel.execute(
            "apply", {"config": WireGuardConfig(enabled=False).stored(), "macs": []}
        )
        ping(protected, "8.8.4.4", True)
        print("PASS: boot restoration and explicit disable")
    finally:
        for process in children:
            process.terminate()
            process.wait(timeout=5)
        nft.set_runner(None)


if __name__ == "__main__":
    asyncio.run(main())
