#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.integration.wireguard_kernel_probe import (  # noqa: E402
    command,
    inside,
    link,
    make_namespace,
)

from api.network.netfilter import nft  # noqa: E402
from api.network.remote_access import firewall, kernel  # noqa: E402
from api.network.remote_access.models import (  # noqa: E402
    AccessRule,
    ApplyRequest,
    Grant,
    Peer,
    ServerPlan,
    ServerSettings,
)

ROOT = Path(__file__).resolve().parents[2]


def request(pid, address, port, expected):
    code = f"import socket; s=socket.create_connection(({address!r},{port}),timeout=1); s.sendall(b'probe'); assert s.recv(20)==b'ok'; s.close()"
    answer = inside(pid, sys.executable, "-c", code, ok=False)
    assert (
        answer.returncode == 0
    ) == expected, f"{address}:{port} expected {expected}: {answer.stderr}"


async def main():
    if os.geteuid() != 0 or len(json.loads(command("ip", "-j", "link").stdout)) != 1:
        raise RuntimeError("Run in a NEW, EMPTY root network namespace")
    directory = Path(os.environ["REMOTE_NETWORK_PROBE_DIR"]).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    kernel.K.STATE = directory
    kernel.resolve_wan_interface = lambda **kw: "wan0"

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
    children = [make_namespace() for _ in range(2)]
    client, target = [child.pid for child in children]
    servers = []
    try:
        command("ip", "link", "set", "lo", "up")
        link(client, "wan0", "eth0", "198.18.0.1/24", "198.18.0.2/24")
        link(target, "lan0", "eth0", "192.168.90.1/24", "192.168.90.42/24")
        inside(target, "ip", "route", "add", "default", "via", "192.168.90.1")
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
        command("nft", "-f", str(ROOT / "router/system/nftables/gadnet.nft"))
        client_key = command("wg", "genkey").stdout.strip()
        client_public = command("wg", "pubkey", stdin=client_key + "\n").stdout.strip()
        peer = Peer(
            id="9b5665ac-dc14-4fe0-bb3d-f448c00ee004",
            name="probe",
            public_key=client_public,
            address="10.77.0.2",
            grants=[
                Grant(
                    device_mac="02:11:22:33:44:55",
                    port=18080,
                    assignment_id="probe",
                    assigned_at="2026-10-23",
                    zone_id="trusted",
                )
            ],
        )
        plan = ServerPlan(
            settings=ServerSettings(
                enabled=True, endpoint="office.example.com", address="10.77.0.1/24"
            ),
            peers=[peer],
        )
        rules = [
            AccessRule(
                source=peer.address,
                destination="192.168.90.42",
                protocol="tcp",
                port=18080,
            )
        ]
        await kernel.apply(plan, rules)
        profile = directory / "client.conf"
        profile.write_text(
            f"[Interface]\nPrivateKey = {client_key}\n[Peer]\nPublicKey = {kernel.public_key()}\nEndpoint = 198.18.0.1:51821\nAllowedIPs = 0.0.0.0/0\n"
        )
        profile.chmod(0o600)
        inside(client, "ip", "link", "add", "wgc0", "type", "wireguard")
        inside(client, "wg", "setconf", "wgc0", str(profile))
        inside(client, "ip", "address", "add", "10.77.0.2/32", "dev", "wgc0")
        inside(client, "ip", "link", "set", "wgc0", "up")
        inside(client, "ip", "route", "add", "192.168.90.0/24", "dev", "wgc0")
        for port in (18080, 18081):
            code = f"import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',{port})); s.listen();\nwhile True:\n c,a=s.accept(); c.recv(20); c.sendall(b'ok'); c.close()"
            servers.append(
                subprocess.Popen(
                    [
                        "nsenter",
                        "-t",
                        str(target),
                        "-n",
                        "--",
                        sys.executable,
                        "-c",
                        code,
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )
        time.sleep(0.3)
        request(client, "192.168.90.42", 18080, True)
        request(client, "192.168.90.42", 18081, False)
        request(client, "192.168.90.1", 18080, False)
        print(
            "PASS: real WireGuard handshake, permitted service, blocked other port and router",
            flush=True,
        )
        await kernel.firewall(plan, [])
        request(client, "192.168.90.42", 18080, False)
        await kernel.firewall(plan, rules)
        request(client, "192.168.90.42", 18080, True)
        print("PASS: lease admission withdrawal and recovery", flush=True)
        expires = int(time.time()) + 2
        script = nft.NftScript()
        for chain, rows in firewall.nft_rules(plan, rules, "wan0", expires).items():
            script.flush_chain(chain)
            for row in rows:
                script.add_rule(chain, row)
        await nft.apply(script)
        time.sleep(3)
        request(client, "192.168.90.42", 18080, False)
        print("PASS: kernel-enforced permission expiry without application", flush=True)
        await kernel.firewall(plan, rules)
        kernel.write(kernel.STATE_NAME, plan.model_dump())
        await kernel.execute("server_revoke", {"id": peer.id, "actor": "probe"})
        assert not kernel.load().peers
        assert kernel.read(kernel.PENDING_NAME, None) is None
        assert not command("wg", "show", firewall.INTERFACE, "peers").stdout.strip()
        request(client, "192.168.90.42", 18080, False)
        print("PASS: peer key revocation", flush=True)
        if os.environ.get("REMOTE_NETWORK_PROBE_WATCHDOG") == "1":
            if not Path("/.dockerenv").exists() or directory != Path(
                "/etc/gadnet/wireguard"
            ):
                raise RuntimeError(
                    "Watchdog probe requires the disposable container's fixed helper state path"
                )
            roles = directory.parent / "network-interfaces.conf"
            roles.write_text("WAN_IFACE=wan0\nWAN_L3_IFACE=wan0\n")
            previous = kernel.load()
            proposed = previous.model_copy(deep=True)
            proposed.settings.listen_port += 1
            original_setting = kernel._get_system_value
            kernel._get_system_value = lambda name, default: (
                30
                if name == "NETWORK_CHANGE_CONFIRM_SECONDS"
                else original_setting(name, default)
            )
            result = await kernel.stage(ApplyRequest(plan=proposed, actor="probe"))
            deadline = result["pending"]["deadline"] + 15
            while time.time() < deadline and kernel.read(kernel.PENDING_NAME, None):
                await asyncio.sleep(1)
            assert (
                kernel.read(kernel.PENDING_NAME, None) is None
            ), "Detached watchdog did not finish"
            assert kernel.load().settings.listen_port == previous.settings.listen_port
            assert command(
                "wg", "show", firewall.INTERFACE, "listen-port"
            ).stdout.strip() == str(previous.settings.listen_port)
            print(
                "PASS: actual detached root watchdog restores settings without API or cron",
                flush=True,
            )
            command(
                "/bin/sh",
                "/opt/gadnet/scripts/network/wireguard-launch.sh",
                "--server-boot",
            )
            assert command(
                "wg", "show", firewall.INTERFACE, "listen-port"
            ).stdout.strip() == str(previous.settings.listen_port)
            print(
                "PASS: installed server boot helper restores confirmed configuration",
                flush=True,
            )
            disabled = kernel.load().settings.model_copy(update={"enabled": False})
            await kernel.execute(
                "server_disable", {"settings": disabled.model_dump(), "actor": "probe"}
            )
            assert not kernel.load().settings.enabled
            print(
                "PASS: final server withdrawal without a rollback snapshot", flush=True
            )
        print(
            "DIRECT VPN KERNEL PROBE PASSED",
            flush=True,
        )
    finally:
        for process in [*servers, *children]:
            process.terminate()
        for process in [*servers, *children]:
            process.wait(timeout=5)


if __name__ == "__main__":
    asyncio.run(main())
