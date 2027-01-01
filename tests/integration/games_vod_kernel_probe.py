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
from datetime import datetime

from api.network.internet_access import firewall
from api.network.internet_access.catalog import profile_id
from api.network.internet_access.models import InternetPolicy, InternetRule
from api.network.internet_access.planner import build_plan
from api.network.internet_access.sets import set_names
from api.network.netfilter import nft

MAC = "02:11:22:33:44:55"


def command(*args, stdin=None, ok=True):
    r = subprocess.run(args, input=stdin, text=True, capture_output=True, timeout=10)
    if ok and r.returncode:
        raise RuntimeError(f"{args[:3]}: {r.stderr}")
    return r


def inside(pid, *args, **kw):
    return command("nsenter", "-t", str(pid), "-n", "--", *args, **kw)


def child():
    p = subprocess.Popen(["unshare", "-n", "--", "sleep", "300"])
    for _ in range(100):
        if os.readlink(f"/proc/{p.pid}/ns/net") != os.readlink("/proc/self/ns/net"):
            return p
        time.sleep(0.01)
    raise RuntimeError("No child namespace")


def link(pid, local, remote, localip, peerip, mac=None):
    command("ip", "link", "add", local, "type", "veth", "peer", "name", remote)
    command("ip", "link", "set", remote, "netns", str(pid))
    command("ip", "addr", "add", localip, "dev", local)
    command("ip", "link", "set", local, "up")
    inside(pid, "ip", "link", "set", "lo", "up")
    if mac:
        inside(pid, "ip", "link", "set", remote, "address", mac)
    inside(pid, "ip", "addr", "add", peerip, "dev", remote)
    inside(pid, "ip", "link", "set", remote, "up")


async def main():
    if os.geteuid() != 0 or len(json.loads(command("ip", "-j", "link").stdout)) != 1:
        raise RuntimeError("Requires a new EMPTY root network namespace")
    client, peer = child(), child()
    server = None
    checks = []
    try:
        link(client.pid, "lan", "eth0", "10.55.0.1/24", "10.55.0.2/24", MAC)
        link(peer.pid, "wan", "eth0", "11.23.45.1/24", "11.23.45.2/24")
        inside(client.pid, "ip", "route", "add", "default", "via", "10.55.0.1")
        inside(peer.pid, "ip", "route", "add", "10.55.0.0/24", "via", "11.23.45.1")
        command("ip", "route", "add", "default", "via", "11.23.45.2")
        addresses = {
            "xbox": "8.8.4.4",
            "steam": "1.1.1.1",
            "netflix": "9.9.9.9",
            "unselected": "8.8.8.8",
        }
        for addr in addresses.values():
            inside(peer.pid, "ip", "addr", "add", addr + "/32", "dev", "lo")
        command("sysctl", "-w", "net.ipv4.ip_forward=1")
        command("nft", "add", "table", "inet", "gadnet")

        async def runner(op, args, stdin):
            if op == "nft_list":
                return command("nft", "-j", "list", *args).stdout.encode()
            assert op == "nft_apply"
            command("nft", "-f", "-", stdin=stdin.decode())
            return b""

        nft.set_runner(runner)
        policy = InternetPolicy(
            rules=[
                InternetRule(scope="zone", target="trusted", mode="allow_all"),
                InternetRule(
                    scope="device",
                    target=MAC,
                    mode="games_vod",
                    services=["xbox", "steam", "netflix"],
                    schedule={
                        "timezone": "Europe/Warsaw",
                        "monday": [{"start": "16:00", "end": "18:00"}],
                    },
                ),
            ]
        )
        opened = build_plan(policy, datetime.fromisoformat("2026-10-19T14:00:00+00:00"))
        closed = build_plan(policy, datetime.fromisoformat("2026-10-19T16:00:00+00:00"))
        await firewall.nft_apply(opened, ["trusted"])
        for service, addr in addresses.items():
            if service == "unselected":
                continue
            v4, _ = set_names(profile_id(service))
            command("nft", "add", "element", "inet", "gadnet", v4, "{", addr, "}")
        command(
            "nft",
            "-f",
            "-",
            stdin='add chain inet gadnet probe_forward { type filter hook forward priority 0; policy drop; }\nadd rule inet gadnet probe_forward iifname "lan" jump GADNET_INET_Z_TRUSTED\nadd rule inet gadnet probe_forward ct state established,related accept\n',
        )
        server_code = """import socketserver,threading,time
class Echo(socketserver.BaseRequestHandler):
 def handle(self):
  while True:
   b=self.request.recv(8192)
   if not b:break
   self.request.sendall(b)
for port in [80,443,27017]:
 s=socketserver.ThreadingTCPServer(('0.0.0.0',port),Echo)
 threading.Thread(target=s.serve_forever,daemon=True).start()
print('ready',flush=True)
time.sleep(240)
"""
        server = subprocess.Popen(
            [
                "nsenter",
                "-t",
                str(peer.pid),
                "-n",
                "--",
                sys.executable,
                "-u",
                "-c",
                server_code,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert server.stdout.readline().strip() == "ready"
        client_code = """import socket,sys
try:
 s=socket.create_connection((sys.argv[1],int(sys.argv[2])),2)
 for _ in range(8):
  payload=b'GADNET-packet-probe'*400
  s.sendall(payload)
  data=b''
  while len(data)<len(payload):
   b=s.recv(len(payload)-len(data))
   if not b:raise RuntimeError('closed')
   data+=b
  assert data==payload
 s.close()
except OSError:sys.exit(2)
"""

        def probe(service, port, allowed, phase):
            result = inside(
                client.pid,
                sys.executable,
                "-c",
                client_code,
                addresses[service],
                str(port),
                ok=False,
            )
            assert (result.returncode == 0) == allowed, (
                phase,
                service,
                port,
                result.stderr,
            )
            checks.append(
                {
                    "phase": phase,
                    "service": service,
                    "port": port,
                    "allowed": allowed,
                    "pass": True,
                }
            )

        for service in ["xbox", "steam", "netflix"]:
            probe(service, 443, True, "inside window")
        probe("steam", 27017, True, "inside window")
        probe("netflix", 27017, False, "inside window")
        probe("unselected", 443, False, "inside window")
        await firewall.nft_apply(closed, ["trusted"])
        for service in ["xbox", "steam", "netflix", "unselected"]:
            probe(service, 443, False, "outside window")
        await firewall.nft_apply(opened, ["trusted"])
        for service in ["xbox", "steam", "netflix"]:
            probe(service, 443, True, "next window")
        report = {
            "scope": "Real Linux nftables and routed TCP echo/download simulation in isolated namespaces. Production nft_apply and generated chains; synthetic service IPs, no provider login or app/DRM test. Established-flow cleanup tested separately in unit tests.",
            "checks": checks,
        }
        report_path = Path(
            os.environ.get(
                "GAMES_VOD_PROBE_REPORT",
                str(
                    Path(__file__).resolve().parents[2]
                    / "audit-reports/games-vod-kernel-2026-10-22.json"
                ),
            )
        )
        report_path.write_text(json.dumps(report, indent=2) + "\n")
        print(
            f"PASS: {len(checks)} real kernel checks, selected destinations, unrelated internet, port limits, window closure and reopening"
        )
    finally:
        for p in [server, client, peer]:
            if p:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()


if __name__ == "__main__":
    asyncio.run(main())
