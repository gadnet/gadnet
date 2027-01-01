import json
import os
import socket
import subprocess
import sys
from pathlib import Path

from ipv6_ce_services_probe import NEW, OLD, client, ip, rpc, run


def peer():
    print('"ready"', flush=True)
    assert json.loads(sys.stdin.readline()) == ["start"]
    ip("link", "set", "eth0", "up")
    for address in (OLD + "30", NEW + "30", "fe80::30"):
        ip("-6", "addr", "add", address + "/64", "dev", "eth0", "nodad")
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.bind(("::", 40444))
    print('"started"', flush=True)
    while True:
        payload, address = sock.recvfrom(1024)
        sock.sendto(payload, address)


def main():
    assert os.readlink("/proc/self/ns/net") != os.readlink(
        "/proc/1/ns/net"
    ), "Use unshare -n"
    work = Path(__file__).parent
    fixture = json.loads((work / "ipv6-ce-fixture.json").read_text())["flat_bridge"]
    children = []
    try:
        for role in ("client", "peer"):
            process = subprocess.Popen(
                ["unshare", "-n", sys.executable, __file__, "--" + role],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
            children.append(process)
            assert json.loads(process.stdout.readline()) == "ready"
        ip("link", "add", "br-lan", "type", "bridge")
        ip("link", "set", "br-lan", "up")
        for i, process in enumerate(children):
            port, remote = f"ce-port{i}", f"ce-peer{i}"
            ip("link", "add", port, "type", "veth", "peer", "name", remote)
            ip("link", "set", port, "master", "br-lan")
            ip("link", "set", port, "up")
            ip(
                "link",
                "set",
                remote,
                "address",
                "aa:bb:cc:00:00:02" if i == 0 else "aa:bb:cc:00:00:01",
            )
            ip("link", "set", remote, "netns", str(process.pid))
            run(
                "nsenter",
                "-t",
                str(process.pid),
                "-n",
                "/sbin/ip",
                "link",
                "set",
                remote,
                "name",
                "eth0",
            )
            assert rpc(process, ["start"]) == "started"
        rpc(
            children[0],
            ["run", "/sbin/ip", "-6", "addr", "del", NEW + "30/64", "dev", "eth0"],
        )
        Path("/proc/sys/net/bridge/bridge-nf-call-ip6tables").write_text("1")
        text = (
            "table inet gadnet {\nchain CE {\n" + "\n".join(fixture["guard"]) + "\n}\n"
        )
        for zid, body in fixture["deny"].items():
            text += "chain ZONE_" + zid.upper() + " {\n" + "\n".join(body) + "\n}\n"
        text += (
            "chain FORWARD { type filter hook forward priority 0; policy drop; jump CE;\n"
            + "\n".join(fixture["dispatch"])
            + "\n}\n}\n"
        )
        subprocess.run(["nft", "-f", "-"], input=text, text=True, check=True)

        def echo(source, target):
            code = (
                "import socket,json;s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);s.settimeout(1);s.bind(("
                + repr(source)
                + ",0));s.sendto(b'ce-test',("
                + repr(target)
                + ",40444));print(s.recvfrom(100)[0].decode())"
            )
            return rpc(children[0], ["run", sys.executable, "-c", code])

        denied = [echo(prefix + "20", prefix + "30") for prefix in (OLD, NEW)]
        assert all(
            reply["rc"] != 0 and "TimeoutError" in reply["stderr"] for reply in denied
        ), denied
        patch = "flush chain inet gadnet ZONE_GUEST\n" + "\n".join(
            "add rule inet gadnet ZONE_GUEST " + r for r in fixture["allow_guest"]
        )
        subprocess.run(["nft", "-f", "-"], input=patch, text=True, check=True)
        allowed = [echo(prefix + "20", prefix + "30") for prefix in (OLD, NEW)]
        assert all(
            reply["rc"] == 0 and "ce-test" in reply["stdout"] for reply in allowed
        ), allowed
        rpc(
            children[0],
            [
                "run",
                "/sbin/ip",
                "-6",
                "addr",
                "add",
                NEW + "30/128",
                "dev",
                "eth0",
                "nodad",
            ],
        )
        spoof = echo(NEW + "30", OLD + "30")
        assert spoof["rc"] != 0, spoof
        rpc(
            children[0],
            ["run", "/sbin/ip", "-6", "addr", "del", NEW + "30/128", "dev", "eth0"],
        )
        print(
            json.dumps(
                {
                    "status": "PASS",
                    "nft_old_new_interzone_deny_allow": True,
                    "foreign_mac_spoof_denied": True,
                }
            )
        )
    finally:
        for process in children:
            process.terminate()
        for process in children:
            process.wait(timeout=5)


if __name__ == "__main__":
    if "--client" in sys.argv:
        client()
    elif "--peer" in sys.argv:
        peer()
    else:
        main()
