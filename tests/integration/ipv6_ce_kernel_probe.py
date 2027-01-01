import ipaddress
import json
import os
import socket
import struct
import subprocess
import sys
import threading


def ip(*args):
    subprocess.run(["/sbin/ip", *args], check=True)


def child():
    print("ready", flush=True)
    for line in sys.stdin:
        command = line.strip()
        if command == "start":
            ip("link", "set", "eth0", "up")
            for address in (
                "2001:4860:1::20",
                "2001:4860:2::20",
                "2001:4860:1::30",
                "fe80::20",
            ):
                ip("-6", "addr", "add", address + "/64", "dev", "eth0", "nodad")
            result = []
            for address in ("2001:4860:1::20", "2001:4860:2::20"):
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(2)
                    sock.bind((address, 0))
                    sock.sendto(b"dns", ("2001:4860:2::1", 53))
                    result.append(sock.recvfrom(100)[0].decode())
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.3)
                sock.bind(("2001:4860:2::20", 0))
                try:
                    sock.connect(("2001:4860:2::1", 8443))
                    raise AssertionError("Guest reached admin TCP port")
                except TimeoutError:
                    pass
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
                sock.settimeout(0.3)
                sock.bind(("2001:4860:1::30", 0))
                sock.sendto(b"spoof", ("2001:4860:2::1", 53))
                try:
                    sock.recvfrom(100)
                    raise AssertionError("Foreign MAC used an administrator IP")
                except TimeoutError:
                    pass
            print(json.dumps(result), flush=True)
        elif command == "expired":
            with socket.socket(
                socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6
            ) as raw:
                raw.settimeout(3)
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
                    sock.bind(("2001:4860:1::20", 0))
                    sock.sendto(b"expired", ("2001:4860:2::1", 53))
                while True:
                    packet, _ = raw.recvfrom(4096)
                    if packet[0] == 1:
                        assert packet[1] == 5, packet[:2]
                        break
            print('"policy-fail-5"', flush=True)
        elif command == "ra":
            with socket.socket(
                socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6
            ) as raw:
                raw.settimeout(3)
                raw.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVHOPLIMIT, 1)
                raw.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
                print('"ra-ready"', flush=True)
                while True:
                    packet, ancillary, _, address = raw.recvmsg(4096, 256)
                    if packet[0] != 134:
                        continue
                    hop = None
                    destination = None
                    for level, kind, data in ancillary:
                        if kind == socket.IPV6_HOPLIMIT:
                            hop = struct.unpack("@i", data)[0]
                        if kind == socket.IPV6_PKTINFO:
                            destination = data[:16]
                    assert hop == 255
                    assert ipaddress.IPv6Address(address[0].split("%")[0]).is_link_local
                    pseudo = (
                        socket.inet_pton(socket.AF_INET6, address[0].split("%")[0])
                        + destination
                        + struct.pack("!I3xB", len(packet), 58)
                    )
                    data = pseudo + packet
                    total = sum(struct.unpack(f"!{len(data)//2}H", data))
                    while total >> 16:
                        total = (total & 65535) + (total >> 16)
                    assert total == 65535, "Invalid ICMPv6 checksum"
                    assert struct.unpack("!II", packet[20:28]) == (0, 0)
                    assert packet[48] == 24
                    break
            print('"zero-pio-rio-checksum-hoplimit-ok"', flush=True)


def parent():
    assert os.readlink("/proc/self/ns/net") != os.readlink(
        "/proc/1/ns/net"
    ), "Use unshare -n"
    import importlib.util
    from pathlib import Path

    if "--fixture" in sys.argv:
        from types import SimpleNamespace

        fixture_path = Path(sys.argv[sys.argv.index("--fixture") + 1])
        fixture = json.loads(fixture_path.read_text())
        helper_path = fixture_path.parent / "ipv6-ce-helper.py"

        def make_zone(zone_id, **kwargs):
            return SimpleNamespace(**{**fixture["zones"][zone_id], **kwargs})

        def rules(zones, bindings, *, ready):
            assert ready
            phase = (
                "vlan" if not zones[0].ipv6_shared else str(len(zones[0].ipv6_prefixes))
            )
            return fixture["guards"][phase], []

        def zone_input_chain_name(zone_id):
            return fixture["chains"][zone_id]

        def zone_input_rules(zone, **kwargs):
            return fixture["input"][zone.zone_id]

        def zone_input_dispatch_rules(zones, **kwargs):
            return fixture["dispatch"]

        ZoneType = SimpleNamespace(ADMIN="admin", ISOLATED="isolated")
    else:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        import tests.conftest  # noqa: F401
        from tests.unit.coverage.zones._cov_zones_helpers import make_zone

        from api.network.ipv6_ce_firewall import rules
        from api.network.zones.models import ZoneType
        from api.network.zones.services.firewall_nft import (
            zone_input_chain_name,
            zone_input_dispatch_rules,
            zone_input_rules,
        )

        helper_path = (
            Path(__file__).resolve().parents[2]
            / "router/scripts/network/ipv6-ce-helper.py"
        )

    spec = importlib.util.spec_from_file_location(
        "ce_packet_helper",
        helper_path,
    )
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)

    client = subprocess.Popen(
        ["unshare", "-n", sys.executable, __file__, "--child"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    udp = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    tcp = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        assert client.stdout.readline().strip() == "ready"
        ip("link", "set", "lo", "up")
        ip("link", "add", "br-lan", "type", "veth", "peer", "name", "ce-peer")
        ip("link", "set", "ce-peer", "address", "aa:bb:cc:00:00:02")
        ip("link", "set", "ce-peer", "netns", str(client.pid))
        subprocess.run(
            [
                "nsenter",
                "-t",
                str(client.pid),
                "-n",
                "ip",
                "link",
                "set",
                "ce-peer",
                "name",
                "eth0",
            ],
            check=True,
        )
        ip("link", "set", "br-lan", "up")
        for addr in ("2001:4860:1::1", "2001:4860:2::1", "fe80::1"):
            ip("-6", "addr", "add", addr + "/64", "dev", "br-lan", "nodad")
        zones = [
            make_zone(
                "admin",
                bridge_name="br-lan",
                subnet_v6="2001:4860:2::/64",
                ipv6_prefixes=["2001:4860:1::/64", "2001:4860:2::/64"],
                ipv6_shared=True,
                ipv6_macs=["aa:bb:cc:00:00:01"],
            ),
            make_zone(
                "guest",
                bridge_name="br-lan",
                subnet_v6="2001:4860:2::/64",
                ipv6_prefixes=["2001:4860:1::/64", "2001:4860:2::/64"],
                ipv6_shared=True,
                ipv6_macs=["aa:bb:cc:00:00:02"],
            ),
        ]
        bindings = {
            "2001:4860:1::30": "aa:bb:cc:00:00:01",
            "2001:4860:1::20": "aa:bb:cc:00:00:02",
            "2001:4860:2::20": "aa:bb:cc:00:00:02",
        }
        source, _ = rules(zones, bindings, ready=True)
        vlan_source, _ = rules(
            [
                make_zone(
                    "trusted",
                    bridge_name="br-lan",
                    subnet_v6="2001:4860:2::/64",
                    ipv6_hosts=["fe80::20"],
                )
            ],
            {},
            ready=True,
        )
        subprocess.run(
            ["/usr/sbin/nft", "--check", "-f", "-"],
            input="table inet ce_vlan_probe { chain CE {\n"
            + "\n".join(vlan_source)
            + "\n}\n}\n",
            text=True,
            check=True,
        )
        text = "table inet gadnet {\nchain CE {\n" + "\n".join(source) + "\n}\n"
        for zone in zones:
            text += (
                "chain "
                + zone_input_chain_name(zone.zone_id)
                + " {\n"
                + "\n".join(
                    zone_input_rules(
                        zone,
                        admin_port=8443,
                        privileged_types=[ZoneType.ADMIN],
                        isolated_type=ZoneType.ISOLATED,
                        dns_front_port=5335,
                    )
                )
                + "\n}\n"
            )
        text += (
            "chain INPUT { type filter hook input priority 0; policy drop; jump CE;\n"
            + "\n".join(zone_input_dispatch_rules(zones, flat_mode=True))
            + "\n}\n"
        )
        text += "chain DNS { type nat hook prerouting priority -100; policy accept; meta nfproto ipv6 udp dport 53 redirect to :5335; }\n}\n"
        subprocess.run(["/usr/sbin/nft", "-f", "-"], input=text, text=True, check=True)
        udp.bind(("::", 5335))
        tcp.bind(("::", 8443))
        tcp.listen()
        seen = []

        def echo():
            while True:
                payload, address = udp.recvfrom(1024)
                seen.append(address[0])
                udp.sendto(payload, address)

        threading.Thread(target=echo, daemon=True).start()

        def send(command):
            client.stdin.write(command + "\n")
            client.stdin.flush()

        send("start")
        assert json.loads(client.stdout.readline()) == ["dns", "dns"]
        assert seen == ["2001:4860:1::20", "2001:4860:2::20"]
        for zone in zones:
            zone.ipv6_prefixes = ["2001:4860:2::/64"]
        del bindings["2001:4860:1::20"]
        retired, _ = rules(zones, bindings, ready=True)
        subprocess.run(
            ["/usr/sbin/nft", "-f", "-"],
            input="flush chain inet gadnet CE\n"
            + "\n".join("add rule inet gadnet CE " + r for r in retired),
            text=True,
            check=True,
        )
        send("expired")
        assert json.loads(client.stdout.readline()) == "policy-fail-5"
        send("ra")
        assert json.loads(client.stdout.readline()) == "ra-ready"
        helper.advertise_withdrawals(
            "br-lan",
            ["2001:4860:1::/64"],
            0,
            [{"prefix": "2001:4860:2::/64", "valid": 123}],
        )
        assert (
            json.loads(client.stdout.readline()) == "zero-pio-rio-checksum-hoplimit-ok"
        )
        print(
            "PASS: flat DNS source identity, overlapping prefixes, admin/spoof denial, expired-source code 5, and RA zero PIO/RIO/checksum/hoplimit"
        )
    finally:
        client.terminate()
        client.wait(timeout=5)
        udp.close()
        tcp.close()


if __name__ == "__main__":
    child() if "--child" in sys.argv else parent()
