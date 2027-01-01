import json
import os
import re
import socket
import struct
import subprocess
import sys


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=10)


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total & 65535) or 65535


def send(kind, port):
    if kind == "dhcp":
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            index = socket.if_nametoindex("eth0")
            sock.bind(("fe80::1", port, 0, index))
            sock.sendto(b"dhcp6", ("fe80::2", 546, 0, index))
        return
    ula = kind.endswith("-ula")
    kind = kind.removesuffix("-ula")
    if kind in ("ra", "ns", "na", "error"):
        with socket.socket(
            socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6
        ) as sock:
            index = socket.if_nametoindex("eth0")
            sock.bind(("fd00:ffff::1" if ula else "fe80::1", 0, 0, index))
            sock.setsockopt(
                socket.IPPROTO_IPV6,
                socket.IPV6_UNICAST_HOPS,
                64 if kind == "error" else port,
            )
            if kind == "ra":
                packet = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0)
            elif kind in ("ns", "na"):
                packet = struct.pack(
                    "!BBHI16s",
                    135 if kind == "ns" else 136,
                    0,
                    0,
                    0 if kind == "ns" else 0x40000000,
                    socket.inet_pton(
                        socket.AF_INET6, "fe80::2" if kind == "ns" else "fe80::1"
                    ),
                )
            else:
                packet = struct.pack(
                    "!BBHI", port, 0, 0, 1280 if port == 2 else 0
                ) + bytes(48)
            sock.sendto(packet, ("fe80::2", 0, 0, index))
        return
    source = socket.inet_pton(socket.AF_INET6, "fd00:1::20")
    target = socket.inet_pton(socket.AF_INET6, "fd00:1::1")
    payload = b"fragment-test" * (140 if kind == "fragmented" else 1)
    udp = struct.pack("!HHHH", 53001, port, 8 + len(payload), 0) + payload
    pseudo = source + target + struct.pack("!I3xB", len(udp), 17)
    udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp)) + udp[8:]
    fragments = (
        [(0, udp)] if kind == "atomic" else [(1, udp[:1232]), (1232, udp[1232:])]
    )
    with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW) as sock:
        for offset, chunk in fragments:
            fragment = struct.pack("!BBHI", 17, 0, offset, 0x13570000 + port)
            header = struct.pack(
                "!IHBB16s16s",
                6 << 28,
                len(fragment) + len(chunk),
                44,
                64,
                source,
                target,
            )
            sock.sendto(header + fragment + chunk, ("fd00:1::1", 0))


def counter(backend, tag):
    if backend == "nftables":
        data = json.loads(
            run(
                "nft", "-j", "list", "chain", "inet", "gadnet", "GADNET_BASE_INPUT"
            ).stdout
        )
        return sum(
            expr["counter"]["packets"]
            for item in data["nftables"]
            if item.get("rule", {}).get("comment") == "gadnet:fw:base:" + tag
            for expr in item["rule"]["expr"]
            if "counter" in expr
        )
    text = run("ip6tables-save", "-c").stdout
    return sum(
        int(match.group(1))
        for line in text.splitlines()
        if "gadnet:fw:base:" + tag in line
        if (match := re.match(r"\[(\d+):\d+\]", line))
    )


def probe(backend):
    assert os.environ.get("GADNET_PACKET_PROBE_ISOLATED") == "1" and os.path.exists(
        "/.dockerenv"
    ), "Run through nft-e2e-netns.sh in its disposable container"
    run("ip", "-6", "addr", "replace", "fe80::2/64", "dev", "wan0", "nodad")
    run(
        "ip", "-n", "wan", "-6", "addr", "replace", "fe80::1/64", "dev", "eth0", "nodad"
    )
    run(
        "ip",
        "-n",
        "wan",
        "-6",
        "addr",
        "replace",
        "fd00:ffff::1/64",
        "dev",
        "eth0",
        "nodad",
    )
    for ns, device, address, peer_device in (
        (None, "wan0", "fe80::1", "eth0"),
        ("wan", "eth0", "fe80::2", "wan0"),
    ):
        prefix = ("ip", "-n", "wan") if ns is None else ("ip",)
        mac = json.loads(run(*prefix, "-j", "link", "show", peer_device).stdout)[0][
            "address"
        ]
        prefix = ("ip", "-n", ns) if ns else ("ip",)
        run(
            *prefix,
            "-6",
            "neigh",
            "replace",
            address,
            "lladdr",
            mac,
            "nud",
            "permanent",
            "dev",
            device,
        )
    failed = []

    def check(name, ok):
        print(("PASS" if ok else "FAIL") + " " + backend + " " + name, flush=True)
        if not ok:
            failed.append(name)

    def receive(kind, port, expected):
        dhcp = kind == "dhcp"
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.5)
            sock.bind(
                ("fe80::2", 546, 0, socket.if_nametoindex("wan0"))
                if dhcp
                else ("fd00:1::1", port)
            )
            run(
                "ip",
                "netns",
                "exec",
                "wan" if dhcp else "c1",
                sys.executable,
                __file__,
                "--send",
                kind,
                str(port),
            )
            try:
                payload = sock.recv(4096)
                delivered = payload == (
                    b"dhcp6"
                    if dhcp
                    else b"fragment-test" * (140 if kind == "fragmented" else 1)
                )
            except TimeoutError:
                delivered = False
            check(f"{kind} port {port} expected {expected}", delivered == expected)

    receive("dhcp", 547, True)
    receive("dhcp", 548, False)
    for kind in ("atomic", "fragmented"):
        receive(kind, 53, True)
        receive(kind, 19997, False)
    for kind, number in (("ra", 134), ("ns", 135), ("na", 136)):
        for hoplimit in (255, 64):
            tag = f"v6wan_nd_{number}"
            before = counter(backend, tag)
            run(
                "ip",
                "netns",
                "exec",
                "wan",
                sys.executable,
                __file__,
                "--send",
                kind,
                str(hoplimit),
            )
            check(
                f"{kind} hoplimit {hoplimit}",
                (counter(backend, tag) > before) == (hoplimit == 255),
            )
    for kind in (1, 2, 3, 4):
        before = counter(backend, "v6wan_error")
        run(
            "ip",
            "netns",
            "exec",
            "wan",
            sys.executable,
            __file__,
            "--send",
            "error",
            str(kind),
        )
        check(
            f"link-local ICMPv6 error {kind} reaches INPUT",
            counter(backend, "v6wan_error") > before,
        )
    for kind, number in (("ns", 135), ("na", 136)):
        for hoplimit in (255, 64):
            tag = f"v6wan_ula_nd_{number}"
            before = counter(backend, tag)
            run(
                "ip",
                "netns",
                "exec",
                "wan",
                sys.executable,
                __file__,
                "--send",
                f"{kind}-ula",
                str(hoplimit),
            )
            check(
                f"ULA {kind} hoplimit {hoplimit}",
                (counter(backend, tag) > before) == (hoplimit == 255),
            )
    before = counter(backend, "v6in_004")
    run(
        "ip",
        "netns",
        "exec",
        "wan",
        sys.executable,
        __file__,
        "--send",
        "ra-ula",
        "255",
    )
    check("ULA RA remains blocked", counter(backend, "v6in_004") > before)
    return len(failed)


if __name__ == "__main__":
    if sys.argv[1] == "--send":
        send(sys.argv[2], int(sys.argv[3]))
    else:
        sys.exit(probe(sys.argv[1]))
