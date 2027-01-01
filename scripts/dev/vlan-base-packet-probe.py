import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
import uuid


def run(*args):
    return subprocess.run(args, capture_output=True, text=True, check=True, timeout=10)


def mac(namespace, device):
    prefix = ["ip", "-n", namespace] if namespace else ["ip"]
    return json.loads(run(*prefix, "-j", "link", "show", "dev", device).stdout)[0][
        "address"
    ]


def receive(device, token):
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as sock:
        sock.bind((device, 0))
        sock.setsockopt(263, 8, 1)
        sock.settimeout(0.1)
        print("ready", flush=True)
        deadline = time.monotonic() + 0.8
        while time.monotonic() < deadline:
            try:
                packet, auxiliary, _, _ = sock.recvmsg(4096, 256)
            except TimeoutError:
                continue
            if token.encode() in packet:
                tags = []
                for level, kind, data in auxiliary:
                    if level == 263 and kind == 8:
                        status, _, _, _, _, tci, tpid = struct.unpack(
                            "IIIHHHH", data[:20]
                        )
                        if status & (1 << 4):
                            tags.append(
                                {"vid": tci & 4095, "pcp": tci >> 13, "tpid": tpid}
                            )
                offset = 12
                while struct.unpack("!H", packet[offset : offset + 2])[0] in (
                    0x8100,
                    0x88A8,
                ):
                    tci = struct.unpack("!H", packet[offset + 2 : offset + 4])[0]
                    tags.append({"vid": tci & 4095, "pcp": tci >> 13})
                    offset += 4
                print(json.dumps({"delivered": True, "tags": tags}), flush=True)
                return
        print(json.dumps({"delivered": False}), flush=True)


def send(device, destination, token, tags, payload="raw"):
    source = mac(None, device)
    frame = bytes.fromhex(destination.replace(":", "")) + bytes.fromhex(
        source.replace(":", "")
    )
    for tag in tags:
        vid, pcp = tag[:2]
        frame += struct.pack("!HH", tag[2] if len(tag) > 2 else 0x8100, pcp << 13 | vid)
    if payload == "arp":
        body = struct.pack(
            "!HHBBH6s4s6s4s",
            1,
            0x0800,
            6,
            4,
            2,
            bytes.fromhex(source.replace(":", "")),
            socket.inet_aton("192.168.1.1"),
            bytes.fromhex(destination.replace(":", "")),
            socket.inet_aton("192.168.1.60"),
        )
        frame += struct.pack("!H", 0x0806) + body + token.encode()
    elif payload == "udp6":
        source6 = socket.inet_pton(socket.AF_INET6, "fd00:1::20")
        target6 = socket.inet_pton(socket.AF_INET6, "fd00:1::60")
        udp = struct.pack("!HHHH", 12345, 19997, 8 + len(token), 0) + token.encode()
        data = source6 + target6 + struct.pack("!I3xB", len(udp), 17) + udp
        if len(data) % 2:
            data += b"\0"
        total = sum(struct.unpack(f"!{len(data) // 2}H", data))
        while total >> 16:
            total = (total & 65535) + (total >> 16)
        udp = udp[:6] + struct.pack("!H", (~total & 65535) or 65535) + udp[8:]
        frame += (
            struct.pack("!H", 0x86DD)
            + struct.pack("!IHBB16s16s", 6 << 28, len(udp), 17, 64, source6, target6)
            + udp
        )
    elif payload in ("dhcp", "udp"):
        udp = (
            struct.pack(
                "!HHHH",
                67 if payload == "dhcp" else 12345,
                68 if payload == "dhcp" else 19997,
                8 + len(token),
                0,
            )
            + token.encode()
        )
        header = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(udp),
            1,
            0,
            64,
            17,
            0,
            socket.inet_aton("192.168.1.20"),
            socket.inet_aton("192.168.1.60"),
        )
        total = sum(struct.unpack("!10H", header))
        total = (total & 65535) + (total >> 16)
        total = (total & 65535) + (total >> 16)
        header = header[:10] + struct.pack("!H", ~total & 65535) + header[12:]
        frame += struct.pack("!H", 0x0800) + header + udp
    else:
        frame += struct.pack("!H", 0x88B5) + token.encode() + bytes(46)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sock:
        sock.bind((device, 0))
        sock.send(frame)


def main(backend):
    failed = 0

    def check(
        name,
        sender_ns,
        sender_dev,
        receiver_ns,
        receiver_dev,
        tags,
        expected,
        payload="raw",
    ):
        nonlocal failed
        token = uuid.uuid4().hex
        prefix = ["ip", "netns", "exec", receiver_ns] if receiver_ns else []
        receiver = subprocess.Popen(
            prefix + [sys.executable, __file__, "--receive", receiver_dev, token],
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            import select

            assert select.select([receiver.stdout], [], [], 5)[
                0
            ], "Receiver startup timed out"
            assert receiver.stdout.readline().strip() == "ready"
            sender_prefix = ["ip", "netns", "exec", sender_ns] if sender_ns else []
            run(
                *sender_prefix,
                sys.executable,
                __file__,
                "--send",
                sender_dev,
                mac(receiver_ns, receiver_dev),
                token,
                json.dumps(tags),
                payload,
            )
            stdout, _ = receiver.communicate(timeout=5)
            result = json.loads(stdout)
            ok = result["delivered"] == expected and (
                not expected or not result["tags"]
            )
            failed += not ok
            print(
                ("PASS " if ok else "FAIL ")
                + backend
                + " "
                + name
                + " "
                + json.dumps(result),
                flush=True,
            )
        finally:
            if receiver.poll() is None:
                receiver.kill()
                receiver.wait(timeout=5)

    check("native untagged control", "c1", "eth0", "cgst", "eth0", [], True)
    for pcp in range(8):
        check(
            f"VID 0 PCP {pcp} belongs to native segment",
            "c1",
            "eth0",
            "cgst",
            "eth0",
            [[0, pcp]],
            True,
        )
    for vid in (1, 30, 4095):
        check(
            f"unconfigured tag {vid} cannot cross access ports",
            "c1",
            "eth0",
            "cgst",
            "eth0",
            [[vid, 0]],
            False,
        )
    check(
        "stacked 0/30 cannot cross access ports",
        "c1",
        "eth0",
        "cgst",
        "eth0",
        [[0, 3], [30, 0]],
        False,
    )
    for inner in (0, 1, 4095):
        check(
            f"stacked 0/{inner} is not reclassified",
            "c1",
            "eth0",
            "cgst",
            "eth0",
            [[0, 3], [inner, 0]],
            False,
        )
    check(
        "stacked priority/S-tag is rejected",
        "c1",
        "eth0",
        "cgst",
        "eth0",
        [[0, 3], [30, 0, 0x88A8]],
        False,
    )
    for payload in ("arp", "dhcp"):
        check(
            f"VID 0 does not bypass {payload} protection",
            "c1",
            "eth0",
            "cgst",
            "eth0",
            [[0, 3]],
            False,
            payload,
        )
    for tags in ([], [[0, 3]]):
        check(
            f"IPv4 forwarding control for tags {tags}",
            "c1",
            "eth0",
            "cgst",
            "eth0",
            tags,
            True,
            "udp",
        )
    if backend == "nftables":
        run(
            "nft",
            "add",
            "rule",
            "inet",
            "gadnet",
            "GADNET_FW_FORWARD_EARLY",
            "udp",
            "dport",
            "19997",
            "counter",
            "drop",
        )
    else:
        run(
            "iptables",
            "-I",
            "FORWARD",
            "1",
            "-p",
            "udp",
            "--dport",
            "19997",
            "-j",
            "DROP",
        )
        run(
            "ip6tables",
            "-I",
            "FORWARD",
            "1",
            "-p",
            "udp",
            "--dport",
            "19997",
            "-j",
            "DROP",
        )
    for payload in ("udp", "udp6"):
        for tags in ([], [[0, 3]]):
            check(
                f"{payload} forward policy applies to tags {tags}",
                "c1",
                "eth0",
                "cgst",
                "eth0",
                tags,
                False,
                payload,
            )

    def verify(name, ok):
        nonlocal failed
        failed += not ok
        print(("PASS " if ok else "FAIL ") + backend + " " + name, flush=True)

    if backend == "nftables":
        rules = json.loads(
            run(
                "nft",
                "-j",
                "list",
                "chain",
                "inet",
                "gadnet",
                "GADNET_FW_FORWARD_EARLY",
            ).stdout
        )
        packets = sum(
            e["counter"]["packets"]
            for r in rules["nftables"]
            for e in r.get("rule", {}).get("expr", [])
            if "counter" in e
        )
        verify("all four IPv4/IPv6 policy probes hit the inet drop", packets >= 4)
    else:
        for binary in ("iptables-save", "ip6tables-save"):
            packets = sum(
                int(m.group(1))
                for line in run(binary, "-c").stdout.splitlines()
                if "-A FORWARD " in line and "--dport 19997 " in line
                if (m := re.match(r"\[(\d+):\d+\]", line))
            )
            verify(f"{binary} policy drop receives untagged and VID 0", packets >= 2)

    helper = "/opt/gadnet/scripts/network/priority-tags.py"
    state = json.loads(run(sys.executable, "-I", helper).stdout)
    verify("normalizer is idempotent", not state["failures"] and state["updated"] == 0)
    run("ip", "link", "add", "late0", "type", "veth", "peer", "name", "late1")
    for device in ("late0", "late1"):
        run("ip", "link", "set", device, "up")
    run("ip", "link", "set", "late0", "master", "br-lan")
    run("tc", "qdisc", "add", "dev", "late0", "root", "fq_codel")
    run("tc", "qdisc", "add", "dev", "late0", "ingress")
    run(
        "tc",
        "filter",
        "add",
        "dev",
        "late0",
        "parent",
        "ffff:",
        "pref",
        "100",
        "matchall",
        "action",
        "pass",
    )
    state = json.loads(run(sys.executable, "-I", helper).stdout)
    verify(
        "late bridge member receives normalization",
        not state["failures"] and state["updated"] == 10,
    )
    verify(
        "root QoS survives normalization",
        any(
            q.get("kind") == "fq_codel"
            for q in json.loads(run("tc", "-j", "qdisc", "show", "dev", "late0").stdout)
        ),
    )
    verify(
        "other ingress filters survive normalization",
        any(
            f.get("pref") == 100
            for f in json.loads(
                run(
                    "tc", "-j", "filter", "show", "dev", "late0", "parent", "ffff:"
                ).stdout
            )
        ),
    )
    run(
        "tc",
        "filter",
        "del",
        "dev",
        "late0",
        "parent",
        "ffff:",
        "pref",
        "2",
        "protocol",
        "802.1Q",
        "handle",
        "0x4713",
        "flower",
    )
    state = json.loads(run(sys.executable, "-I", helper).stdout)
    verify(
        "missing owned filter is restored",
        not state["failures"] and state["updated"] == 1,
    )
    check(
        "late port VID 0 enters native segment",
        None,
        "late1",
        "cgst",
        "eth0",
        [[0, 3]],
        True,
    )
    run("ip", "link", "del", "late0")
    run(
        "ip",
        "link",
        "add",
        "link",
        "wan0",
        "name",
        "wan-test.1",
        "type",
        "vlan",
        "id",
        "1",
    )
    run("ip", "link", "set", "wan-test.1", "up")
    try:
        check(
            "configured tagged VLAN 1 uplink",
            "wan",
            "eth0",
            None,
            "wan-test.1",
            [[1, 0]],
            True,
        )
        check(
            "VID 0 does not become VLAN 1 uplink",
            "wan",
            "eth0",
            None,
            "wan-test.1",
            [[0, 3]],
            False,
        )
    finally:
        run("ip", "link", "del", "wan-test.1")
    return failed


if __name__ == "__main__":
    assert os.environ.get("GADNET_PACKET_PROBE_ISOLATED") == "1" and os.path.exists(
        "/.dockerenv"
    ), "Use nft-e2e-netns.sh"
    if sys.argv[1] == "--receive":
        receive(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == "--send":
        send(
            sys.argv[2], sys.argv[3], sys.argv[4], json.loads(sys.argv[5]), sys.argv[6]
        )
    else:
        sys.exit(main(sys.argv[1]))
