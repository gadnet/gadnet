import importlib.util
import json
import socket
import struct
import subprocess
import sys


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def main():
    if len(json.loads(run("ip", "-j", "link", "show"))) != 1:
        raise RuntimeError("probe requires an empty isolated network namespace")
    spec = importlib.util.spec_from_file_location("normalizer", sys.argv[1])
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    run("ip", "link", "add", "br-test", "type", "bridge")
    for port, peer in [("p-in", "sender"), ("p-out", "receiver")]:
        run("ip", "link", "add", port, "type", "veth", "peer", "name", peer)
        run("ip", "link", "set", port, "master", "br-test")
        for name in (port, peer):
            run("ip", "link", "set", name, "up")
    run("ip", "link", "set", "br-test", "up")
    run("ip", "link", "add", "ifb-test", "type", "ifb")
    run("ip", "link", "set", "ifb-test", "up")
    run("tc", "qdisc", "add", "dev", "p-in", "ingress")
    run(
        "tc",
        "filter",
        "add",
        "dev",
        "p-in",
        "parent",
        "ffff:",
        "pref",
        "1",
        "protocol",
        "all",
        "matchall",
        "action",
        "mirred",
        "egress",
        "redirect",
        "dev",
        "ifb-test",
    )
    first = helper.reconcile()
    assert not first["failures"], first
    second = helper.reconcile()
    assert second["updated"] == 0 and not second["failures"], second
    rules = json.loads(
        run("tc", "-j", "filter", "show", "dev", "p-in", "parent", "ffff:")
    )
    assert any(r.get("pref") == 100 and r.get("kind") == "matchall" for r in rules)
    sender = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    receiver = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sender.bind(("sender", 0))
    receiver.bind(("receiver", 0))
    receiver.setsockopt(263, 8, 1)
    receiver.settimeout(0.3)
    eth = bytes.fromhex("ffffffffffff020000000001")
    payload = b"GADNET-VID0-PROBE" + bytes(40)
    cases = []

    def exchange(tag, expect):
        frame = eth + tag + payload
        sender.send(frame)
        seen = None
        try:
            while True:
                packet, ancillary, _, _ = receiver.recvmsg(4096, 1024)
                for level, kind, data in ancillary:
                    if level == 263 and kind == 8:
                        status, _, _, _, _, tci, tpid = struct.unpack(
                            "IIIHHHH", data[:20]
                        )
                        if status & (1 << 4):
                            packet = (
                                packet[:12]
                                + struct.pack("!HH", tpid or 0x8100, tci)
                                + packet[12:]
                            )
                if payload in packet:
                    seen = packet
                    break
        except TimeoutError:
            pass
        assert (
            (seen == eth + expect + payload) if expect is not None else seen is None
        ), (tag.hex(), seen.hex() if seen else None)
        cases.append(tag.hex())

    for pcp in range(8):
        exchange(
            struct.pack("!HHH", 0x8100, pcp << 13, 0x88B5), struct.pack("!H", 0x88B5)
        )
    exchange(struct.pack("!H", 0x88B5), struct.pack("!H", 0x88B5))
    exchange(
        struct.pack("!HHH", 0x8100, 10, 0x88B5), struct.pack("!HHH", 0x8100, 10, 0x88B5)
    )
    for inner in (0x8100, 0x88A8):
        exchange(struct.pack("!HHHHH", 0x8100, 0, inner, 10, 0x88B5), None)
    print(
        json.dumps(
            {
                "isolated_network_namespace": True,
                "packet_cases": len(cases),
                "idempotent": True,
                "legacy_qos_migrated": True,
                "first": first,
            }
        )
    )


if __name__ == "__main__":
    main()
