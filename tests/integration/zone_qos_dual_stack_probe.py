import asyncio
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch


def run(*args):
    return subprocess.run(args, text=True, capture_output=True, check=True).stdout


def frame(family, source, target, source_mac, target_mac):
    payload = b"qos-probe" * 100
    if family == 4:
        header = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(payload),
            1,
            0,
            64,
            253,
            0,
            ipaddress.ip_address(source).packed,
            ipaddress.ip_address(target).packed,
        )
        words = struct.unpack("!10H", header)
        checksum = sum(words)
        checksum = (checksum & 0xFFFF) + (checksum >> 16)
        checksum = (checksum & 0xFFFF) + (checksum >> 16)
        header = header[:10] + struct.pack("!H", ~checksum & 0xFFFF) + header[12:]
        protocol = 0x0800
    else:
        header = struct.pack(
            "!IHBB16s16s",
            6 << 28,
            len(payload),
            253,
            64,
            ipaddress.ip_address(source).packed,
            ipaddress.ip_address(target).packed,
        )
        protocol = 0x86DD
    return (
        bytes.fromhex(target_mac.replace(":", ""))
        + bytes.fromhex(source_mac.replace(":", ""))
        + struct.pack("!H", protocol)
        + header
        + payload
    )


def sent_bytes(dev, class_id="1:20"):
    output = run("tc", "-s", "class", "show", "dev", dev, "classid", class_id)
    match = re.search(r"Sent (\d+) bytes", output)
    assert match, output
    return int(match.group(1))


async def probe():
    if os.geteuid() != 0 or os.readlink("/proc/self/ns/net") == os.readlink(
        "/proc/1/ns/net"
    ):
        raise SystemExit("Refusing to run outside a private root network namespace")
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    import tests.conftest  # noqa: F401
    from tests.unit.network.test_zone_qos_shaping import _dual_stack_zone

    from api.network.zones.services import qos_service as qos

    async def execute(cmd, ignore_errors=False):
        result = subprocess.run(cmd, text=True, capture_output=True)
        return result.returncode, result.stdout, result.stderr

    run("ip", "link", "add", "br-lan", "type", "bridge")
    run(
        "ip",
        "link",
        "set",
        "br-lan",
        "type",
        "bridge",
        "stp_state",
        "0",
        "forward_delay",
        "0",
    )
    run("ip", "link", "add", "qos-port", "type", "veth", "peer", "name", "qos-peer")
    run("ip", "link", "set", "qos-port", "master", "br-lan")
    for dev in ("br-lan", "qos-port", "qos-peer"):
        run("ip", "link", "set", dev, "up")
    bridge_mac = Path("/sys/class/net/br-lan/address").read_text().strip()
    peer_mac = Path("/sys/class/net/qos-peer/address").read_text().strip()
    upload_limit = int(os.environ.get("GADNET_QOS_PROBE_UPLOAD_MBPS", "4"))
    zone = _dual_stack_zone(
        bandwidth_limit_mbps=4, upload_bandwidth_limit_mbps=upload_limit
    )
    results = []
    with patch.object(qos, "_execute_validated_command", execute):
        service = qos.QoSService()
        await service.configure_qos(zone, flat_mode=True, strict=True)
        for dev in ("br-lan", "ifb-lan"):
            classes = run("tc", "class", "show", "dev", dev, "classid", "1:20")
            rate = 4 if dev == "br-lan" else upload_limit
            assert f"rate {rate}Mbit ceil {rate}Mbit" in classes, classes
        for direction, dev, send_dev in (
            ("upload", "ifb-lan", "qos-peer"),
            ("download", "br-lan", "br-lan"),
        ):
            for family, host, remote in (
                (4, "192.168.1.51", "198.51.100.1"),
                (6, "2001:db8:1::51", "2001:db8:ffff::1"),
                (6, "2001:db8:2::51", "2001:db8:ffff::1"),
            ):
                before = sent_bytes(dev)
                source, target = (
                    (host, remote) if direction == "upload" else (remote, host)
                )
                smac, dmac = (
                    (peer_mac, bridge_mac)
                    if direction == "upload"
                    else (bridge_mac, peer_mac)
                )
                packet = frame(family, source, target, smac, dmac)
                with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
                    sender.bind((send_dev, 0))
                    for _ in range(16):
                        sender.send(packet)
                deadline = time.monotonic() + 3
                expected = 16 * (len(packet) - 14)
                while (
                    sent_bytes(dev) - before < expected and time.monotonic() < deadline
                ):
                    time.sleep(0.02)
                delta = sent_bytes(dev) - before
                assert delta >= expected, (direction, family, host, delta)
                results.append(
                    {
                        "direction": direction,
                        "family": family,
                        "host": host,
                        "class": "1:20",
                        "bytes": delta,
                    }
                )
        await service.remove_zone_class(zone)
        assert "htb" not in run("tc", "qdisc", "show", "dev", "br-lan")
        assert (
            subprocess.run(
                ["ip", "link", "show", "dev", "ifb-lan"], capture_output=True
            ).returncode
            != 0
        )
    print(
        json.dumps(
            {
                "status": "PASS",
                "limit_mbps": 4,
                "upload_limit_mbps": upload_limit,
                "shared_budget": True,
                "packets": results,
            }
        )
    )


if __name__ == "__main__":
    asyncio.run(probe())
