import json
import select
import socket
import struct
import sys
import time
import uuid

from ipv6_ce_services_probe import opt, options, ra_parse


def discover(interface, duration=30):
    index = socket.if_nametoindex(interface)
    result = {
        "interface": interface,
        "solicits": 0,
        "router_advertisements": [],
        "dhcp_advertisements": [],
    }
    with socket.socket(
        socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6
    ) as raw, socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as dhcp:
        for sock in (raw, dhcp):
            sock.setsockopt(
                socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0"
            )
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
        raw.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        raw.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVHOPLIMIT, 1)
        dhcp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 1)
        dhcp.bind(("::", 546))
        transaction = uuid.uuid4().bytes[:3]
        duid = b"\0\4" + uuid.uuid4().bytes
        started, last_rs = time.monotonic(), -100.0
        schedule = [0, 1, 3, 7, 15]
        while time.monotonic() - started < duration:
            elapsed = time.monotonic() - started
            if schedule and elapsed >= schedule[0]:
                schedule.pop(0)
                packet = (
                    b"\x01"
                    + transaction
                    + opt(1, duid)
                    + opt(8, struct.pack("!H", min(65535, int(elapsed * 100))))
                    + opt(3, struct.pack("!III", 1, 0, 0))
                    + opt(25, struct.pack("!III", 1, 0, 0))
                    + opt(6, struct.pack("!HH", 23, 24))
                )
                dhcp.sendto(packet, ("ff02::1:2", 547, 0, index))
                result["solicits"] += 1
            if elapsed - last_rs >= 10:
                raw.sendto(struct.pack("!BBHI", 133, 0, 0, 0), ("ff02::2", 0, 0, index))
                last_rs = elapsed
            ready, _, _ = select.select([raw, dhcp], [], [], 0.2)
            if raw in ready:
                packet, ancillary, _, peer = raw.recvmsg(8192, 256)
                ra = ra_parse(packet)
                if ra:
                    ra["peer"] = peer[0]
                    ra["hop"] = next(
                        (
                            struct.unpack("@i", value)[0]
                            for level, kind, value in ancillary
                            if kind == socket.IPV6_HOPLIMIT
                        ),
                        None,
                    )
                    if ra["hop"] == 255:
                        result["router_advertisements"].append(ra)
            if dhcp in ready:
                packet, peer = dhcp.recvfrom(8192)
                if packet[:4] != b"\x02" + transaction:
                    continue
                parsed = options(packet[4:])
                if parsed.get(1) != [duid]:
                    continue
                result["dhcp_advertisements"].append(
                    {
                        "peer": peer[0],
                        "options": sorted(parsed),
                        "ia_pd": [v.hex() for v in parsed.get(25, [])],
                        "status": [v.hex() for v in parsed.get(13, [])],
                    }
                )
    return result


if __name__ == "__main__":
    print(json.dumps(discover(sys.argv[1]), indent=2))
