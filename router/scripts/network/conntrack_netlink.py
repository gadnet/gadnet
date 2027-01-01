from __future__ import annotations

import errno
import socket
import struct
import time
from collections.abc import Iterator
from typing import NamedTuple

MAX_FLOWS = 65536
MAX_BYTES = 16 * 1024 * 1024
NETLINK_NETFILTER = 12
_HEADER = struct.Struct("=IHHII")
_ATTRIBUTE = struct.Struct("=HH")
_PROTOCOLS = {
    1: "icmp",
    6: "tcp",
    17: "udp",
    33: "dccp",
    47: "gre",
    58: "icmpv6",
    132: "sctp",
    136: "udplite",
}


def attributes(payload: bytes) -> dict[int, bytes]:
    result = {}
    offset = 0
    while offset < len(payload):
        if len(payload) - offset < 4:
            raise ValueError("Truncated netlink attribute")
        size, kind = _ATTRIBUTE.unpack_from(payload, offset)
        if size < 4 or offset + size > len(payload):
            raise ValueError("Invalid netlink attribute length")
        result[kind & 0x3FFF] = payload[offset + 4 : offset + size]
        offset += (size + 3) & ~3
    return result


def messages(packet: bytes) -> Iterator[tuple[int, int, int, bytes]]:
    offset = 0
    while offset < len(packet):
        if len(packet) - offset < _HEADER.size:
            raise ValueError("Truncated netlink header")
        size, kind, flags, sequence, _pid = _HEADER.unpack_from(packet, offset)
        if size < _HEADER.size or offset + size > len(packet):
            raise ValueError("Invalid netlink message length")
        yield kind, flags, sequence, packet[offset + _HEADER.size : offset + size]
        offset += (size + 3) & ~3


def _tuple(data: bytes, family: int) -> tuple[str, str, int, int, int]:
    values = attributes(data)
    addresses = attributes(values[1])
    protocol = attributes(values[2])
    number = protocol[1][0]
    src_key, dst_key = (1, 2) if family == socket.AF_INET else (3, 4)
    source = socket.inet_ntop(family, addresses[src_key])
    destination = socket.inet_ntop(family, addresses[dst_key])
    sport = struct.unpack("!H", protocol[2])[0] if 2 in protocol else 0
    dport = struct.unpack("!H", protocol[3])[0] if 3 in protocol else 0
    return source, destination, number, sport, dport


def _bytes(data: bytes) -> int:
    values = attributes(data)
    if 2 in values:
        return struct.unpack("!Q", values[2])[0]
    if 4 in values:
        return struct.unpack("!I", values[4])[0]
    return 0


class Entry(NamedTuple):
    key: bytes
    family: int
    line: bytes
    orig_bytes: int
    reply_bytes: int
    source_nat: bool = False


def decode_entry(payload: bytes) -> Entry | None:
    if len(payload) < 4:
        raise ValueError("Truncated nfgenmsg")
    family = payload[0]
    if family not in (socket.AF_INET, socket.AF_INET6):
        return None
    values = attributes(payload[4:])
    original = _tuple(values[1], family)
    reply = _tuple(values[2], family)
    source, destination, number, sport, dport = original
    rsource, rdestination, rnumber, rsport, rdport = reply
    if number != rnumber:
        raise ValueError("Mismatched conntrack protocol")
    protocol = _PROTOCOLS.get(number, "unknown")
    name = "ipv4" if family == socket.AF_INET else "ipv6"
    orig_bytes = _bytes(values[9]) if 9 in values else 0
    reply_bytes = _bytes(values[10]) if 10 in values else 0
    identity_fields = ""
    if 12 in values:
        entry_id = struct.unpack("!I", values[12])[0]
        zone = struct.unpack("!H", values.get(18, b"\0\0"))[0]
        identity_fields = f" id={entry_id} zone={zone}"
    line = (
        f"{name} {family} {protocol} {number} 0 "
        f"src={source} dst={destination} sport={sport} dport={dport} bytes={orig_bytes} "
        f"src={rsource} dst={rdestination} sport={rsport} dport={rdport} bytes={reply_bytes}"
        f"{identity_fields}\n"
    ).encode("ascii")
    identity = f"{number}|{source}|{sport}|{destination}|{dport}|".encode("ascii")
    key = (
        bytes([family]) + values.get(18, b"\0\0") + values.get(12, b"\0" * 4) + identity
    )
    source_nat = (
        family == socket.AF_INET
        and number in (6, 17)
        and source != rdestination
        and destination == rsource
        and dport == rsport
    )
    return Entry(key, family, line, orig_bytes, reply_bytes, source_nat)


def extended_line(payload: bytes) -> bytes | None:
    entry = decode_entry(payload)
    return entry.line if entry is not None else None


def merge_entry(old: Entry | None, new: Entry) -> Entry:
    if old is None:
        return new
    orig = max(old.orig_bytes, new.orig_bytes)
    reply = max(old.reply_bytes, new.reply_bytes)
    head, rest = new.line.split(b" bytes=", 1)
    _count, tail = rest.split(b" ", 1)
    middle, end = tail.split(b" bytes=", 1)
    _count, separator, identity_fields = end.rstrip(b"\n").partition(b" ")
    line = (
        head
        + f" bytes={orig} ".encode()
        + middle
        + f" bytes={reply}".encode()
        + separator
        + identity_fields
        + b"\n"
    )
    return Entry(new.key, new.family, line, orig, reply, new.source_nat)


def read_entries() -> dict[bytes, Entry]:
    entries: dict[bytes, Entry] = {}
    total = 0
    count = 0
    sequence = 1
    deadline = time.monotonic() + 5
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as sock:
        sock.bind((0, 0))
        sock.settimeout(2)
        body = struct.pack("!BBH", socket.AF_UNSPEC, 0, 0)
        request = _HEADER.pack(20, 0x101, 0x301, sequence, 0) + body
        sock.sendto(request, (0, 0))
        while time.monotonic() < deadline:
            packet, _ancillary, flags, sender = sock.recvmsg(1024 * 1024)
            if sender[0] != 0 or flags & socket.MSG_TRUNC:
                raise ValueError("Invalid or truncated netlink datagram")
            for kind, msg_flags, seq, payload in messages(packet):
                if seq != sequence:
                    raise ValueError("Unexpected netlink sequence")
                if msg_flags & 0x10:
                    raise OSError(errno.EINTR, "Interrupted conntrack dump")
                if kind in (2, 3):
                    if kind == 2 and len(payload) < 4:
                        raise ValueError("Truncated netlink error")
                    code = (
                        struct.unpack_from("=i", payload)[0] if len(payload) >= 4 else 0
                    )
                    if code:
                        raise OSError(abs(code), "Conntrack dump failed")
                    if kind == 3:
                        return entries
                    continue
                if kind != 0x100:
                    raise ValueError("Unexpected conntrack message")
                entry = decode_entry(payload)
                if entry is None:
                    continue
                count += 1
                total += len(entry.line)
                if count > MAX_FLOWS or total > MAX_BYTES:
                    raise ValueError("Conntrack snapshot exceeds limit")
                entries[entry.key] = entry
    raise TimeoutError("Conntrack dump exceeded deadline")


def read_snapshot() -> tuple[bytes, bytes]:
    entries = read_entries().values()
    ipv4, ipv6 = [], []
    for entry in entries:
        (ipv4 if entry.family == socket.AF_INET else ipv6).append(entry.line)
    return b"".join(ipv4), b"".join(ipv6)
