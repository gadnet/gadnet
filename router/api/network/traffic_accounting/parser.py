from __future__ import annotations

import ipaddress
from dataclasses import dataclass

_KNOWN_FAMILIES = {"ipv4", "ipv6"}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


@dataclass(frozen=True, slots=True)
class ConntrackFlow:

    family: str
    protocol: str
    orig_src: str
    orig_dst: str
    orig_sport: int
    orig_dport: int
    orig_bytes: int
    reply_bytes: int

    @property
    def flow_id(self) -> str:
        return (
            f"{self.family}|{self.protocol}|{self.orig_src}|"
            f"{self.orig_sport}|{self.orig_dst}|{self.orig_dport}"
        )


def _to_int(value: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def parse_line(line: str) -> ConntrackFlow | None:
    line = line.strip()
    if not line:
        return None

    tokens = line.split()

    family = "ipv4"
    if tokens and tokens[0] in _KNOWN_FAMILIES:
        family = tokens[0]

    protocol = "unknown"
    for tok in tokens:
        if tok in _KNOWN_FAMILIES:
            continue
        if tok.isalpha() and tok.islower():
            protocol = tok
            break

    seen: dict[str, list[str]] = {}
    for tok in tokens:
        if "=" not in tok:
            continue
        key, _, val = tok.partition("=")
        seen.setdefault(key, []).append(val)

    src_vals = seen.get("src", [])
    dst_vals = seen.get("dst", [])
    if not src_vals or not dst_vals:
        return None

    if not _is_ip(src_vals[0]) or not _is_ip(dst_vals[0]):
        return None

    sport_vals = seen.get("sport", [])
    dport_vals = seen.get("dport", [])
    bytes_vals = seen.get("bytes", [])

    return ConntrackFlow(
        family=family,
        protocol=protocol,
        orig_src=src_vals[0],
        orig_dst=dst_vals[0],
        orig_sport=_to_int(sport_vals[0]) if sport_vals else 0,
        orig_dport=_to_int(dport_vals[0]) if dport_vals else 0,
        orig_bytes=_to_int(bytes_vals[0]) if len(bytes_vals) >= 1 else 0,
        reply_bytes=_to_int(bytes_vals[1]) if len(bytes_vals) >= 2 else 0,
    )


def parse_conntrack_extended(raw: str) -> list[ConntrackFlow]:
    flows: list[ConntrackFlow] = []
    for line in raw.splitlines():
        flow = parse_line(line)
        if flow is not None:
            flows.append(flow)
    return flows


__all__ = ["ConntrackFlow", "parse_conntrack_extended", "parse_line"]
