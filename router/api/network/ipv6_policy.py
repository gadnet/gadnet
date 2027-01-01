from __future__ import annotations

import ipaddress
import re
from typing import Any


def zone_prefixes(zone: Any) -> list[str]:
    values = getattr(zone, "ipv6_prefixes", None) or []
    primary = getattr(zone, "subnet_v6", None)
    return sorted(
        {
            str(ipaddress.IPv6Network(v, strict=True))
            for v in [*values, *([primary] if primary else [])]
        }
    )


def zone_sources(zone: Any) -> list[str]:
    if getattr(zone, "ipv6_shared", False):
        return [
            f"{ipaddress.IPv6Address(v)}/128"
            for v in sorted(set(getattr(zone, "ipv6_hosts", []) or []))
        ]
    link_local = {
        f"{ipaddress.IPv6Address(v)}/128"
        for v in (getattr(zone, "ipv6_hosts", []) or [])
        if ipaddress.IPv6Address(v).is_link_local
    }
    return [*zone_prefixes(zone), *sorted(link_local)]


def zone_macs(zone: Any) -> list[str]:
    values = getattr(zone, "ipv6_macs", []) or []
    if any(
        not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", v) for v in values
    ):
        raise ValueError("Invalid IPv6 zone MAC")
    return sorted({v.lower() for v in values})


def contains(zone: Any, address: str) -> bool:
    ip = ipaddress.IPv6Address(address)
    return any(ip in ipaddress.IPv6Network(net) for net in zone_sources(zone))


def grouped_owners(
    owners: list[tuple[str, str, list[str]]],
) -> list[tuple[str, str, list[str]]]:
    groups: dict[str, set[str]] = {}
    for _, prefix, macs in owners:
        groups.setdefault(prefix, set()).update(macs)
    return [("ipv6", prefix, sorted(macs)) for prefix, macs in sorted(groups.items())]
