from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import psutil

from ..core.config import (
    _WAN_INTERFACE_NAME_RE,
    read_interface_roles,
    resolve_wan_interface_optional,
)
from ..network.ports.inventory import list_ports as list_wired_ports
from .internet_connectivity import check_internet_connectivity

_EMPTY_PACKET_COUNTS = dict.fromkeys(
    ("errors_in", "errors_out", "drops_in", "drops_out")
)


class _PacketIO(Protocol):
    @property
    def errin(self) -> int: ...
    @property
    def errout(self) -> int: ...
    @property
    def dropin(self) -> int: ...
    @property
    def dropout(self) -> int: ...


def _packet_counters(counter: _PacketIO) -> dict[str, int]:
    return {
        "errors_in": counter.errin,
        "errors_out": counter.errout,
        "drops_in": counter.dropin,
        "drops_out": counter.dropout,
    }


@dataclass(frozen=True)
class InterfacePackets:
    ifindex: int
    counters: dict[str, int]
    bytes_recv: int | None = None
    bytes_sent: int | None = None


@dataclass(frozen=True)
class WanPacketSample:
    physical: str | None
    logical: str | None
    sampled_at: float
    readings: dict[str, InterfacePackets]


def _ifindex(name: str) -> int | None:
    try:
        return socket.if_nametoindex(name)
    except OSError:
        return None


def sample_wan_packets() -> WanPacketSample | None:
    roles = read_interface_roles()
    physical = roles.get("WAN_IFACE") or None
    logical = roles.get("WAN_L3_IFACE") or physical
    names = tuple(
        name
        for name in dict.fromkeys((physical, logical))
        if name and _WAN_INTERFACE_NAME_RE.fullmatch(name)
    )
    if not names or any(name and name not in names for name in (physical, logical)):
        return None
    identities = {name: _ifindex(name) for name in names}
    counters = psutil.net_io_counters(pernic=True, nowrap=False)
    at = time.monotonic()
    readings = {}
    for name, index in identities.items():
        counter = counters.get(name)
        if counter is not None and index is not None and _ifindex(name) == index:
            readings[name] = InterfacePackets(
                index, _packet_counters(counter), counter.bytes_recv, counter.bytes_sent
            )
    if roles != read_interface_roles():
        return None
    return WanPacketSample(physical, logical, at, readings)


def collect_network_snapshot() -> dict:
    errors = []
    dns_servers = []
    gateways = []
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                dns_servers.append(parts[1])
    except OSError:
        errors.append("dns_unavailable")
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 8 and parts[1] == "00000000" and int(parts[3], 16) & 2:
                gateways.append(
                    {
                        "interface": parts[0],
                        "address": str(
                            ipaddress.IPv4Address(bytes.fromhex(parts[2])[::-1])
                        ),
                        "metric": int(parts[6]),
                    }
                )
    except (OSError, ValueError):
        errors.append("routes_unavailable")
    interfaces = []
    try:
        stats = psutil.net_if_stats()
        counters = psutil.net_io_counters(pernic=True)
        wan = resolve_wan_interface_optional()
        wired = {p.name: p for p in list_wired_ports()}
        for name, addresses in psutil.net_if_addrs().items():
            state = stats.get(name)
            counter = counters.get(name)
            interfaces.append(
                {
                    "name": name,
                    "wan": name == wan,
                    "restartable": name in wired and wired[name].admin_up is True,
                    "is_up": state.isup if state else None,
                    "speed_mbps": state.speed if state and state.speed > 0 else None,
                    "mtu": state.mtu if state else None,
                    "mac": next(
                        (a.address for a in addresses if a.family == psutil.AF_LINK),
                        None,
                    ),
                    "addresses": [
                        a.address
                        for a in addresses
                        if a.family in (socket.AF_INET, socket.AF_INET6)
                    ],
                    "bytes_recv": counter.bytes_recv if counter else None,
                    "bytes_sent": counter.bytes_sent if counter else None,
                    **(_packet_counters(counter) if counter else _EMPTY_PACKET_COUNTS),
                }
            )
    except (OSError, RuntimeError):
        errors.append("interfaces_unavailable")
    return {
        "checked_at": time.time(),
        "interfaces": interfaces,
        "dns_servers": dns_servers,
        "gateways": sorted(gateways, key=lambda g: g["metric"]),
        "errors": errors,
    }


async def get_network_diagnostics() -> dict:
    snapshot, internet = await asyncio.gather(
        asyncio.to_thread(collect_network_snapshot), check_internet_connectivity()
    )
    return {**snapshot, "internet": internet}
