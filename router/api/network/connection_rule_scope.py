from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Literal, NamedTuple

from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.validation.validators.unified import validate_mac_address
from .pinhole_targets import LeasePin

_logger = get_module_logger(__name__)

_LIVE_NEIGH_STATES = frozenset({"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT"})


class IPv6Neighbor(NamedTuple):
    mac: str
    address: str
    interface: str
    state: str


def canonical_mac(mac: str | None) -> str:
    return (mac or "").strip().upper().replace("-", ":")


def usable_scope_addresses(values: Iterable[Any]) -> list[str]:
    parsed: dict[str, ipaddress.IPv4Address | ipaddress.IPv6Address] = {}
    for value in values:
        try:
            addr = ipaddress.ip_address(str(value).strip().split("%", 1)[0])
        except ValueError:
            continue
        if addr.is_multicast or addr.is_unspecified or addr.is_loopback:
            continue
        if not addr.is_private:
            continue
        parsed[str(addr)] = addr
    return [
        text
        for text, _ in sorted(parsed.items(), key=lambda kv: (kv[1].version, kv[1]))
    ]


def peer_addresses(addresses: Mapping[str, Sequence[str]], mac: str) -> list[str]:
    return usable_scope_addresses(addresses.get(canonical_mac(mac), ()))


def address_slug(address: str) -> str:
    addr = ipaddress.ip_address(address)
    if addr.version == 4:
        return "v4-" + str(addr).replace(".", "-")
    return "v6-" + str(addr).replace(":", "-")


def address_family(address: str) -> Literal["ipv4", "ipv6"]:
    return "ipv4" if ipaddress.ip_address(address).version == 4 else "ipv6"


def ipv6_scoping_enabled() -> bool:
    try:
        from ..core.config import get_config

        return bool(getattr(get_config().network, "IPV6_ENABLED", False))
    except Exception:  # noqa: BLE001
        return False


def parse_ipv6_neighbor_entries(stdout: str) -> list[IPv6Neighbor]:
    out = []
    for line in (stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 6 or parts[1] != "dev" or "lladdr" not in parts[3:-1]:
            continue
        mac_at = parts.index("lladdr", 3) + 1
        states = _LIVE_NEIGH_STATES.intersection(
            part.upper() for part in parts[mac_at + 1 :]
        )
        mac = validate_mac_address(parts[mac_at])
        if mac is None or len(states) != 1:
            continue
        try:
            address = ipaddress.IPv6Address(parts[0])
        except ValueError:
            continue
        if (
            address.scope_id
            or address.is_multicast
            or address.is_unspecified
            or address.is_loopback
            or address.ipv4_mapped
        ):
            continue
        out.append(
            IPv6Neighbor(canonical_mac(mac), str(address), parts[2], next(iter(states)))
        )
    return out


def _neighbor_addresses(entries: Iterable[IPv6Neighbor]) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = {}
    for entry in entries:
        grouped.setdefault(entry.mac, []).append(entry.address)
    return grouped


def parse_ipv6_neighbors(stdout: str) -> dict[str, list[str]]:
    return _neighbor_addresses(parse_ipv6_neighbor_entries(stdout))


async def read_ipv6_neighbor_entries() -> list[IPv6Neighbor] | None:
    from .zones.utils import _execute_validated_command

    rc, stdout, _ = await _execute_validated_command(
        ["ip", "-6", "neigh", "show"], ignore_errors=True
    )
    return parse_ipv6_neighbor_entries(stdout) if rc == 0 else None


async def read_ipv6_neighbors() -> dict[str, list[str]]:
    try:
        entries = await read_ipv6_neighbor_entries()
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"NM-A-08: ip -6 neigh failed: {exc}")
        return {}
    return _neighbor_addresses(entries or ())


async def resolve_peer_addresses(
    macs: Iterable[str],
    *,
    extra_pins: list[LeasePin] | None = None,
    exclude: Iterable[tuple[str, str]] = (),
) -> dict[str, list[str]]:
    dropped = {(canonical_mac(m), str(ip)) for m, ip in exclude}
    wanted = {canonical_mac(m) for m in macs if m}
    found: dict[str, list[str]] = {mac: [] for mac in wanted}
    if not wanted:
        return found

    from .zones.manager import zone_manager

    firewall_service = getattr(zone_manager, "firewall_service", None)
    if firewall_service is None:
        _logger.warning(
            "NM-A-08: zone services not initialised; connection-rule peers "
            "have no known address yet"
        )
    else:
        try:
            leases = await firewall_service.lease_ips_by_mac(extra_pins)
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"NM-A-08: lease lookup failed: {exc}")
            leases = {}
        for mac, ip in leases.items():
            key = canonical_mac(mac)
            if key in found and (key, ip) not in dropped:
                found[key].append(ip)

    if ipv6_scoping_enabled():
        for mac, v6 in (await read_ipv6_neighbors()).items():
            if mac in found:
                found[mac].extend(v6)

    return {mac: usable_scope_addresses(addrs) for mac, addrs in found.items()}


__all__ = [
    "IPv6Neighbor",
    "address_family",
    "address_slug",
    "canonical_mac",
    "ipv6_scoping_enabled",
    "parse_ipv6_neighbor_entries",
    "parse_ipv6_neighbors",
    "peer_addresses",
    "read_ipv6_neighbor_entries",
    "read_ipv6_neighbors",
    "resolve_peer_addresses",
    "usable_scope_addresses",
]
