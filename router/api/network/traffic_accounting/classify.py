from __future__ import annotations

import ipaddress
from time import monotonic

TRAFFIC_CLASSES: tuple[str, ...] = ("internet", "local", "router")

_OWN_TTL_SECONDS = 60.0
_own_cache: tuple[float, frozenset[str]] | None = None


def _config_addresses() -> set[str]:
    try:
        from ...core.config import get_config

        net = get_config().network
        return {str(ip) for ip in (net.ROUTER_IP, net.SETUP_AP_IP) if ip}
    except Exception:  # noqa: BLE001
        return set()


def _interface_addresses() -> set[str]:
    try:
        import psutil
    except ImportError:
        return set()
    out: set[str] = set()
    try:
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                addr = str(a.address or "").split("%", 1)[0]
                if _parse(addr) is not None:
                    out.add(addr)
    except Exception:  # noqa: BLE001
        return set()
    return out


def own_addresses() -> frozenset[str]:
    global _own_cache
    now = monotonic()
    if _own_cache is not None and now - _own_cache[0] < _OWN_TTL_SECONDS:
        return _own_cache[1]
    addrs = frozenset(_interface_addresses() | _config_addresses())
    _own_cache = (now, addrs)
    return addrs


def _parse(addr: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(addr)
    except ValueError:
        return None


def classify_destination(dst: str, own: frozenset[str]) -> str:
    if dst in own:
        return "router"
    ip = _parse(dst)
    if ip is not None and ip.is_global and not ip.is_multicast:
        return "internet"
    return "local"


def normalize_classes(value: str | None) -> tuple[str, ...]:
    picked = [c.strip() for c in (value or "").split(",") if c.strip()]
    classes = tuple(c for c in TRAFFIC_CLASSES if c in picked)
    return classes or TRAFFIC_CLASSES


__all__ = [
    "TRAFFIC_CLASSES",
    "classify_destination",
    "normalize_classes",
    "own_addresses",
]
