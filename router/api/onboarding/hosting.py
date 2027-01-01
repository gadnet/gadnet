from __future__ import annotations

from ipaddress import IPv6Address, IPv6Network
from typing import Any

from api.core.config import _get_system_value, get_config, router_hostname

ONBOARDING_PREFIX = "/browser-install"


def onboarding_label() -> str:
    return str(_get_system_value("ONBOARDING_HOST_LABEL", "onboarding")).strip()


def onboarding_host() -> str:
    return f"{onboarding_label()}.{router_hostname()}"


def is_onboarding_host(host_header: str | None) -> bool:
    if not host_header:
        return False
    host = host_header.split(":", 1)[0].strip().lower().rstrip(".")
    return host.startswith(f"{onboarding_label().lower()}.")


PUBLIC_PORT80_PREFIXES = (
    "/ca.",
    "/static/",
    "/pki/ocsp",
    "/pki/pq-ocsp",
    "/pki/pq/",
    "/pki/crl/",
    "/pki/root_ca.crt",
    "/pki/intermediate_ca.crt",
)
PUBLIC_PORT80_PATHS = ("/health",)


def portal_audience(ip: str | None) -> bool:
    from ipaddress import ip_address, ip_network

    if not ip:
        return False
    try:
        addr = ip_address(ip)
    except ValueError:
        return False
    for start_key, end_key in (
        ("FLAT_ISOLATION_IP_START", "FLAT_ISOLATION_IP_END"),
        ("FLAT_ADMIN_IP_START", "FLAT_ADMIN_IP_END"),
    ):
        try:
            start = ip_address(str(_get_system_value(start_key, "")))
            end = ip_address(str(_get_system_value(end_key, "")))
        except ValueError:
            continue
        if addr.version == start.version and start <= addr <= end:
            return True
    router = str(_get_system_value("ROUTER_IP", ""))
    for key in ("ISOLATION_SUBNET", "GUEST_SUBNET", "ADMIN_SUBNET", "SETUP_AP_SUBNET"):
        try:
            net = ip_network(str(_get_system_value(key, "")), strict=False)
        except ValueError:
            continue
        try:
            if router and ip_address(router) in net:
                continue
        except ValueError:
            pass
        if addr.version == net.version and addr in net:
            return True
    return False


def _in_flat_range(addr: Any, start_key: str, end_key: str) -> bool:
    from ipaddress import ip_address

    try:
        start = ip_address(str(_get_system_value(start_key, "")))
        end = ip_address(str(_get_system_value(end_key, "")))
    except ValueError:
        return False
    return addr.version == start.version and start <= addr <= end


def _in_zone_subnet(addr: Any, key: str, router: str) -> bool:
    from ipaddress import ip_address, ip_network

    raw = str(_get_system_value(key, "")).strip()
    if not raw:
        return False
    try:
        net = ip_network(raw, strict=False)
    except ValueError:
        return False
    try:
        if router and ip_address(router) in net:
            return False
    except ValueError:
        pass
    return addr.version == net.version and addr in net


def _in_ipv6_zone(addr: IPv6Address, zone_id: str) -> bool:
    network = get_config().network
    if not (network.IPV6_ENABLED and network.IPV6_MODE == "routed-pd"):
        return _in_zone_subnet(addr, f"IPV6_{zone_id.upper()}_SUBNET", "")
    if addr.is_link_local:
        return False
    from ..network.ipv6_policy import zone_prefixes
    from ..network.zones import zone_manager

    zone = zone_manager.zones.get(zone_id)
    if zone is None:
        return False
    if zone.ipv6_shared:
        return str(addr) in zone.ipv6_hosts
    return any(addr in IPv6Network(prefix) for prefix in zone_prefixes(zone))


def download_refused_for(ip: str | None) -> bool:
    from ipaddress import ip_address

    if not ip:
        return True
    try:
        addr = ip_address(ip)
    except ValueError:
        return True
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    if isinstance(addr, IPv6Address):
        return _in_ipv6_zone(addr, "guest") or _in_ipv6_zone(addr, "isolation")
    for start_key, end_key in (
        ("FLAT_GUEST_IP_START", "FLAT_GUEST_IP_END"),
        ("FLAT_ISOLATION_IP_START", "FLAT_ISOLATION_IP_END"),
    ):
        if _in_flat_range(addr, start_key, end_key):
            return True
    router = str(_get_system_value("ROUTER_IP", ""))
    return any(
        _in_zone_subnet(addr, key, router)
        for key in (
            "GUEST_SUBNET",
            "ISOLATION_SUBNET",
            "SETUP_AP_SUBNET",
        )
    )


def isolation_source(ip: str | None) -> bool:
    from ipaddress import ip_address

    if not ip:
        return False
    try:
        addr = ip_address(ip)
    except ValueError:
        return False
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    if isinstance(addr, IPv6Address):
        return _in_ipv6_zone(addr, "isolation")
    if _in_flat_range(addr, "FLAT_ISOLATION_IP_START", "FLAT_ISOLATION_IP_END"):
        return True
    router = str(_get_system_value("ROUTER_IP", ""))
    return _in_zone_subnet(addr, "ISOLATION_SUBNET", router)


_ASSIGNMENT_CACHE: dict[str, tuple[float, bool]] = {}
_ASSIGNMENT_CACHE_MAX = 1024


def _assignment_cache_ttl() -> float:
    try:
        return max(
            0.0,
            float(_get_system_value("ISOLATION_ASSIGNMENT_CACHE_SECONDS", 5)),
        )
    except (TypeError, ValueError):
        return 5.0


def forget_isolation_verdicts() -> None:
    _ASSIGNMENT_CACHE.clear()


async def _lookup_isolation_assignment(ip: str) -> bool:
    from ..core.database import db

    lease = await db.get(f"dhcp_lease_by_ip:{ip}")
    mac = lease.get("mac_address") if isinstance(lease, dict) else None
    if not mac or not isinstance(mac, str):
        return False
    bare = mac.replace(":", "").replace("-", "")
    for key in {
        f"zone_assignment:{bare}_isolation",
        f"zone_assignment:{bare.lower()}_isolation",
        f"zone_assignment:{bare.upper()}_isolation",
    }:
        data = await db.get(key)
        if isinstance(data, dict) and data.get("is_active", True):
            return True
    return False


async def isolated_by_assignment(ip: str | None) -> bool:
    import time
    from ipaddress import ip_address

    if not ip:
        return False
    try:
        addr = ip_address(ip)
    except ValueError:
        return False
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    key = str(addr)
    now = time.monotonic()
    ttl = _assignment_cache_ttl()
    cached = _ASSIGNMENT_CACHE.get(key)
    if cached is not None and now - cached[0] < ttl:
        return cached[1]
    try:
        verdict = await _lookup_isolation_assignment(key)
    except Exception:  # noqa: BLE001
        return False
    if len(_ASSIGNMENT_CACHE) >= _ASSIGNMENT_CACHE_MAX:
        _ASSIGNMENT_CACHE.clear()
    _ASSIGNMENT_CACHE[key] = (now, verdict)
    return verdict


async def isolated_device_source(ip: str | None) -> bool:
    return isolation_source(ip) or await isolated_by_assignment(ip)


ISOLATION_REFUSED_PORT80_PREFIXES = (ONBOARDING_PREFIX + "/", "/ca.")


def port80_public(path: str) -> bool:
    return path in PUBLIC_PORT80_PATHS or path.startswith(PUBLIC_PORT80_PREFIXES)


def household_https_base() -> str:
    hostname = router_hostname()
    port = _get_system_value("BROWSER_API_PORT", "8445")
    return f"https://{hostname}:{port}"


def household_sign_in_url() -> str:
    return household_https_base() + "/auth/member-login"


def onboarding_https_url(path: str = "/") -> str:
    port = _get_system_value("BROWSER_API_PORT", "8445")
    if not path.startswith("/"):
        path = "/" + path
    return f"https://{onboarding_host()}:{port}{path}"


def onboarding_http_url(path: str = "/") -> str:
    if not path.startswith("/"):
        path = "/" + path
    return f"http://{onboarding_host()}{path}"


def rewrite_household_onboarding_scope(scope: dict[str, Any]) -> None:
    path = scope.get("path") or "/"
    if path in ("", "/") or path.startswith("/apps/"):
        new_path = ONBOARDING_PREFIX + (path if path not in ("", "/") else "/")
        scope["path"] = new_path
        scope["raw_path"] = new_path.encode("utf-8")


def rewrite_onboarding_scope(scope: dict[str, Any]) -> None:
    path = scope.get("path") or "/"
    if path.startswith(("/static/", "/ca.")) or path == ONBOARDING_PREFIX:
        return
    if path.startswith(ONBOARDING_PREFIX + "/"):
        return
    new_path = ONBOARDING_PREFIX + (path if path.startswith("/") else "/" + path)
    scope["path"] = new_path
    scope["raw_path"] = new_path.encode("utf-8")
