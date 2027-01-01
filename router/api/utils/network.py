from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network


async def is_ip_in_any_zone(ip: IPv4Address):
    from ..core.config import _get_system_value
    from ..network.zones import zone_manager

    router_ip = _get_system_value("ROUTER_IP", "192.168.1.1")
    setup_ap_ip = _get_system_value("SETUP_AP_IP", "192.168.100.1")

    if str(ip) in {router_ip, setup_ap_ip}:
        return None

    try:
        zones = await zone_manager.list_zones()
    except Exception:
        return None

    for zone in zones:
        if not zone.subnet:
            continue
        try:
            network = IPv4Network(zone.subnet, strict=False)
        except (ValueError, TypeError):
            continue
        if ip in network:
            return zone
    return None


__all__ = ["is_ip_in_any_zone"]
