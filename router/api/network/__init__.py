#!/usr/bin/env python3

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .firewall import (
        FirewallAction,
        FirewallChain,
        FirewallManager,
        FirewallRule,
        ZoneConfig,
        firewall_manager,
    )
    from .monitor import (
        NetworkInterface,
        NetworkMonitor,
        NetworkStats,
        RouterStatus,
        SystemStats,
        network_monitor,
    )

    from .utilities import (
        get_all_arp_entries,
        get_client_ip,
        get_mac_from_ip,
        get_mac_vendor,
        refresh_arp_entry,
    )
    from .wireless import setup_ap
    from .wireless.setup_ap import (
        APStatus,
        SetupAPInfo,
        SetupAPManager,
        setup_ap_manager,
    )
    from .zones import (
        DeviceZoneAssignment,
        NetworkZone,
        ZoneManager,
        ZoneStatus,
        ZoneType,
        zone_manager,
    )

_EXPORTS = {
    "FirewallAction": ".firewall",
    "FirewallChain": ".firewall",
    "FirewallManager": ".firewall",
    "FirewallRule": ".firewall",
    "ZoneConfig": ".firewall",
    "firewall_manager": ".firewall",
    "NetworkInterface": ".monitor",
    "NetworkMonitor": ".monitor",
    "NetworkStats": ".monitor",
    "RouterStatus": ".monitor",
    "SystemStats": ".monitor",
    "network_monitor": ".monitor",
    "get_all_arp_entries": ".utilities",
    "get_client_ip": ".utilities",
    "get_mac_from_ip": ".utilities",
    "get_mac_vendor": ".utilities",
    "refresh_arp_entry": ".utilities",
    "setup_ap": ".wireless",
    "APStatus": ".wireless.setup_ap",
    "SetupAPInfo": ".wireless.setup_ap",
    "SetupAPManager": ".wireless.setup_ap",
    "setup_ap_manager": ".wireless.setup_ap",
    "DeviceZoneAssignment": ".zones",
    "NetworkZone": ".zones",
    "ZoneManager": ".zones",
    "ZoneStatus": ".zones",
    "ZoneType": ".zones",
    "zone_manager": ".zones",
}


def __getattr__(name: str) -> Any:
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError(name)
    value = getattr(import_module(module, __name__), name)
    globals()[name] = value
    return value


__all__ = [
    "NetworkMonitor",
    "NetworkInterface",
    "SystemStats",
    "NetworkStats",
    "RouterStatus",
    "network_monitor",
    "FirewallManager",
    "FirewallRule",
    "FirewallAction",
    "FirewallChain",
    "ZoneConfig",
    "firewall_manager",
    "ZoneManager",
    "NetworkZone",
    "DeviceZoneAssignment",
    "ZoneType",
    "ZoneStatus",
    "zone_manager",
    "SetupAPManager",
    "SetupAPInfo",
    "APStatus",
    "setup_ap_manager",
    "get_client_ip",
    "get_mac_from_ip",
    "get_mac_vendor",
    "refresh_arp_entry",
    "get_all_arp_entries",
]
