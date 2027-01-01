#!/usr/bin/env python3

from __future__ import annotations

import asyncio
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger
from .drivers.snmp_qbridge import SnmpQBridgeDriver
from .inventory import switch_inventory
from .orchestrator import (
    DRIVER_REGISTRY,
    SWITCH_REGISTERED_KEY,
    UplinkState,
    auto_sync_allowed,
    switch_orchestrator,
    switch_vlan_map,
    zone_vlan_map,
)

_logger = get_module_logger(__name__)

DRIVER_LABELS = {
    "tplink_easy_smart": "TP-Link Easy Smart (web)",
    SnmpQBridgeDriver.DRIVER_ID: "SNMPv3 (Q-BRIDGE-MIB)",
}


def _vlan_mode() -> bool:
    from ..ports import zones as zones_mod

    return zones_mod.vlan_mode()


async def _registered_macs() -> set[str]:
    from ...core.database import db

    try:
        data = await db.get(SWITCH_REGISTERED_KEY)
    except Exception as e:  # noqa: BLE001
        _logger.debug(f"Switch registry unreadable: {e}")
        return set()
    return {str(m).upper() for m in data} if isinstance(data, dict) else set()


async def router_port_of(
    ip: str | None, zone_vids: set[int], vlan_mode: bool
) -> dict[str, Any] | None:
    from ...core.config import resolve_vlan_base_interface
    from ..ports import service as port_service
    from ..ports import store
    from ..ports import zones as zones_mod

    if not ip:
        return None
    found = await port_service.admin_attachment(ip)
    if found is None:
        return None
    ports, roles, pins = await port_service.snapshot()
    port = next((p for p in ports if p.name == found.port), None)
    role = (
        port_service.effective_role(
            port,
            wan=roles.get("WAN_IFACE") or None,
            pins=pins,
            trunk=roles.get("TRUNK_INTERFACE") or None,
        )
        if port
        else None
    )
    trunks = zones_mod.parse_all(store.read_conf(zones_mod.TRUNK_KEY))
    carried: set[int] = set()
    if port is not None and port.mac in trunks:
        carried = set(trunks[port.mac].tagged.values())
    elif vlan_mode and found.port == await asyncio.to_thread(
        resolve_vlan_base_interface
    ):
        carried = set(zone_vids)

    if not vlan_mode:
        uplink = "flat"
    elif found.vid is not None:
        uplink = "tagged"
    elif not carried:
        uplink = "not_trunk"
    elif zone_vids - carried:
        uplink = "partial"
    else:
        uplink = "trunk"
    return {
        "name": found.port,
        "mac": port.mac if port else None,
        "role": role,
        "bridge": found.bridge,
        "vid": found.vid,
        "carried_vlans": sorted(carried),
        "missing_vlans": sorted(zone_vids - carried) if vlan_mode else [],
        "uplink": uplink,
    }


def _zone_rows(vlan_map: dict[str, dict]) -> list[dict[str, Any]]:
    return sorted(
        (
            {"id": zone_id, "name": z["name"], "vlan_id": z["vlan_id"]}
            for zone_id, z in vlan_map.items()
        ),
        key=lambda z: z["vlan_id"],
    )


async def overview() -> dict[str, Any]:
    vlan_mode = _vlan_mode()
    vlan_map = zone_vlan_map()
    zone_vids = {z["vlan_id"] for z in vlan_map.values()}
    registered = await _registered_macs()
    switches = await switch_orchestrator.get_all_switches()
    observations = await switch_inventory(switches)
    connected = switch_orchestrator.connected_macs()
    managed_macs = {switch.mac.upper() for switch in switches}

    rows: list[dict[str, Any]] = []
    for info in switches:
        mac = info.mac.upper()
        try:
            router_port = await router_port_of(info.ip, zone_vids, vlan_mode)
        except Exception as e:  # noqa: BLE001
            _logger.debug(f"Router port of switch {mac} unknown: {e}")
            router_port = None
        try:
            uplink = (await switch_orchestrator.resolve_uplink(mac)).as_dict()
        except Exception as e:  # noqa: BLE001
            _logger.debug(f"Uplink of switch {mac} unknown: {e}")
            uplink = UplinkState().as_dict()
        try:
            own_map = await switch_vlan_map(info.ip)
        except Exception as e:  # noqa: BLE001
            _logger.debug(f"VLAN map of switch {mac} unknown: {e}")
            own_map = vlan_map
        driver_cls = DRIVER_REGISTRY.get(info.driver_id)
        row = info.model_dump(mode="json")
        row.update(
            mac=mac,
            connected=mac in connected,
            added_by_address=mac in registered,
            driver_label=DRIVER_LABELS.get(info.driver_id, info.driver_id),
            uses_password=info.driver_id != SnmpQBridgeDriver.DRIVER_ID,
            router_port=router_port,
            uplink=uplink,
            uplink_port=uplink["effective"],
            zones=_zone_rows(own_map),
            save_required=bool(driver_cls and not driver_cls.SAVES_CONFIG),
        )
        rows.append(row)

    reconnecting = False
    if switches or not observations or any(item.ip for item in observations):
        reconnecting = switch_orchestrator.refresh_connections_in_background()
    return {
        "vlan_mode": vlan_mode,
        "auto_sync": auto_sync_allowed(),
        "reconnecting": reconnecting,
        "zones": _zone_rows(vlan_map),
        "switches": rows,
        "observed_switches": [
            item.model_dump() for item in observations if item.mac not in managed_macs
        ],
    }


__all__ = ["overview", "router_port_of"]
