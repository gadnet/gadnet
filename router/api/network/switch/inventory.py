import asyncio
import re

from ..infrastructure.lease_lookup import lease_file_candidates, read_lease_file
from ..ports.bridge_fdb import learned_ports
from ..ports.service import bridge_name
from .discovery import on_management_network
from .models import NetworkSwitch, SwitchCapability, SwitchInfo
from .orchestrator import switch_orchestrator
from .passive import switch_observer, tplink_model, tplink_vlan_capable

_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")


async def switch_inventory(
    switches: list[SwitchInfo] | None = None,
) -> list[NetworkSwitch]:
    if switches is None:
        switches = await switch_orchestrator.get_all_switches()
    bridge = bridge_name()
    ports = await asyncio.to_thread(learned_ports, bridge) or {}
    connected = switch_orchestrator.connected_macs()
    result = {item.mac: item for item in switch_observer.sightings()}
    attachments = {item.mac.lower(): item.router_port for item in result.values()}
    attachments.update(ports)
    managed = {
        switch.mac.upper(): NetworkSwitch(
            mac=switch.mac.upper(),
            name=" ".join(filter(None, (switch.manufacturer, switch.model)))
            or switch.mac,
            ip=switch.ip,
            ports=switch.ports,
            router_port=attachments.get(switch.mac.lower()),
            connected=switch.mac.upper() in connected,
            vlan_capable=SwitchCapability.VLAN_802_1Q in switch.capabilities or None,
        )
        for switch in switches
    }
    result.update(managed)
    if not ports:
        return list(result.values())

    leases = await asyncio.gather(
        *(read_lease_file(path, max_age=30) for path in lease_file_candidates())
    )
    for rows in leases:
        for lease in rows or ():
            mac = lease.mac.upper()
            router_port = ports.get(lease.mac)
            model = (lease.hostname or "").upper()
            if (
                mac in managed
                or not router_port
                or not _MAC.fullmatch(lease.mac)
                or (count := tplink_model(model)) is None
                or not on_management_network(lease.ip, bridge)
            ):
                continue
            result[mac] = NetworkSwitch(
                mac=mac,
                name=f"TP-Link {model}",
                ip=lease.ip,
                ports=count,
                router_port=router_port,
                vlan_capable=tplink_vlan_capable(),
            )
    return list(result.values())
