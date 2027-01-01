import asyncio

from ...network.switch.models import PortSpeed, PortState, PortStatus, SwitchStatus
from .connectivity_status import _LINK_STATES, _reply
from .dispatcher import ExecutionResult
from .inventory_index import normalized
from .status_sources import optional_read

_SPEED_MBPS = {
    PortSpeed.SPEED_10M: 10,
    PortSpeed.SPEED_100M: 100,
    PortSpeed.SPEED_1G: 1000,
    PortSpeed.SPEED_2_5G: 2500,
}


async def _saved_port(mac: str, port: int) -> dict:
    from ...network.switch.assignments import ports_of

    ports = await ports_of(mac, require_complete=True)
    assignment = ports.get(port) if ports is not None else None
    return {"assigned": assignment is not None, **(assignment or {})}


def _observed_port(
    status: SwitchStatus, port: PortStatus, en: bool
) -> tuple[list[str], dict]:
    link = {PortState.UP: True, PortState.DOWN: False}.get(port.state)
    observed: dict = {"carrier": link, "observed_at": status.last_sync}
    label = "Link from the switch" if en else "Łącze według przełącznika"
    line = f"{label} — {_LINK_STATES[link][en]}"
    speed = port.speed_mbps or _SPEED_MBPS.get(port.speed)
    if link and speed and speed > 0:
        observed["speed_mbps"] = speed
        line += f", {speed} Mb/s"
    lines = [f"{line}."]
    if port.enabled is not None:
        observed["enabled"] = port.enabled
        if not port.enabled:
            lines.append(
                "The port is disabled."
                if en
                else "Port jest wyłączony administracyjnie."
            )
    if port.vlan_id is not None and 1 <= port.vlan_id <= 4094:
        observed["pvid"] = port.vlan_id
        lines.append(f"PVID — {port.vlan_id}.")
    if status.vlan_error:
        lines.append(
            "VLAN membership is unavailable."
            if en
            else "Brak odczytu członkostwa VLAN."
        )
    else:
        memberships = [
            {"vlan_id": vlan.vlan_id, "tagged": member.tagged}
            for vlan in status.vlans
            for member in vlan.ports
            if member.port == port.port and 1 <= vlan.vlan_id <= 4094
        ]
        observed["vlan_memberships"] = memberships[:12]
        observed["vlan_membership_count"] = len(memberships)
        if memberships:
            tags = ("untagged", "tagged") if en else ("nietagowany", "tagowany")
            vlan_text = ", ".join(
                f"{item['vlan_id']} {tags[item['tagged']]}" for item in memberships[:12]
            )
            tail = f" ({len(memberships)})" if len(memberships) > 12 else ""
            lines.append(f"VLAN{tail} — {vlan_text}.")
    return lines, observed


async def managed_switch_port_snapshot(
    language: str, target: str | None, port: int | None
) -> ExecutionResult:
    from ...network.switch.orchestrator import switch_orchestrator

    en = language == "en"
    operation = "get_managed_switch_port"
    if port is None:
        message = (
            "Specify the switch port number."
            if en
            else "Podaj numer portu przełącznika."
        )
        return _reply(operation, message, {}, success=False)
    query = normalized(target or "")
    known = await switch_orchestrator.get_all_switches()
    matches = [
        switch
        for switch in known
        if switch.managed
        and (
            target is None
            or (
                query
                and query
                in {
                    normalized(switch.mac),
                    normalized(switch.ip),
                    normalized(switch.model),
                    normalized(f"{switch.manufacturer} {switch.model}"),
                }
            )
        )
    ]
    if len(matches) != 1:
        if matches:
            message = (
                "Several managed switches match. Specify the management IP or MAC address."
                if en
                else "Pasuje kilka przełączników. Podaj adres IP zarządzania lub adres MAC."
            )
        else:
            message = (
                "No known managed switch matches that request."
                if en
                else "Brak pasującego przełącznika wśród urządzeń zarządzanych przez router."
            )
        return _reply(operation, message, {}, success=False)
    switch = matches[0]
    saved, live = await asyncio.gather(
        optional_read(_saved_port(switch.mac, port), timeout=0.8),
        optional_read(switch_orchestrator.get_switch_status(switch.mac), timeout=2.5),
    )
    lines = [f"{switch.model or switch.ip} · port {port}."]
    details: dict = {"switch_mac": switch.mac, "switch_ip": switch.ip, "port": port}
    row = (
        next((row for row in live.port_status if row.port == port), None)
        if live is not None and live.connected
        else None
    )
    if row is not None and live is not None:
        live_lines, details["observation"] = _observed_port(live, row, en)
        lines.extend(live_lines)
    else:
        lines.append(
            "No live observation for this port."
            if en
            else "Brak bieżącego odczytu tego portu."
        )
    if saved is not None:
        details["saved"] = saved
    label = "Saved assignment" if en else "Zapisane przypisanie"
    if saved is None:
        value = "unavailable" if en else "brak odczytu"
    elif saved["assigned"]:
        value = f"VLAN {saved['vlan_id']}"
        if saved["zone_id"]:
            value += f", {saved['zone_id']}"
    else:
        value = "none" if en else "brak przypisania"
    lines.append(f"{label} — {value}.")
    return _reply(
        operation,
        " ".join(lines),
        details,
        success=row is not None or saved is not None,
    )
