import asyncio
from typing import Any

from ...core.config import _WAN_INTERFACE_NAME_RE, read_interface_roles
from ...network.ports import inventory, link_settings
from .dispatcher import ExecutionResult
from .status_sources import optional_read, read_command_json_rows

_OPERATION = "get_wan_interface_mtu"


def _saved_port_settings(name: str, ifindex: int) -> dict[str, int | None]:
    port = inventory.read_port(name)
    if port.ifindex != ifindex or not port.mac:
        raise ValueError("WAN port identity changed")
    settings = link_settings.read_saved().get(port.mac)
    return {"mtu": settings.mtu if settings is not None else None}


def _positive_integer(value: Any) -> int | None:
    return value if type(value) is int and value > 0 else None


async def _observe_links() -> dict[str, Any]:
    roles = await asyncio.to_thread(read_interface_roles)
    physical = roles.get("WAN_IFACE")
    if (
        not physical
        and not roles.get("WAN_L3_IFACE")
        and roles.get("IFACE_DETECT_STATUS") == "ok"
    ):
        return {"state": "no_wan"}
    logical = roles.get("WAN_L3_IFACE") or physical
    if (
        not physical
        or not logical
        or not all(
            _WAN_INTERFACE_NAME_RE.fullmatch(name) and name not in {".", ".."}
            for name in (physical, logical)
        )
    ):
        raise ValueError("Invalid WAN roles")

    links = await read_command_json_rows(["ip", "-j", "link", "show"])
    selected = {
        row["ifname"]: row for row in links if row.get("ifname") in (physical, logical)
    }
    physical_link = selected.get(physical, {})
    logical_link = selected.get(logical, {})
    physical_mtu = _positive_integer(physical_link.get("mtu"))
    logical_mtu = _positive_integer(logical_link.get("mtu"))
    ifindex = _positive_integer(physical_link.get("ifindex"))
    saved = None
    if ifindex is not None:
        saved = await optional_read(
            asyncio.to_thread(_saved_port_settings, physical, ifindex),
            timeout=0.25,
        )
    if roles != await asyncio.to_thread(read_interface_roles):
        raise ValueError("WAN roles changed during observation")
    return {
        "state": (
            "observed"
            if physical_mtu or logical_mtu or saved is not None
            else "unavailable"
        ),
        "physical_interface": physical,
        "physical_mtu": physical_mtu,
        "logical_interface": logical,
        "logical_mtu": logical_mtu,
        "saved_port_mtu": saved["mtu"] if saved is not None else None,
        "saved_port_setting_checked": saved is not None,
    }


async def wan_interface_mtu_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    details = await optional_read(_observe_links(), timeout=0.9) or {
        "state": "unavailable"
    }
    state = details["state"]
    if state == "no_wan":
        message = "No WAN port is assigned." if en else "Brak przypisanego portu WAN."
    elif state == "unavailable":
        message = (
            "The WAN MTU is unavailable." if en else "Odczyt MTU WAN jest niedostępny."
        )
    else:
        unknown = "unavailable" if en else "brak odczytu"
        physical, logical, saved = (
            f"{details[key]} B" if details[key] is not None else unknown
            for key in ("physical_mtu", "logical_mtu", "saved_port_mtu")
        )
        if details["saved_port_setting_checked"] and details["saved_port_mtu"] is None:
            saved = "no explicit setting" if en else "brak jawnego ustawienia"
        physical_name, logical_name = (
            details["physical_interface"],
            details["logical_interface"],
        )
        message = (
            f"Physical WAN port MTU ({physical_name}) — {physical}. "
            f"Logical WAN interface MTU ({logical_name}) — {logical}. "
            f"Saved port MTU — {saved}."
            if en
            else f"MTU portu fizycznego WAN ({physical_name}) — {physical}. "
            f"MTU interfejsu logicznego WAN ({logical_name}) — {logical}. "
            f"Zapisane MTU portu — {saved}."
        )
    return ExecutionResult(
        action=_OPERATION,
        success=state != "unavailable",
        message=message,
        speech_text=message,
        details=details,
    )
