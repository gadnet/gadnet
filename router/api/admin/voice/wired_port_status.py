import asyncio

from ...core.config import read_interface_roles
from ...core.database import get_db
from ...network.ports import link_settings, service, store
from ...network.ports.inventory import Port
from .dispatcher import ExecutionResult
from .inventory_index import normalized
from .status_sources import optional_read

_OPERATION = "get_wired_port_status"
_STATE = {
    True: ("tak", "yes"),
    False: ("nie", "no"),
    None: ("brak odczytu", "unavailable"),
}
_DUPLEX = {"full": ("pełny", "full"), "half": ("półdupleks", "half")}
_MESSAGES = {
    "specify_port": ("Podaj nazwę portu przewodowego.", "Specify a wired port name."),
    "unavailable": (
        "Odczyt portu jest niedostępny.",
        "The port observation is unavailable.",
    ),
    "labels_unavailable": (
        "Odczyt etykiet portów jest niedostępny. Podaj nazwę systemową, np. eth1.",
        "Port labels are unavailable. Use an interface name, such as eth1.",
    ),
    "ambiguous": (
        "Etykieta pasuje do kilku portów. Podaj nazwę systemową interfejsu.",
        "That label matches multiple ports. Specify the interface name.",
    ),
    "not_found": (
        "W aktualnej inwentaryzacji nie ma takiego portu przewodowego.",
        "No matching wired port appears in the current inventory.",
    ),
}


async def _confirmed_labels() -> dict:
    (labels,) = await get_db().mget_confirmed_records([store.LABELS_KEY])
    if labels is None:
        return {}
    if not isinstance(labels, dict):
        raise ValueError("Invalid port label records")
    return labels


def _label_matches(ports: list[Port], labels: dict, target: str) -> list[Port]:
    needle = normalized(target)
    return [
        port
        for port in ports
        if needle
        and isinstance(row := labels.get(port.mac), dict)
        and isinstance(label := row.get("name"), str)
        and normalized(label) == needle
    ]


async def _observe_port(target: str) -> dict:
    ports, roles, pins = await service.snapshot()
    matches = [port for port in ports if port.name.casefold() == target.casefold()]
    if not matches and ports:
        labels = await optional_read(_confirmed_labels(), timeout=0.25)
        if labels is None:
            return {"state": "labels_unavailable"}
        matches = _label_matches(ports, labels, target)
    if not matches:
        return {"state": "not_found"}
    if len(matches) != 1:
        return {"state": "ambiguous"}

    port = matches[0]
    saved = await optional_read(
        asyncio.to_thread(link_settings.read_saved), timeout=0.25
    )
    if roles != await asyncio.to_thread(read_interface_roles):
        raise OSError("Port roles changed during observation")
    settings = saved.get(port.mac) if saved is not None else None
    mode = settings.link if settings is not None else "auto"
    saved_mtu = settings.mtu if settings is not None else None
    return {
        "state": "observed",
        "interface": port.name,
        "role": (
            service.effective_role(
                port,
                wan=roles.get("WAN_IFACE") or None,
                pins=pins,
                trunk=roles.get("TRUNK_INTERFACE") or None,
            )
            if roles
            else None
        ),
        "bridge": port.master,
        "admin_up": port.admin_up,
        "carrier": port.carrier,
        "speed_mbps": port.speed_mbps if port.carrier is True else None,
        "duplex": (
            port.duplex
            if port.carrier is True and port.duplex in {"full", "half"}
            else None
        ),
        "mtu": port.mtu if port.mtu is not None and port.mtu > 0 else None,
        "saved_link_mode": mode if saved is not None else None,
        "saved_mtu": saved_mtu,
    }


def _port_message(data: dict, en: bool) -> str:
    unknown = _STATE[None][en]
    admin = _STATE[data["admin_up"]][en]
    carrier = _STATE[data["carrier"]][en]
    role = data["role"] or unknown
    bridge = data["bridge"] or ("none" if en else "brak")
    speed = f"{data['speed_mbps']} Mb/s" if data["speed_mbps"] is not None else unknown
    duplex = _DUPLEX.get(data["duplex"], _STATE[None])[en]
    mtu = f"{data['mtu']} B" if data["mtu"] is not None else unknown
    saved_mtu = unknown
    mode = unknown
    if saved_mode := data["saved_link_mode"]:
        saved_mtu = (
            f"{data['saved_mtu']} B"
            if data["saved_mtu"] is not None
            else ("no explicit setting" if en else "brak jawnego ustawienia")
        )
        mode = _saved_mode_text(saved_mode, en)
    return (
        f"{data['interface']} — role {role}, bridge {bridge}. Enabled — {admin}. "
        f"Carrier — {carrier}. Link speed — {speed}. Duplex — {duplex}. MTU — {mtu}. "
        f"Saved link mode — {mode}. Saved MTU — {saved_mtu}."
        if en
        else f"{data['interface']} — rola {role}, most {bridge}. Włączony — {admin}. "
        f"Sygnał — {carrier}. Prędkość łącza — {speed}. Dupleks — {duplex}. MTU — {mtu}. "
        f"Zapisany tryb łącza — {mode}. Zapisane MTU — {saved_mtu}."
    )


def _saved_mode_text(mode: str, en: bool) -> str:
    speed, duplex, autoneg = link_settings.LINK_MODES[mode]
    if speed is None:
        return "automatic negotiation" if en else "automatyczna negocjacja"
    kind = (
        ("negocjacja ograniczona do", "autonegotiation limited to")
        if autoneg
        else ("wymuszony", "fixed")
    )
    direction = _DUPLEX.get(duplex or "", _STATE[None])[en]
    return f"{kind[en]} {speed} Mb/s, {direction}"


async def wired_port_status_snapshot(
    language: str, target: str | None
) -> ExecutionResult:
    en = language == "en"
    if target:
        details = await optional_read(_observe_port(target), timeout=0.9) or {
            "state": "unavailable"
        }
    else:
        details = {"state": "specify_port"}
    success = details["state"] == "observed"
    message = _port_message(details, en) if success else _MESSAGES[details["state"]][en]
    return ExecutionResult(
        action=_OPERATION,
        success=success,
        message=message,
        speech_text=message,
        details=details,
    )
