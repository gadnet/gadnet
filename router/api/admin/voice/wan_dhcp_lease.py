import asyncio
import json
from datetime import UTC, datetime, timedelta

from ...infrastructure.system import privileged
from ...network.ports.wan_config import read_config
from .dispatcher import ExecutionResult, _read_wan_ipv4_subnet
from .operations_status import _reply
from .status_sources import optional_read

_ACTION = "get_wan_dhcp_lease"
_INFINITE = 0xFFFFFFFF
_LABELS = {
    "unavailable": (
        "Brak wiarygodnego odczytu zapisanej dzierżawy WAN.",
        "The stored WAN lease could not be verified.",
    ),
    "no_saved_lease": (
        "Brak zapisanej dzierżawy DHCP dla aktywnego interfejsu WAN.",
        "No saved DHCP lease was found for the active WAN interface.",
    ),
    "no_wan": (
        "Router nie ma aktywnego interfejsu WAN.",
        "The router has no active WAN interface.",
    ),
    "address_mismatch": (
        "Adres z zapisanej dzierżawy nie jest przypisany do aktywnego interfejsu WAN.",
        "The address in the saved lease is not assigned to the active WAN interface.",
    ),
}


async def _saved_lease() -> dict:
    raw = await privileged._run_async("wan_dhcp_lease", [], None, 1.5)
    result = json.loads(raw)
    if not isinstance(result, dict):
        raise ValueError("Invalid saved lease result")
    return result


async def wan_dhcp_lease_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    mode = read_config().mode
    if mode != "dhcp":
        label = (
            "PPPoE" if mode == "pppoe" else ("static IPv4" if en else "statyczny IPv4")
        )
        message = (
            f"The saved WAN mode is {label}. DHCPv4 lease expiry does not apply to that mode."
            if en
            else f"Zapisany tryb WAN to {label}. Termin dzierżawy DHCPv4 nie dotyczy tego trybu."
        )
        return _reply(_ACTION, message, lease_status="not_applicable", saved_mode=mode)

    saved, live = await asyncio.gather(
        optional_read(_saved_lease(), timeout=1.6),
        optional_read(_read_wan_ipv4_subnet(), timeout=0.9),
    )
    status = "unavailable"
    interface, assignments = live or (None, [])
    if live is not None and interface is None:
        status = "no_wan"
    elif saved is not None and interface and saved.get("interface") == interface:
        if saved.get("status") == "no_saved_lease":
            status = "no_saved_lease"
        elif saved.get("status") == "recorded":
            if saved.get("address") in {row["local"] for row in assignments}:
                return _matched_lease(saved, interface, en)
            status = "address_mismatch"
    return _reply(
        _ACTION,
        _LABELS[status][en],
        success=status in {"no_saved_lease", "no_wan"},
        wan_interface=interface,
        lease_status=status,
        saved_mode=mode,
    )


def _matched_lease(saved: dict, interface: str, en: bool) -> ExecutionResult:
    duration = saved.get("duration_seconds")
    modified = saved.get("modified_at")
    if (
        type(duration) is not int
        or not 0 < duration <= _INFINITE
        or type(modified) not in (int, float)
    ):
        return _reply(
            _ACTION,
            _LABELS["unavailable"][en],
            success=False,
            lease_status="unavailable",
        )
    now = datetime.now(UTC)
    try:
        observed = datetime.fromtimestamp(modified, UTC)
        expiry = (
            None if duration == _INFINITE else observed + timedelta(seconds=duration)
        )
    except (OSError, ValueError, OverflowError):
        return _reply(
            _ACTION,
            _LABELS["unavailable"][en],
            success=False,
            lease_status="unavailable",
        )
    if observed > now:
        return _reply(
            _ACTION,
            _LABELS["unavailable"][en],
            success=False,
            lease_status="unavailable",
        )

    if expiry is None:
        message = (
            f"The saved DHCPv4 lease for the current address on {interface} has no expiry."
            if en
            else f"Zapisana dzierżawa DHCPv4 dla bieżącego adresu na {interface} nie ma terminu wygaśnięcia."
        )
        status = "unlimited"
    else:
        stamp = expiry.isoformat()
        message = (
            f"The saved DHCPv4 lease on {interface} lasts {duration} seconds. "
            f"Its estimated expiry is {stamp}."
            if en
            else f"Zapisana dzierżawa DHCPv4 na {interface} ma czas {duration} s. "
            f"Szacowany termin wygaśnięcia to {stamp}."
        )
        status = "expired_record" if expiry <= now else "finite"
        if status == "expired_record":
            message += (
                " That time has already passed." if en else " Ten termin już minął."
            )

    return _reply(
        _ACTION,
        message,
        wan_interface=interface,
        saved_mode="dhcp",
        lease_status=status,
        lease_saved_at=observed.isoformat(),
        estimated_expiry=expiry.isoformat() if expiry is not None else None,
        duration_seconds=duration if expiry is not None else None,
    )
