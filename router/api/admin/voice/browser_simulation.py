import re

from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...network.dns_filter.parsers import normalize_domain
from .device_network_state import dns_lease_evidence
from .status_sources import optional_read

_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.IGNORECASE | re.ASCII)
_VERDICTS = {
    "allowed": (
        "w sprawdzonych regułach strefy i DNS nie znaleziono blokady",
        "the checked zone and DNS policies did not block this site",
    ),
    "zone_policy": (
        "strefa blokuje dostęp do internetu",
        "the zone blocks internet access",
    ),
    "dns_filter": ("polityka DNS blokuje tę domenę", "DNS policy blocks this domain"),
    "zone_unavailable": (
        "nie udało się potwierdzić ustawień strefy",
        "the zone policy could not be verified",
    ),
    "dns_unavailable": (
        "nie udało się potwierdzić polityki DNS",
        "the DNS policy could not be verified",
    ),
    "device_unavailable": (
        "brak potwierdzonego urządzenia albo jego strefa uległa zmianie",
        "the device could not be confirmed or its zone changed",
    ),
    "unavailable": (
        "symulacja nie zwróciła wyniku",
        "the simulation did not return a result",
    ),
}


async def _device_record(mac: str) -> dict | None:
    rows = await optional_read(db.mget_primary([DatabaseKeys.device_info_key(mac)]))
    if not rows or len(rows) != 1 or not isinstance(row := rows[0], dict):
        return None
    record_mac = row.get("mac_address") or row.get("mac")
    if (
        not isinstance(record_mac, str)
        or record_mac.lower() != mac.lower()
        or not isinstance(row.get("zone"), str)
        or not row["zone"]
    ):
        return None
    return row


async def _check(mac: str, domain: str, requester_ip: str | None) -> str:
    from ..routes.vm_simulator import _simulator

    lease = None
    if requester_ip is not None:
        lease = await optional_read(dns_lease_evidence(mac))
        if lease is None or lease.ip != requester_ip:
            return "device_unavailable"
    record = await _device_record(mac)
    if record is None:
        return "device_unavailable"
    result = await _simulator.check_url(
        {**record, "mac_address": mac}, f"https://{domain}", require_evidence=True
    )
    confirmed = await _device_record(mac)
    if not confirmed or any(
        record.get(key) != confirmed.get(key) for key in ("zone", "device_uuid")
    ):
        return "device_unavailable"
    if (
        requester_ip is not None
        and await optional_read(dns_lease_evidence(mac)) != lease
    ):
        return "device_unavailable"
    return "allowed" if result.accessible else result.blocked_by or "dns_unavailable"


async def browser_simulation_snapshot(
    name: str,
    mac: str,
    target: str | None,
    language: str,
    *,
    requester_ip: str | None = None,
) -> dict:
    en = language == "en"
    domain = normalize_domain(target) if target and "*" not in target else None
    if domain is None:
        text = "Specify one domain name." if en else "Podaj jedną nazwę domeny."
        return {"success": False, "message": f"{name}. {text}"}
    verdict = (
        await optional_read(_check(mac, domain, requester_ip), timeout=2.8)
        if _MAC.fullmatch(mac)
        else "device_unavailable"
    )
    if verdict not in _VERDICTS:
        verdict = "unavailable"
    explanation = _VERDICTS[verdict][en]
    if requester_ip is not None and verdict == "device_unavailable":
        explanation = (
            "your device's current IPv4 DHCP assignment could not be confirmed. Specify the device name"
            if en
            else "nie udało się potwierdzić bieżącego przypisania IPv4 z DHCP. Podaj nazwę urządzenia"
        )
    message = (
        f"{name}. Browser simulation for {domain} — {explanation}. "
        "The result covers the zone and configured DNS lists. Actual traffic and Internet Access rules use separate checks."
        if en
        else f"{name}. Symulacja przeglądarki dla {domain} — {explanation}. "
        "Wynik obejmuje strefę i skonfigurowane listy DNS. Ruch i reguły dostępu do internetu sprawdza się osobno."
    )
    return {
        "success": verdict in {"allowed", "zone_policy", "dns_filter"},
        "message": message,
        "data": {
            "basis": "browser_policy_simulation",
            "domain": domain,
            "verdict": verdict,
        },
    }
