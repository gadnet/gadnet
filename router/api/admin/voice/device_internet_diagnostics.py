import asyncio
from datetime import datetime

from ...core.config import get_config
from ...network.traffic_accounting.observed_reply import (
    RECENT_REPLY_SECONDS,
    recent_device_internet_reply,
)
from .device_access import device_internet_snapshot
from .device_network_state import (
    describe_device_block,
    describe_lease,
    dns_lease_evidence,
    forward_isolation_message,
)
from .dispatcher import _STATUS_MESSAGES, _internet_verdict
from .status_sources import optional_read

_BLOCK_STATES = {
    "recorded": ("Jest zapisana ręczna blokada.", "A manual block is recorded."),
    "expired": ("Wpis ręcznej blokady wygasł.", "The manual block record expired."),
    "absent": ("Brak wpisu ręcznej blokady.", "There is no manual block record."),
}


def _append_lease(lines: list[str], details: dict, result: dict, en: bool) -> None:
    data = result.get("data") or {}
    status = data.get("lease_status")
    if status == "present":
        ip = data["lease_ip"]
        details["lease"] = {"status": status, "ipv4": ip}
        lines.append(
            f"Current router DHCP lease for the device — {ip}."
            if en
            else f"Bieżąca dzierżawa DHCP urządzenia na routerze — {ip}."
        )
    elif status == "absent":
        details["lease"] = {"status": status}
        lines.append(
            "The router has no confirmed current IPv4 DHCP lease for this device."
            if en
            else "Router nie potwierdził bieżącej dzierżawy DHCP IPv4 tego urządzenia."
        )
    else:
        lines.append(
            "The router's DHCP lease reading is unavailable."
            if en
            else "Odczyt dzierżawy DHCP z routera jest niedostępny."
        )


def _append_block(lines: list[str], details: dict, result: dict, en: bool) -> None:
    data = result.get("data") or {}
    if label := _BLOCK_STATES.get(data.get("block_record_status")):
        details["manual_block"] = data["block_record_status"]
        lines.append(label[en])
    else:
        lines.append(
            "The manual block record is unavailable."
            if en
            else "Odczyt ręcznej blokady jest niedostępny."
        )
    isolation = data.get("firewall_isolation")
    if isolation and any(
        isolation[family] != "unavailable" for family in ("ipv4", "ipv6")
    ):
        details["firewall_isolation"] = isolation
    lines.append(forward_isolation_message(isolation, en))


async def _observed_reply(mac: str, requester: str | None) -> datetime | None:
    if not requester:
        return None
    from ...infrastructure.logging.audit_logger import audit_logger
    from ..routes.traffic_destinations import _limit_traffic_destination_view

    settings = get_config().monitoring
    if settings.TRAFFIC_ACCT_MODE != "per-device":
        return None
    revision = settings.traffic_acct_mode_revision
    await _limit_traffic_destination_view(
        requester, settings.TRAFFIC_ACCT_VIEW_RATE_PER_MIN
    )
    if get_config().monitoring.traffic_acct_mode_revision != revision:
        return None
    recorded_at = await recent_device_internet_reply(mac)
    if recorded_at is not None:
        await optional_read(
            audit_logger.log_security_event(
                event_type="security.traffic_device_reply_viewed",
                username=requester,
                details={"device_mac": mac},
                severity="medium",
            ),
            timeout=0.3,
        )
    if get_config().monitoring.traffic_acct_mode_revision != revision:
        return None
    return recorded_at


async def device_internet_diagnostics_snapshot(
    name: str,
    mac: str,
    language: str,
    *,
    requester: str | None = None,
    requester_ip: str | None = None,
) -> dict:
    from ..pwa import get_panel_or_placeholder

    en = language == "en"
    if not mac:
        return {
            "success": False,
            "message": (
                f"The router could not identify {name} for this diagnosis."
                if en
                else f"Router nie zidentyfikował urządzenia {name} do tej diagnozy."
            ),
        }
    unconfirmed = {
        "success": False,
        "message": (
            "The router could not confirm the current device. Specify its name."
            if en
            else "Router nie potwierdził bieżącego urządzenia. Podaj jego nazwę."
        ),
    }
    requester_lease = None
    if requester_ip is not None:
        requester_lease = await optional_read(dns_lease_evidence(mac), timeout=1.5)
        if requester_lease is None or requester_lease.ip != requester_ip:
            return unconfirmed
    revision = get_config().monitoring.traffic_acct_mode_revision if requester else None
    lease, block, policy, probe, reply = await asyncio.gather(
        optional_read(describe_lease(name, mac, language), timeout=1.5),
        optional_read(describe_device_block(name, mac, language), timeout=1.5),
        optional_read(device_internet_snapshot(name, mac, language), timeout=1.5),
        optional_read(get_panel_or_placeholder("internet_connectivity"), timeout=0.8),
        optional_read(_observed_reply(mac, requester), timeout=0.8),
    )
    if requester_ip is not None and (
        await optional_read(dns_lease_evidence(mac), timeout=1.5) != requester_lease
    ):
        return unconfirmed
    details: dict = {}
    if policy and policy["success"]:
        details["policy"] = policy["data"]
        lines = [policy["message"]]
    else:
        lines = [
            (
                f"{name}. The direct Internet Access policy could not be verified."
                if en
                else f"{name}. Nie udało się potwierdzić polityki bezpośredniego dostępu do internetu."
            )
        ]
    _append_block(lines, details, block or {}, en)
    _append_lease(lines, details, lease or {}, en)
    settings = get_config().monitoring if requester else None
    if settings is not None and settings.TRAFFIC_ACCT_MODE == "per-device":
        if reply is not None and settings.traffic_acct_mode_revision == revision:
            stamp = reply.isoformat(timespec="seconds")
            details["device_internet_reply_recorded_at"] = stamp
            lines.append(
                f"Traffic accounting recorded internet reply bytes for this device at {stamp}."
                if en
                else f"Rozliczanie ruchu odnotowało dla urządzenia bajty odpowiedzi z internetu o {stamp}."
            )
        else:
            minutes = RECENT_REPLY_SECONDS // 60
            lines.append(
                f"Internet reply traffic for this device is unconfirmed in the last {minutes} minutes."
                if en
                else f"Brak potwierdzonego ruchu zwrotnego z internetu dla urządzenia z ostatnich {minutes} minut."
            )
    panel = probe if isinstance(probe, dict) else {}
    verdict = _internet_verdict(panel)
    if verdict != "unknown":
        details["router_probe"] = verdict
    subject = "Router's own connection" if en else "Połączenie samego routera"
    line = f"{subject}. {_STATUS_MESSAGES[verdict][en]}"
    if (
        verdict != "unknown"
        and type(age := panel.get("_age_seconds")) is int
        and age >= 0
    ):
        details["router_probe_age_seconds"] = age
        line += f" Measured {age} s ago." if en else f" Pomiar sprzed {age} s."
    lines.append(line)
    lines.append(
        "Connectivity from the device requires its own test."
        if en
        else "Połączenie z tego urządzenia wymaga osobnego testu."
    )
    return {"success": bool(details), "message": "\n".join(lines), "data": details}
