import re
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any, Literal

from ...infrastructure.logging.audit_entities import (
    ENTITY_DEVICE,
    ENTITY_USER,
    normalize_entity_id,
)
from ..routes._audit_query import audit_view_config
from ..routes._timeline_query import CATEGORIES, fetch_timeline
from .status_sources import optional_read

_EVENT_LIMIT = 3
_SCAN_CAP = 300
_SCAN_CHUNK = 48
_ZONE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
_DHCP_ISSUED = "dhcp_lease_issued"
_DHCP_HISTORY_FILTERS = {
    "dhcp_issued": (_DHCP_ISSUED,),
    "dhcp": (
        _DHCP_ISSUED,
        "dhcp_lease_released",
        "dhcp_lease_expired",
        "dhcp_lease_removed",
        "dhcp_lease_declined",
    ),
}
_EVENT_NAMES = {
    "auth_success": ("Udane logowanie", "Successful sign-in"),
    "auth_failure": ("Nieudane logowanie", "Failed sign-in"),
    "webauthn_authentication_success": (
        "Udane logowanie kluczem dostępu",
        "Successful passkey sign-in",
    ),
    "certificate_pin_success": (
        "Udane logowanie certyfikatem i PIN-em",
        "Successful certificate and PIN sign-in",
    ),
    "certificate_pin_failed": ("Odrzucono PIN certyfikatu", "Certificate PIN rejected"),
    "certificate_authentication_failed": (
        "Odrzucono certyfikat logowania",
        "Sign-in certificate rejected",
    ),
    "passkey_registered": ("Dodano klucz dostępu", "Passkey added"),
    "passkey_revoked": ("Cofnięto klucz dostępu", "Passkey revoked"),
    "session_created": ("Rozpoczęto sesję", "Session started"),
    "session_terminated": ("Zakończono sesję", "Session ended"),
    "user_enabled": ("Włączono konto", "Account enabled"),
    "user_disabled": ("Wyłączono konto", "Account disabled"),
    "user_updated": ("Zmieniono ustawienia konta", "Account settings changed"),
    "user_policy_roles_changed": (
        "Zmieniono role domownika",
        "Household roles changed",
    ),
    "zone_created": ("Utworzono strefę", "Zone created"),
    "zone_create": ("Utworzono strefę", "Zone created"),
    "zone_updated": ("Zmieniono ustawienia strefy", "Zone settings changed"),
    "zone_update": ("Zmieniono ustawienia strefy", "Zone settings changed"),
    "zone_delete": ("Usunięto strefę", "Zone deleted"),
    "zone_deleted": ("Usunięto strefę", "Zone deleted"),
    "device_authorized": ("Zatwierdzono urządzenie", "Device approved"),
    "device_zone_assigned": ("Zmieniono strefę", "Zone changed"),
    "admin_device_zone_assigned": ("Zmieniono strefę", "Zone changed"),
    "admin_device_zone_assigned_manual": ("Zmieniono strefę", "Zone changed"),
    "admin_device_zone_assigned_manual_denied": (
        "Odrzucono zmianę strefy",
        "Zone change refused",
    ),
    "device_move": ("Przeniesiono urządzenie", "Device moved"),
    "device_isolated": ("Odizolowano urządzenie", "Device isolated"),
    "device_auto_isolated": (
        "Automatycznie odizolowano urządzenie",
        "Device automatically isolated",
    ),
    "ips_device_released": ("Zakończono izolację IPS", "Released from IPS isolation"),
    "device_blocked": ("Zablokowano urządzenie", "Device blocked"),
    "device_block_failed": (
        "Nie udało się zablokować urządzenia",
        "Device block failed",
    ),
    "device_revoked": ("Cofnięto dostęp urządzenia", "Device access revoked"),
    "device_rename": ("Zmieniono nazwę urządzenia", "Device renamed"),
    "device_assign_owner": ("Zmieniono właściciela", "Owner changed"),
    "device_ownership_transferred": ("Zmieniono właściciela", "Owner changed"),
    "device_ownership_removed": ("Usunięto właściciela", "Owner removed"),
    "device_ip_changed": ("Zmieniono adres IP", "IP address changed"),
    "dhcp_lease_issued": ("Przydzielono adres IP", "IP address leased"),
    "dhcp_lease_released": ("Zwolniono adres IP", "IP address released"),
    "dhcp_lease_expired": ("Wygasła dzierżawa IP", "IP address lease expired"),
    "dhcp_lease_removed": ("Usunięto dzierżawę IP", "IP address lease removed"),
    "dhcp_lease_declined": ("Odrzucono adres z DHCP", "DHCP address declined"),
    "device_static_ip_set": ("Ustawiono stały adres IP", "Fixed IP address set"),
    "device_static_ip_cleared": ("Usunięto stały adres IP", "Fixed IP address removed"),
    "ip_spoof": ("Wykryto niezgodność adresu IP", "IP address mismatch detected"),
}
_CATEGORY_NAMES = {
    "sign_in": ("Zdarzenie logowania", "Sign-in event"),
    "address": ("Zdarzenie związane z adresem IP", "IP address event"),
    "security": ("Zdarzenie zabezpieczeń", "Security event"),
    "zone": ("Zdarzenie związane ze strefą", "Zone event"),
    "change": ("Zapisana zmiana", "Recorded change"),
}
_ACCOUNT_SIGN_IN_RESULTS = frozenset(
    {
        "auth_success",
        "auth_failure",
        "webauthn_authentication_success",
        "certificate_pin_success",
        "certificate_pin_failed",
        "certificate_authentication_failed",
    }
)


def _event_address(value: Any) -> str | None:
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def _project_event(
    row: dict[str, Any], kind: str, entity_id: str, language: str
) -> dict[str, Any]:
    en = language == "en"
    category = row["category"]
    event_type = row["event_type"]
    facts = row["facts"]
    related_sign_in = (
        kind == ENTITY_USER
        and event_type in _ACCOUNT_SIGN_IN_RESULTS
        and normalize_entity_id(ENTITY_USER, str(row.get("actor") or "")) != entity_id
    )
    labels = (
        (
            "Zdarzenie logowania powiązane z kontem",
            "Sign-in event related to the account",
        )
        if related_sign_in
        else _EVENT_NAMES.get(event_type) or _CATEGORY_NAMES[category]
    )
    projected = {
        "category": category,
        "label": labels[en],
        "timestamp": datetime.fromtimestamp(row["ts_ns"] / 1e9, UTC).isoformat(
            timespec="seconds"
        ),
    }
    if event_type in _EVENT_NAMES and not related_sign_in:
        projected["event_type"] = event_type
    if category == "address" and kind == ENTITY_DEVICE:
        for field in ("previous_ip", "ip", "static_ip"):
            if address := _event_address(facts.get(field)):
                projected[field] = address
    if category == "zone" and kind != ENTITY_USER:
        zone = facts.get("zone_id")
        if isinstance(zone, str) and _ZONE_ID.fullmatch(zone):
            projected["zone"] = zone
    return projected


def _describe_event(event: dict[str, Any], language: str) -> str:
    en = language == "en"
    stamp = event["timestamp"].removesuffix("+00:00").replace("T", " ")
    parts = [f"{event['label']} ({stamp} UTC)"]
    if previous := event.get("previous_ip"):
        parts.append(f"previous IP {previous}" if en else f"poprzedni IP {previous}")
    if address := event.get("ip") or event.get("static_ip"):
        parts.append(f"IP {address}")
    if zone := event.get("zone"):
        parts.append(f"zone {zone}" if en else f"strefa {zone}")
    return ", ".join(parts) + "."


async def entity_history_snapshot(
    kind: Literal["device", "user", "zone"],
    name: str,
    identifier: str,
    category: str | None,
    language: str,
) -> dict:
    en = language == "en"
    entity_id = normalize_entity_id(kind, identifier)
    event_types = (
        _DHCP_HISTORY_FILTERS.get(category or "", ()) if kind == "device" else ()
    )
    if not entity_id or (
        category is not None and category not in CATEGORIES and not event_types
    ):
        message = (
            "The selected subject or history filter could not be confirmed."
            if en
            else "Nie udało się potwierdzić wybranego obiektu lub filtra historii."
        )
        return {"success": False, "message": f"{name}. {message}", "data": {}}
    _, scan_cap, chunk = audit_view_config()
    page = await optional_read(
        fetch_timeline(
            kind=kind,
            entity_id=entity_id,
            before=None,
            limit=_EVENT_LIMIT + 1,
            categories=(category,) if category and not event_types else (),
            event_types=event_types,
            scan_cap=min(scan_cap, _SCAN_CAP),
            chunk=min(chunk, scan_cap, _SCAN_CHUNK),
            primary_only=True,
        ),
        timeout=1.5,
    )
    if page is None:
        message = (
            "Audit history is unavailable."
            if en
            else "Historia audytu jest niedostępna."
        )
        return {"success": False, "message": f"{name}. {message}", "data": {}}
    events = [
        _project_event(row, kind, entity_id, language)
        for row in page.entries[:_EVENT_LIMIT]
    ]
    if events:
        message = " ".join(_describe_event(event, language) for event in events)
    elif page.scan_limited:
        message = (
            "No matching event was found within the read limit."
            if en
            else "Nie znaleziono pasującego zdarzenia w zakresie odczytu."
        )
    else:
        message = (
            "No matching event was found in the retained history."
            if en
            else "W zachowanej historii nie znaleziono pasującego zdarzenia."
        )
    if events and page.scan_limited:
        message += (
            " The scan was limited."
            if en
            else " Odczyt objął ograniczoną liczbę wpisów."
        )
    if event_types:
        message += (
            " This is the DHCP server's audit history. Check the current lease separately."
            if en
            else " To zapisy audytu serwera DHCP. Aktualną dzierżawę sprawdzisz osobno."
        )
    return {
        "success": True,
        "message": f"{name}. {message}",
        "data": {
            "events": events,
            "scan_limited": page.scan_limited,
            "category": category,
            "kind": kind,
        },
    }
