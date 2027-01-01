import re
from collections import Counter
from datetime import UTC, datetime

from .dispatcher import ExecutionResult
from .status_sources import optional_read

_SUMMARY_LABELS = {
    "get_issued_certificate_inventory": (
        "Certyfikaty w rejestrze CA",
        "Certificates in the CA ledger",
    ),
    "get_local_certificate_inventory": (
        "Rekordy certyfikatów domen lokalnych",
        "Local-domain certificate records",
    ),
    "get_device_service_certificate_inventory": (
        "Certyfikaty usług urządzeń",
        "Device service certificates",
    ),
}
_STATES = {
    "active": ("aktywne według rejestru", "active in the records"),
    "expired": ("wygasłe", "expired"),
    "revoked": ("unieważnione", "revoked"),
    "needs_renew": ("do odnowienia", "marked for renewal"),
    "unknown": ("bez potwierdzonego stanu", "with unknown status"),
}


def _recorded_state(status: object, expiry: object, now: datetime) -> str:
    if status in ("expired", "revoked", "needs_renew"):
        return str(status)
    if status != "active":
        return "unknown"
    try:
        stamp = (
            expiry
            if isinstance(expiry, datetime)
            else datetime.fromisoformat(str(expiry))
        )
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=UTC)
    except ValueError:
        return "unknown"
    return "expired" if stamp < now else "active"


def _inventory_result(
    action: str,
    language: str,
    states: Counter[str] | None,
    *,
    enabled: bool | None = None,
) -> ExecutionResult:
    en = language == "en"
    details: dict = {}
    if states is None:
        message = (
            "The certificate inventory is unavailable."
            if en
            else "Odczyt rejestru certyfikatów jest niedostępny."
        )
    else:
        total = sum(states.values())
        counts = ", ".join(
            f"{label[en]} {states[state]}"
            for state, label in _STATES.items()
            if states[state]
        )
        message = f"{_SUMMARY_LABELS[action][en]}: {total}."
        if counts:
            message += f" {counts}."
        details = {"certificate_records": total, "status_counts": dict(states)}
        if enabled is not None:
            details["issuance_enabled"] = enabled
            if not enabled:
                message += (
                    " Issuing new device service certificates is disabled."
                    if en
                    else " Wydawanie nowych certyfikatów usług urządzeń jest wyłączone."
                )
    return ExecutionResult(
        action=action,
        success=states is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def issued_certificate_inventory_snapshot(language: str) -> ExecutionResult:
    from ...certificates.internal_ca import get_internal_ca_manager

    ledger = await optional_read(
        get_internal_ca_manager().list_certificates(strict=True), timeout=1.2
    )
    now = datetime.now(UTC)
    states = (
        Counter(
            _recorded_state(row.get("status"), row.get("expiry_date"), now)
            for row in ledger["certificates"].values()
        )
        if ledger is not None
        else None
    )
    return _inventory_result("get_issued_certificate_inventory", language, states)


async def issued_certificate_detail_snapshot(
    language: str, target: str | None
) -> ExecutionResult:
    from ...certificates.internal_ca import get_internal_ca_manager
    from ...core.database import get_db

    en = language == "en"
    operation = "get_issued_certificate_detail"

    def reply(message: str, **details: object) -> ExecutionResult:
        return ExecutionResult(
            action=operation,
            success=bool(details),
            message=message,
            speech_text=message,
            details=details,
        )

    if not target or not re.fullmatch(r"[0-9]{1,64}", target) or not int(target):
        return reply(
            "Specify a positive decimal certificate serial number."
            if en
            else "Podaj dodatni dziesiętny numer seryjny certyfikatu."
        )
    serial = int(target)

    async def lookup() -> tuple[dict | None]:
        record = await get_internal_ca_manager().get_certificate_by_serial(
            serial, strict=True
        )
        return (record,)

    lookup_result = await optional_read(lookup(), timeout=1.2)
    if lookup_result is None:
        return reply(
            "Certificate ledger data is unavailable."
            if en
            else "Dane z rejestru certyfikatów są niedostępne."
        )
    (row,) = lookup_result
    if row is None:
        return reply(
            f"Certificate {serial} was not found in the ledger."
            if en
            else f"Nie znaleziono certyfikatu {serial} w rejestrze."
        )
    now = datetime.now(UTC)
    expiry = row.get("expiry_date")
    state = _recorded_state(row.get("status"), expiry, now)
    try:
        expires = datetime.fromisoformat(str(expiry)).date().isoformat()
    except ValueError:
        expires = None
    labels = {
        "active": ("aktywny według rejestru", "active in the ledger"),
        "expired": ("wygasł", "expired"),
        "revoked": ("unieważniony", "revoked"),
        "needs_renew": ("do odnowienia", "marked for renewal"),
        "unknown": ("stan niepotwierdzony", "status unconfirmed"),
    }
    status = labels[state][en]
    message = (
        f"Certificate {serial} — {status}."
        if en
        else f"Certyfikat {serial} — {status}."
    )
    if expires:
        message += (
            f" Expiry date — {expires}." if en else f" Data ważności — {expires}."
        )

    async def cleanup_pending() -> bool:
        db = get_db()
        key = f"cert_revocation_pending:{serial}"
        (pending_record,) = await db.mget_primary([key])
        if pending_record is None and await db.absence_confirmed_primary(key):
            return False
        if not isinstance(pending_record, dict):
            raise ValueError("Unconfirmed certificate network cleanup record")
        return True

    pending = await optional_read(cleanup_pending(), timeout=0.6)
    if pending:
        message += (
            " Network access cleanup is pending."
            if en
            else " Trwa oczekiwanie na usunięcie dostępu sieciowego."
        )
    elif pending is None and state == "revoked":
        message += (
            " Network cleanup status is unavailable."
            if en
            else " Stan usuwania dostępu sieciowego jest niedostępny."
        )
    return reply(
        message,
        serial_number=str(serial),
        recorded_status=state,
        expiry_date=expires,
        network_cleanup_pending=pending,
    )


async def local_certificate_inventory_snapshot(language: str) -> ExecutionResult:
    from ...network.dns_filter.local_records import get_local_dns_manager

    records = await optional_read(
        get_local_dns_manager().list_records(primary_only=True), timeout=1.2
    )
    now = datetime.now(UTC)
    states = (
        Counter(_recorded_state(row.status, row.cert_expiry, now) for row in records)
        if records is not None
        else None
    )
    return _inventory_result("get_local_certificate_inventory", language, states)


async def device_service_certificate_inventory_snapshot(
    language: str,
) -> ExecutionResult:
    from ...certificates.device_service import (
        device_service_certs_enabled,
        get_device_service_cert_issuer,
    )

    records = await optional_read(
        get_device_service_cert_issuer().list_certs(strict=True), timeout=1.2
    )
    now = datetime.now(UTC)
    states = (
        Counter(
            _recorded_state(row.get("status"), row.get("expiry_date"), now)
            for row in records
        )
        if records is not None
        else None
    )
    return _inventory_result(
        "get_device_service_certificate_inventory",
        language,
        states,
        enabled=device_service_certs_enabled(),
    )


async def ca_backup_inventory_snapshot(language: str) -> ExecutionResult:
    from ...certificates.internal_ca import get_internal_ca_manager

    en = language == "en"
    backups = await optional_read(
        get_internal_ca_manager().list_ca_backups(strict=True), timeout=1.2
    )
    details: dict = {}
    if backups is None:
        message = (
            "The CA backup inventory is unavailable."
            if en
            else "Odczyt listy kopii zapasowych CA jest niedostępny."
        )
    else:
        details = {"directory_count": len(backups)}
        message = (
            f"CA backup directories found: {len(backups)}."
            if en
            else f"Liczba znalezionych katalogów kopii zapasowych CA: {len(backups)}."
        )
        for backup in backups:
            try:
                name = str(backup["timestamp"])
                stamp = datetime.strptime(name, "%Y%m%d_%H%M%S").replace(tzinfo=UTC)
            except ValueError:
                continue
            if stamp.strftime("%Y%m%d_%H%M%S") != name:
                continue
            timestamp = stamp.isoformat(timespec="seconds")
            details["latest_directory_at"] = timestamp
            message += (
                f" Latest dated directory — {timestamp}."
                if en
                else f" Najnowszy datowany katalog — {timestamp}."
            )
            break
    return ExecutionResult(
        action="get_ca_backup_inventory",
        success=backups is not None,
        message=message,
        speech_text=message,
        details=details,
    )
