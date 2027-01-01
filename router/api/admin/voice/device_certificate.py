import asyncio
import re
from datetime import UTC, datetime

from ...core import config
from ...core.database import get_db
from ...core.database_keys import DatabaseKeys
from ...core.db_utils.constants import mac_cert_binding_key
from .status_sources import optional_read

_DECIMAL_SERIAL = re.compile(r"[1-9][0-9]{0,47}")
_LABELS = {
    "unbound": (
        "Brak wpisu powiązania certyfikatu klienta dla tego urządzenia.",
        "The router has no client certificate binding for this device.",
    ),
    "webauthn": (
        "W rejestrze powiązań urządzenie ma identyfikator WebAuthn.",
        "The device binding uses a WebAuthn identifier.",
    ),
    "revoked": (
        "Rejestr wskazuje, że certyfikat klienta został unieważniony.",
        "The registry marks the client certificate as revoked.",
    ),
    "expired": (
        "Zarejestrowany certyfikat klienta wygasł.",
        "The registered client certificate has expired.",
    ),
    "registered": (
        "Router ma wpis certyfikatu klienta.",
        "The router has a client certificate record.",
    ),
}


def _expiry(raw: object) -> datetime | None:
    if not isinstance(raw, str):
        return None
    value = datetime.fromisoformat(raw)
    return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)


async def _read_registered_certificate(mac: str) -> tuple[str, datetime | None] | None:
    from ...certificates.internal_ca import get_internal_ca_manager

    database = get_db()
    read = (
        database.mget_confirmed_records
        if config.IS_DEVELOPMENT or config.IS_WINDOWS
        else database.mget_primary
    )
    key = mac_cert_binding_key(DatabaseKeys.normalize_mac_for_key(mac))
    (binding,) = await read([key])
    if binding is None:
        return "unbound", None
    if not isinstance(binding, dict):
        return None
    raw = binding.get("certificate_serial")
    serial = str(raw) if type(raw) is int else raw
    if not isinstance(serial, str):
        return None
    if serial.startswith("webauthn:") and len(serial) > len("webauthn:"):
        return "webauthn", None
    if not _DECIMAL_SERIAL.fullmatch(serial):
        return None
    row, (current, revoked, crl_entry) = await asyncio.gather(
        get_internal_ca_manager().get_certificate_by_serial(int(serial), strict=True),
        read([key, f"cert_revoked:{serial}", f"crl_entry:{serial}"]),
    )
    if current != binding:
        return None
    if revoked or crl_entry:
        return "revoked", None
    if not isinstance(row, dict) or row.get("certificate_type") != "client":
        return None
    if binding.get("device_uuid") and row.get("device_uuid") not in {
        None,
        binding["device_uuid"],
    }:
        return None
    status = row.get("status")
    if status == "revoked":
        return "revoked", None
    expires = _expiry(row.get("expiry_date"))
    if status not in {"active", "expired"} or expires is None:
        return None
    expired = expires <= datetime.now(UTC)
    if status == "expired" and not expired:
        return None
    return ("expired" if expired else "registered"), expires


async def describe_device_certificate(name: str, mac: str, language: str) -> dict:
    en = language == "en"
    result = await optional_read(_read_registered_certificate(mac))
    if result is None:
        message = (
            "A current client certificate record is unavailable."
            if en
            else "Brak aktualnego odczytu certyfikatu klienta."
        )
        return {"success": False, "message": f"{name}. {message}"}
    state, expiry = result
    message = _LABELS[state][en]
    details = {"basis": "router_client_certificate_registry", "state": state}
    if expiry is not None:
        details["expires_at"] = expiry.isoformat()
        stamp = expiry.strftime("%Y-%m-%d, %H:%M UTC")
        message += f" Expiry — {stamp}." if en else f" Koniec ważności — {stamp}."
    return {"success": True, "message": f"{name}. {message}", "data": details}
