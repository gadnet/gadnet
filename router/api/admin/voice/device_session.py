from datetime import UTC, datetime

from ...auth.models import ActiveUserSession
from ...core import config
from ...core.database import get_db
from ...core.database_keys import DatabaseKeys
from .status_sources import optional_read

_LABELS = {
    "absent": (
        "Brak zapisanej sesji portalu.",
        "The router has no portal session record.",
    ),
    "inactive": (
        "Zapisana sesja portalu jest nieaktywna.",
        "The recorded portal session is inactive.",
    ),
    "expired": (
        "Zapisana sesja portalu wygasła.",
        "The recorded portal session has expired.",
    ),
    "active": (
        "Router ma aktywny wpis sesji portalu.",
        "The router has an active portal session record.",
    ),
}


async def _read_portal_session(mac: str) -> tuple[str, datetime | None] | None:
    database = get_db()
    read = (
        database.mget_confirmed_records
        if config.IS_DEVELOPMENT or config.IS_WINDOWS
        else database.mget_primary
    )
    key = DatabaseKeys.active_user_session_key(mac)
    (row,) = await read([key])
    if row is None:
        return "absent", None
    if (
        not isinstance(row, dict)
        or type(row.get("is_active")) is not bool
        or "expires_at" not in row
    ):
        return None
    session = ActiveUserSession.model_validate(row)
    if DatabaseKeys.active_user_session_key(session.device_mac) != key:
        return None
    expiry = session.expires_at
    if expiry is not None and expiry.utcoffset() is None:
        return None
    if not session.is_active:
        return "inactive", expiry
    return ("expired" if session.is_expired else "active"), expiry


async def describe_device_session(name: str, mac: str, language: str) -> dict:
    en = language == "en"
    result = await optional_read(_read_portal_session(mac))
    if result is None:
        message = (
            "Portal session status is unavailable."
            if en
            else "Stan sesji portalu jest niedostępny."
        )
        return {"success": False, "message": f"{name}. {message}"}
    state, expiry = result
    message = _LABELS[state][en]
    details = {"basis": "portal_session_record", "state": state}
    if expiry is not None:
        utc = expiry.astimezone(UTC)
        details["expires_at"] = utc.isoformat()
        stamp = utc.strftime("%Y-%m-%d, %H:%M UTC")
        message += (
            f" Recorded expiry — {stamp}."
            if en
            else f" Zapisany termin wygaśnięcia — {stamp}."
        )
    return {"success": True, "message": f"{name}. {message}", "data": details}
