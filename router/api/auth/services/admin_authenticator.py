from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger

AUTHENTICATOR_KINDS: tuple[str, ...] = ("passkey", "certificate")


async def admin_authenticator_kind(db: Any, user_data: dict[str, Any]) -> str | None:
    if "admin" not in (user_data.get("roles") or []):
        if "roles" not in user_data:
            get_module_logger(__name__).warning(
                "admin_authenticator_kind: row %r has no roles key; not an admin",
                user_data.get("username"),
            )
        return None

    user_uuid = user_data.get("uuid")
    username = user_data.get("username")

    creds = None
    if user_uuid:
        creds = await db.get(f"user_webauthn_creds:{user_uuid}")
    if not creds and username:
        creds = await db.get(f"user_webauthn_creds:{username}")
    if creds:
        return "passkey"

    cert_serial = user_data.get("certificate_serial")
    if cert_serial and await db.get(f"cert_pin:{cert_serial}"):
        return "certificate"

    return None
