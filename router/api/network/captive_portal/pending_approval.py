from __future__ import annotations

from typing import TYPE_CHECKING, Any

from fastapi.responses import HTMLResponse

if TYPE_CHECKING:
    from fastapi import Request

from ...infrastructure.logging.logger_factory import get_module_logger
from ._inline_assets import PORTAL_CSS

logger = get_module_logger(__name__)

SETUP_ONLY_PORT80_PATHS = (
    "/validate-pin",
    "/pin-status",
    "/captive-portal/validate-pin-form",
    "/captive-portal/release-for-browser",
    "/get-session-token",
    "/qr-codes",
    "/registration/certificate/setup",
)


async def held_by_protection(client_ip: str) -> bool:
    try:
        from ...core.database import db
        from ...detection.enforcement_gate import IPS_ISOLATION_PREFIX
        from ..infrastructure.lease_lookup import resolve_mac_from_ip

        mac = await resolve_mac_from_ip(client_ip)
        if not mac:
            return False
        return bool(await db.get(f"{IPS_ISOLATION_PREFIX}{mac.lower()}"))
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"pending-approval: IPS state lookup failed: {exc!r}")
        return False


async def render_pending_approval(
    request: Request, jinja_env: Any, client_ip: str
) -> HTMLResponse:
    from ...auth.services.admin_wifi_device import recognize_url

    template = jinja_env.get_template("device_pending_approval.html")
    html_content = template.render(
        client_ip=client_ip,
        held_by_protection=await held_by_protection(client_ip),
        admin_device_recognize_url=recognize_url(),
        portal_css=PORTAL_CSS,
        config={"domain": "GADNET"},
    )
    return HTMLResponse(
        content=html_content,
        headers={"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"},
    )
