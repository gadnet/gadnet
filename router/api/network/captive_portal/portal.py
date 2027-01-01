#!/usr/bin/env python3

import asyncio
import secrets
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from fastapi.responses import (
    HTMLResponse,
    RedirectResponse,
    Response,
)
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from api.infrastructure.errors.responses import media_response
from api.network.captive_portal.schemas import (
    CaptiveCleanupResponse,
    CaptivePinStatus,
    CaptivePinVerified,
    CaptiveSessionToken,
    CaptiveStatistics,
)

from ...auth.dependencies import require_admin
from ...core.admin_state import refuse_when_household_active
from ...core.config import _get_system_value, get_config
from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...core.exceptions import (
    HTTPBadRequestError,
    HTTPInternalError,
    HTTPNotFoundError,
)
from ...core.privacy_config import build_privacy_context
from ...i18n import _
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.validation.validation_utils import ValidationUtils
from ...infrastructure.validation.validators.unified import (
    validate_ip_address,
    validate_mac_address,
)
from ...startup.first_boot import is_first_boot
from ...version import BACKEND_VERSION
from ._vendor_probes import (
    client_held_in_isolation,
    client_setup_captive_released,
    register_vendor_probes,
)
from .detection import resolve_gateway_ip

logger = get_module_logger(__name__)

_portal_templates = Jinja2Templates(
    directory=str(Path(__file__).parent.parent.parent / "templates")
)
from api.i18n import register_asset_version as _register_asset_version
from api.i18n import register_jinja_globals as _register_jinja_globals

from ...network.utilities import get_client_ip
from ._inline_assets import PORTAL_COPY_JS, PORTAL_CSS

_audit_silent_logger = get_module_logger(__name__)

_register_jinja_globals(_portal_templates)
_register_asset_version(_portal_templates)


class DeviceStatus(str, Enum):

    PENDING = "pending"
    AUTHORIZED = "authorized"
    BLOCKED = "blocked"
    EXPIRED = "expired"


class PendingDevice(BaseModel):

    mac_address: str = Field(..., pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")
    ip_address: str
    hostname: str | None = None
    first_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    status: DeviceStatus = DeviceStatus.PENDING
    attempts: int = 0
    max_attempts: int = 5


class CaptivePortalManager:

    def __init__(self):
        self.portal_url = (
            get_config().network.CAPTIVE_PORTAL_URL
            if hasattr(get_config().network, "CAPTIVE_PORTAL_URL")
            else f"https://setup.{_get_system_value('GADNET_HOSTNAME', 'gadnet.local')}:{_get_system_value('GADNET_PORT', 8443, value_type=int)}/portal"
        )
        self.isolation_zone = "isolation"
        self.max_pending_devices = 100
        self.authorization_timeout = 300

        self._pending_row_ttl = self.authorization_timeout * 2 + 60

        self.template_path = (
            Path(__file__).parent.parent.parent / "templates" / "captive_portal.html"
        )

        logger.info("Captive Portal Manager initialized")

    async def register_new_device(
        self, mac_address: str, ip_address: str, hostname: str | None = None
    ) -> dict[str, Any]:
        try:
            validated_mac = validate_mac_address(mac_address)
            if not validated_mac:
                logger.error(f"Invalid MAC address: {mac_address}")
                return {"success": False, "error": "Invalid MAC address"}

            validated_ip = validate_ip_address(
                ip_address, allow_private=True, allow_cidr=False
            )
            if not validated_ip:
                logger.error(f"Invalid IP address: {ip_address}")
                return {"success": False, "error": "Invalid IP address"}

            logger.info(
                f"Registering new device: MAC={validated_mac}, IP={validated_ip}"
            )

            if hostname:
                hostname = ValidationUtils.sanitize_hostname(hostname)
                logger.debug(f"Sanitized hostname: {hostname}")

            existing_session = await db.get(
                DatabaseKeys.active_user_session_key(validated_mac)
            )
            if existing_session:
                logger.info(f"Device {validated_mac} already has active session")
                return {
                    "success": True,
                    "status": "already_authorized",
                    "message": _("Device already has active session"),
                }

            pending_key = f"captive_portal:pending:{validated_mac}"
            existing_pending = await db.get(pending_key)

            if existing_pending:
                device = PendingDevice(**existing_pending)
                device.last_seen = datetime.now(UTC)
                device.ip_address = validated_ip
                if hostname:
                    device.hostname = hostname

                await db.set(
                    pending_key, device.model_dump(), expire=self._pending_row_ttl
                )

                logger.debug(f"Updated existing pending device: {validated_mac}")
                return {
                    "success": True,
                    "status": "updated",
                    "message": _("Device already pending, updated timestamp"),
                }

            pending_count = await self._get_pending_devices_count()
            if pending_count >= self.max_pending_devices:
                logger.warning("Max pending devices limit reached")
                return {
                    "success": False,
                    "error": "Too many pending devices, try again later",
                }

            if not await self._register_pending_isolated_device(
                pending_key, validated_mac, validated_ip, hostname
            ):
                return {"success": False, "error": "Failed to apply firewall rules"}

            logger.info(
                f"Device {validated_mac} registered and placed in isolation zone"
            )

            return {
                "success": True,
                "status": "registered",
                "message": _("Device registered, awaiting authorization"),
                "portal_url": self.portal_url,
            }

        except Exception as e:
            logger.error(f"Error registering device: {e}", exc_info=True)
            return {
                "success": False,
                "error": "Registration failed due to an internal error",
            }

    async def _register_pending_isolated_device(
        self,
        pending_key: str,
        validated_mac: str,
        validated_ip: str,
        hostname: str | None,
    ) -> bool:
        from api.network.firewall import firewall_manager

        isolation_success = await firewall_manager.add_device_to_zone(
            mac_address=validated_mac,
            zone=self.isolation_zone,
            temporary=True,
            duration_hours=1,
        )

        if not isolation_success:
            logger.error(f"Failed to add device {validated_mac} to isolation zone")
            return False

        device = PendingDevice(
            mac_address=validated_mac,
            ip_address=validated_ip,
            hostname=hostname,
            status=DeviceStatus.PENDING,
        )

        await db.set(pending_key, device.model_dump(), expire=self._pending_row_ttl)

        await db.set(
            f"captive_portal:ip_index:{validated_ip}",
            validated_mac,
            expire=self._pending_row_ttl,
        )

        await self._increment_pending_count()
        return True

    async def check_device_status(self, mac_address: str) -> dict[str, Any]:
        try:
            validated_mac = validate_mac_address(mac_address)
            if not validated_mac:
                return {"status": DeviceStatus.BLOCKED, "error": "Invalid MAC address"}

            session_data = await db.get(
                DatabaseKeys.active_user_session_key(validated_mac)
            )
            if session_data:
                return {
                    "status": DeviceStatus.AUTHORIZED,
                    "zone": session_data.get("zone"),
                    "username": session_data.get("username"),
                    "expires_at": session_data.get("expires_at"),
                }

            pending_data = await db.get(f"captive_portal:pending:{validated_mac}")
            if pending_data:
                device = PendingDevice(**pending_data)
                return {
                    "status": device.status.value,
                    "attempts": device.attempts,
                    "first_seen": device.first_seen.isoformat(),  # pylint: disable=no-member
                    "last_seen": device.last_seen.isoformat(),  # pylint: disable=no-member
                }

            blocked_data = await db.get(f"captive_portal:blocked:{validated_mac}")
            if blocked_data:
                return {
                    "status": DeviceStatus.BLOCKED,
                    "reason": blocked_data.get("reason"),
                    "blocked_at": blocked_data.get("blocked_at"),
                }

            return {"status": "unknown", "message": _("Device not found in system")}

        except Exception as e:
            logger.error(f"Error checking device status: {e}", exc_info=True)
            return {
                "status": "error",
                "error": "Internal error while checking device status",
            }

    async def handle_authentication_attempt(
        self, mac_address: str, success: bool, reason: str | None = None
    ) -> bool:
        try:
            validated_mac = validate_mac_address(mac_address)
            if not validated_mac:
                return False

            pending_key = f"captive_portal:pending:{validated_mac}"
            pending_data = await db.get(pending_key)

            if not pending_data:
                logger.warning(f"No pending device found for {validated_mac}")
                return False

            device = PendingDevice(**pending_data)

            if success:
                await db.delete(pending_key)
                await self._decrement_pending_count()

                logger.info(f"Device {validated_mac} authenticated successfully")
                return True

            device.attempts += 1
            device.last_seen = datetime.now(UTC)

            if device.attempts >= device.max_attempts:
                logger.warning(
                    f"Device {validated_mac} exceeded max attempts, blocking"
                )

                await db.set(
                    f"captive_portal:blocked:{validated_mac}",
                    {
                        "reason": f"Too many failed attempts: {reason}",
                        "blocked_at": datetime.now(UTC).isoformat(),
                        "attempts": device.attempts,
                    },
                    expire=3600,
                )

                await db.delete(pending_key)
                await self._decrement_pending_count()
                device.status = DeviceStatus.BLOCKED

                from api.network.firewall import firewall_manager

                await firewall_manager.remove_device_from_all_zones(validated_mac)

                return False

            await db.set(
                pending_key,
                device.model_dump(),
                expire=self._pending_row_ttl,
            )
            logger.info(
                f"Device {validated_mac} auth failed, attempts: {device.attempts}/{device.max_attempts}"
            )
            return True

        except Exception as e:
            logger.error(f"Error handling authentication attempt: {e}", exc_info=True)
            return False

    async def serve_portal_page(
        self,
        csp_nonce: str | None = None,
        request: Request | None = None,
        csrf_token: str = "",
    ) -> str:
        try:
            template = _portal_templates.get_template("captive_portal.html")

            first_boot = is_first_boot()
            hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
            app_config = get_config()
            port = app_config.network.GADNET_PORT
            config = {
                "domain": "GADNET",
                "setup_host": f"setup.{hostname}:{port}",
                "monitoring": app_config.monitoring,
                "security": app_config.security,
            }
            redirect_url = (
                f"http://setup.{hostname}/admin/"
                if first_boot
                else f"https://admin.{hostname}:{port}/admin/"
            )

            sandbox_flavour = None
            setup_ip_for_sandbox = ""
            sandbox_url = ""
            if request is not None:
                from .http_app import detect_captive_sandbox_flavour

                user_agent = request.headers.get("user-agent")
                sandbox_flavour = detect_captive_sandbox_flavour(user_agent, request)
                router_ip = str(app_config.network.ROUTER_IP)
                setup_ip_for_sandbox = (request.headers.get("host") or "").split(":")[
                    0
                ].strip() or router_ip
                sandbox_url = (
                    f"https://{setup_ip_for_sandbox}:" f"{port}/captive-portal"
                )
            is_sandbox = sandbox_flavour is not None

            html_content = template.render(
                request=request,
                csp_nonce=csp_nonce,
                config=config,
                redirect_url=redirect_url,
                csrf_token=csrf_token,
                api_base_path="/captive-portal",
                version=BACKEND_VERSION,
                is_sandbox=is_sandbox,
                sandbox_flavour=sandbox_flavour,
                sandbox_purpose="signin",
                sandbox_url=sandbox_url,
                sandbox_ssid=None,
                sandbox_on_ap=False,
                sandbox_wifi_url=None,
                portal_copy_js=PORTAL_COPY_JS,
                setup_ip=setup_ip_for_sandbox,
                privacy=build_privacy_context(),
            )

            if csp_nonce:
                logger.debug(f"CSP nonce used in template: {csp_nonce[:8]}...")

            return html_content

        except Exception as e:
            logger.error(f"Error serving portal page: {e}", exc_info=True)
            return self._get_fallback_portal_html(csp_nonce)

    def _get_fallback_portal_html(self, csp_nonce: str | None = None) -> str:
        import html as _html

        from ...i18n import get_current_language

        esc = _html.escape
        lang = esc(get_current_language())
        title = esc(_("WiFi Authorization"))
        lead = esc(_("To access the network, log in using X.509 certificate."))
        tpl_label = esc(_("Portal template:"))
        note_label = esc(_("NOTE:"))
        note = esc(_("Fallback template is being used. Contact the administrator."))
        return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title} - gadnet.pl</title>
    <style>
        body {{ font-family: Arial, sans-serif; background: #f0f0f0; text-align: center; padding: 50px; }}
        .container {{ max-width: 500px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        h1 {{ color: #333; }}
        .info {{ color: #666; margin: 20px 0; }}
        .button {{ background: #4CAF50; color: white; padding: 15px 30px; border: none; border-radius: 5px; cursor: pointer; font-size: 16px; }}
        .button:hover {{ background: #45a049; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>{title}</h1>
        <p class="info">{lead}</p>
        <p class="info">{tpl_label} <code>templates/captive_portal.html</code></p>
        <p class="info"><strong>{note_label}</strong> {note}</p>
    </div>
</body>
</html>"""

    async def _get_pending_devices_count(self) -> int:
        try:
            count = 0
            cursor = 0
            while True:
                cursor, keys = await db.scan(
                    cursor=cursor, match="captive_portal:pending:*", count=50
                )
                count += len(keys or [])
                if cursor == 0:
                    break
            return count
        except Exception as exc:
            logger.warning(f"Pending-device scan failed ({exc}); admitting")
            return 0

    async def _sync_pending_count(self) -> int:
        count = await self._get_pending_devices_count()
        try:
            await db.set("captive_portal:pending_count", count)
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )
        return count

    async def _increment_pending_count(self) -> None:
        try:
            await db.incr("captive_portal:pending_count")
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

    async def _decrement_pending_count(self) -> None:
        try:
            count = await db.incr("captive_portal:pending_count", amount=-1)
            if count is not None and count < 0:
                await db.set("captive_portal:pending_count", 0)
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

    async def cleanup_expired_devices(self) -> int:
        try:
            cleaned = 0
            pending_keys = []
            cursor = 0
            while True:
                cursor, keys = await db.scan(
                    cursor=cursor, match="captive_portal:pending:*", count=50
                )
                pending_keys.extend(keys)
                if cursor == 0:
                    break

            if not pending_keys:
                return 0

            for key in pending_keys:
                device_data = await db.get(key)
                if not device_data:
                    continue

                device = PendingDevice(**device_data)

                time_since_last_seen = (
                    datetime.now(UTC) - device.last_seen
                ).total_seconds()

                if time_since_last_seen > self.authorization_timeout:
                    logger.info(f"Cleaning up expired device: {device.mac_address}")

                    await db.delete(key)
                    await self._decrement_pending_count()
                    await db.delete(f"captive_portal:ip_index:{device.ip_address}")

                    from api.network.firewall import firewall_manager

                    await firewall_manager.remove_device_from_all_zones(
                        device.mac_address
                    )

                    cleaned += 1

            if cleaned > 0:
                logger.info(f"Cleaned up {cleaned} expired pending devices")

            await self._sync_pending_count()

            return cleaned

        except Exception as e:
            logger.error(f"Error cleaning up expired devices: {e}", exc_info=True)
            return 0

    async def get_statistics(self) -> dict[str, Any]:
        try:
            pending_count = await self._get_pending_devices_count()

            blocked_count = 0
            cursor = 0
            while True:
                cursor, keys = await db.scan(
                    cursor=cursor, match="captive_portal:blocked:*", count=50
                )
                blocked_count += len(keys)
                if cursor == 0:
                    break

            active_sessions = await db.smembers(DatabaseKeys.ACTIVE_SESSIONS_INDEX)
            authorized_count = len(active_sessions) if active_sessions else 0

            return {
                "pending_devices": pending_count,
                "blocked_devices": blocked_count,
                "authorized_devices": authorized_count,
                "max_pending_devices": self.max_pending_devices,
                "authorization_timeout": self.authorization_timeout,
                "portal_url": self.portal_url,
            }

        except Exception as e:
            logger.error(f"Error getting statistics: {e}", exc_info=True)
            return {}


captive_portal_manager = CaptivePortalManager()

captive_portal_router = APIRouter(prefix="/captive-portal", tags=["captive-portal"])


async def _serve_initial_setup_portal(request: Request) -> HTMLResponse:
    from ...infrastructure.middleware.csrf.utils import CSRFTokenManager
    from ...routes.pki import compute_root_ca_fingerprint
    from .pin_storage import _is_ip_validated

    client_ip = get_client_ip(request)
    user_agent = request.headers.get("user-agent")

    setup_id = ""
    try:
        from ..wireless.setup_ap import setup_ap_manager

        if setup_ap_manager.ap_info:
            setup_id = setup_ap_manager.ap_info.setup_id
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "Suppressed exception (F3.17 audit best-effort cleanup)",
            exc_info=_audit_exc,
        )

    csp_nonce = getattr(request.state, "csp_nonce", None)

    existing_token = request.cookies.get("__Host-csrf_token")
    if existing_token and len(existing_token) >= 32:
        csrf_token = existing_token
    else:
        csrf_token = await CSRFTokenManager.generate_token(
            client_ip=client_ip,
            user_agent=user_agent,
            portal_type="https",
        )

    ip_already_validated = _is_ip_validated(client_ip)

    ca_fingerprint = await asyncio.to_thread(
        compute_root_ca_fingerprint, Path("/etc/gadnet/ca/root_ca.crt")
    )

    setup_ip = _get_system_value("SETUP_AP_IP", "192.168.100.1")
    gadnet_hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
    setup_domain = f"setup.{gadnet_hostname}"
    setup_alt_domain = f"setup.{gadnet_hostname.split('.', 1)[0]}"
    https_port = _get_system_value("GADNET_PORT", 8443, value_type=int)

    portal_host = resolve_gateway_ip(request, setup_ip)

    template = _portal_templates.get_template("http_captive_portal.html")
    html_content = template.render(
        setup_id=setup_id,
        setup_ip=portal_host,
        setup_ap_ip=setup_ip,
        setup_domain=setup_domain,
        setup_alt_domain=setup_alt_domain,
        https_port=https_port,
        csp_nonce=csp_nonce,
        csrf_token=csrf_token,
        config={"domain": "GADNET"},
        version=BACKEND_VERSION,
        current_year=str(datetime.now(UTC).year),
        ip_already_validated=ip_already_validated,
        ca_fingerprint=ca_fingerprint,
        portal_css=PORTAL_CSS,
    )

    response = HTMLResponse(content=html_content)
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    if csrf_token:
        response.set_cookie(
            key="__Host-csrf_token",
            value=csrf_token,
            httponly=False,
            samesite="lax",
            secure=True,
            max_age=3600,
            path="/",
        )
    return response


@captive_portal_router.post(
    "/validate-pin-form",
    dependencies=[Depends(refuse_when_household_active)],
    status_code=302,
    summary="Validate PIN via HTML form on HTTPS (mirrors HTTP endpoint)",
    response_class=Response,
    responses={
        302: {"description": "Redirect to the captive portal."},
        400: media_response("Setup unavailable or PIN invalid.", text=("text/html",)),
    },
)
async def validate_pin_form_https(request: Request):
    from .pin_storage import _validate_pin_from_file

    try:
        form_data = await request.form()
        pin = str(form_data.get("pin", "")).strip().replace(" ", "")
        setup_id = str(form_data.get("setup_id", "")).strip()
        client_ip = get_client_ip(request)

        if not setup_id:
            try:
                from ..wireless.setup_ap import setup_ap_manager

                if setup_ap_manager.ap_info:
                    setup_id = setup_ap_manager.ap_info.setup_id
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

        if not setup_id:
            return HTMLResponse(
                "<html><body><p>Setup not active.</p></body></html>",
                status_code=400,
            )

        if not pin or not pin.isdigit() or len(pin) != 6:
            return HTMLResponse(
                "<html><body><p>Invalid PIN format.</p></body></html>",
                status_code=400,
            )

        success, message, retry_after, session_token = await _validate_pin_from_file(
            entered_pin=pin, setup_id=setup_id, client_ip=client_ip
        )

        gadnet_hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
        setup_domain = f"setup.{gadnet_hostname}"
        https_port = _get_system_value("GADNET_PORT", 8443, value_type=int)

        if success:
            redirect_url = (
                f"https://{setup_domain}:{https_port}"
                "/registration/certificate/setup?"
                + urlencode({"setup_id": setup_id, "token": session_token})
            )
            return RedirectResponse(url=redirect_url, status_code=302)

        logger.warning(
            f"PIN form validation failed on HTTPS from {client_ip}: {message}"
        )
        return RedirectResponse(
            url="/captive-portal/portal?error=pin_invalid", status_code=302
        )

    except Exception as e:
        logger.error(f"HTTPS PIN form validation error: {e}")
        return RedirectResponse(url="/captive-portal/portal", status_code=302)


@captive_portal_router.get(
    "/portal",
    response_class=HTMLResponse,
    status_code=200,
    summary="Serve captive portal HTML page",
)
async def serve_portal(request: Request):
    try:
        from ...core.admin_state import (
            ADMIN_CONFIGURED_KEY,
            admin_flag_configured,
            household_surface_active,
        )

        admin_configured = await db.get(ADMIN_CONFIGURED_KEY)
        if not admin_flag_configured(admin_configured) and not (
            household_surface_active()
        ):
            return await _serve_initial_setup_portal(request)
        if await client_held_in_isolation(request):
            from .pending_approval import render_pending_approval

            return await render_pending_approval(
                request, _portal_templates.env, get_client_ip(request)
            )
        csp_nonce = getattr(request.state, "csp_nonce", None)
        if not csp_nonce:
            csp_nonce = secrets.token_urlsafe(16)
            request.state.csp_nonce = csp_nonce

        try:
            from ...infrastructure.middleware.csrf.utils import CSRFTokenManager

            csrf_token = await CSRFTokenManager.generate_token(
                client_ip=get_client_ip(request),
                user_agent=request.headers.get("user-agent"),
                portal_type="https",
            )
        except Exception as e:
            logger.warning(f"Failed to generate CSRF token for portal: {e}")
            csrf_token = ""

        html_content = await captive_portal_manager.serve_portal_page(
            csp_nonce=csp_nonce, request=request, csrf_token=csrf_token
        )

        response = HTMLResponse(content=html_content)

        if csrf_token:
            response.set_cookie(
                key="__Host-csrf_token",
                value=csrf_token,
                max_age=3600,
                httponly=False,
                secure=True,
                samesite="lax",
                path="/",
            )

        csp_policy = (
            f"default-src 'self'; "
            f"script-src 'self' 'nonce-{csp_nonce}'; "
            f"style-src 'self' 'unsafe-inline'; "
            f"img-src 'self' data:; "
            f"connect-src 'self'; "
            f"font-src 'self'; "
            f"object-src 'none'; "
            f"base-uri 'self'; "
            f"form-action 'self'; "
            f"frame-ancestors 'none';"
        )
        response.headers["Content-Security-Policy"] = csp_policy
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"

        logger.debug(f"CSP nonce set for portal: {csp_nonce[:8]}...")

        return response

    except Exception as e:
        logger.error(f"Error serving portal: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Portal unavailable")) from e


@captive_portal_router.get(
    "/stats",
    status_code=200,
    summary="Get captive portal statistics",
    responses={200: {"model": CaptiveStatistics}},
)
async def get_portal_stats(
    current_user: dict = Depends(require_admin),
):
    stats = await captive_portal_manager.get_statistics()
    return stats


@captive_portal_router.post(
    "/cleanup",
    status_code=200,
    summary="Clean up expired pending devices",
    responses={200: {"model": CaptiveCleanupResponse}},
)
async def cleanup_expired(
    current_user: dict = Depends(require_admin),
):
    cleaned = await captive_portal_manager.cleanup_expired_devices()
    return {
        "success": True,
        "cleaned": cleaned,
        "message": _("Cleaned up %(cleaned)s expired devices") % {"cleaned": cleaned},
    }


captive_portal_root_router = APIRouter(tags=["captive-portal-root"])


def _is_setup_mode() -> bool:
    try:
        from ...core.admin_state import household_surface_active
        from ..wireless.setup_ap import setup_ap_manager

        if household_surface_active():
            return False
        return (
            setup_ap_manager.ap_info is not None
            and setup_ap_manager.ap_info.status.value == "running"
        )
    except Exception:
        return False


_SETUP_REDIRECT_HTML = (
    "<!DOCTYPE html><html><head>"
    '<meta http-equiv="refresh" content="0;url=/captive-portal/portal">'
    "</head><body><p>Redirecting to GADNET Setup...</p></body></html>"
)


@captive_portal_root_router.post(
    "/validate-pin",
    dependencies=[Depends(refuse_when_household_active)],
    status_code=200,
    summary="Validate setup PIN on HTTPS (mirrors HTTP endpoint at /validate-pin)",
    responses={200: {"model": CaptivePinVerified}},
)
async def validate_pin_https(request: Request):
    import json

    from ...infrastructure.middleware.body_size import decode_request_json
    from ...infrastructure.middleware.csrf.utils import CSRFTokenManager
    from .pin_storage import _validate_pin_from_file

    try:
        csrf_cookie = request.cookies.get("__Host-csrf_token")
        csrf_header = request.headers.get("X-CSRF-Token")

        if not csrf_cookie or not csrf_header:
            return Response(
                status_code=403,
                content='{"success": false, "message": "CSRF token required"}',
                media_type="application/json",
            )

        is_valid, error_msg = await CSRFTokenManager.validate_token(
            token=csrf_header,
            cookie_token=csrf_cookie,
            check_redis=True,
        )

        if not is_valid:
            return Response(
                status_code=403,
                content=f'{{"success": false, "message": "Invalid CSRF token: {error_msg}"}}',
                media_type="application/json",
            )

        from ..wireless.setup_ap import setup_ap_manager

        try:
            data = decode_request_json(await request.body())
            if not isinstance(data, dict):
                raise ValueError("PIN request must be a JSON object")
            if data.get("setup_id") is not None and not isinstance(
                data["setup_id"], str
            ):
                raise ValueError("Setup identifier must be a string")
        except (ValueError, RecursionError):
            return Response(
                status_code=400,
                content='{"success": false, "message": "Invalid PIN request"}',
                media_type="application/json",
            )
        pin = data.get("pin", "")
        setup_id = data.get("setup_id")

        if not setup_id and setup_ap_manager.ap_info:
            setup_id = setup_ap_manager.ap_info.setup_id

        if not setup_id:
            return Response(
                status_code=400,
                content='{"success": false, "message": "Setup not active"}',
                media_type="application/json",
            )

        if (
            not isinstance(pin, str)
            or not pin.isascii()
            or not pin.isdigit()
            or len(pin) != 6
        ):
            return Response(
                status_code=400,
                content='{"success": false, "message": "Invalid PIN format"}',
                media_type="application/json",
            )

        client_ip = get_client_ip(request)
        success, message, retry_after, session_token = await _validate_pin_from_file(
            entered_pin=pin, setup_id=setup_id, client_ip=client_ip
        )

        if success:
            gadnet_hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
            setup_domain = f"setup.{gadnet_hostname}"
            https_port = _get_system_value("GADNET_PORT", 8443, value_type=int)
            redirect_url = (
                f"https://{setup_domain}:{https_port}"
                "/registration/certificate/setup?"
                + urlencode({"setup_id": setup_id, "token": session_token})
            )

            response_data = {
                "success": True,
                "message": message,
                "redirect_url": redirect_url,
                "setup_id": setup_id,
                "session_token": session_token,
            }
            return Response(
                status_code=200,
                content=json.dumps(response_data),
                media_type="application/json",
            )

        status_code = 429 if retry_after else 400
        response_data = {"success": False, "message": message}
        if retry_after:
            response_data["retry_after"] = retry_after
        return Response(
            status_code=status_code,
            content=json.dumps(response_data),
            media_type="application/json",
        )

    except Exception as e:
        logger.error(f"HTTPS PIN validation error: {e}")
        return Response(
            status_code=500,
            content='{"success": false, "message": "Validation error"}',
            media_type="application/json",
        )


@captive_portal_root_router.get(
    "/pin-status",
    dependencies=[Depends(refuse_when_household_active)],
    status_code=200,
    summary="Get PIN status on HTTPS (mirrors HTTP endpoint)",
    responses={200: {"model": CaptivePinStatus}},
)
async def pin_status_https():
    from .pin_storage import PIN_FILE_PATH

    try:
        from ..wireless.setup_ap import setup_ap_manager

        setup_id = None
        if setup_ap_manager.ap_info:
            setup_id = setup_ap_manager.ap_info.setup_id

        if not setup_id:
            return {"active": False, "message": _("Setup not active")}

        if not PIN_FILE_PATH.exists():
            return {
                "active": True,
                "remaining_seconds": 0,
                "setup_id": setup_id,
                "message": _("PIN refreshing..."),
            }

        try:
            from datetime import UTC, datetime

            content = PIN_FILE_PATH.read_text().strip().split("\n")
            if len(content) >= 4:
                validity_seconds = int(content[2].strip())
                expires_at = datetime.fromisoformat(content[3].strip())
                remaining = (expires_at - datetime.now(UTC)).total_seconds()
                return {
                    "active": True,
                    "remaining_seconds": max(0, int(remaining)),
                    "validity_seconds": validity_seconds,
                    "setup_id": setup_id,
                }
        except Exception as e:
            logger.warning(f"Error reading PIN file: {e}")

        return {
            "active": True,
            "remaining_seconds": 0,
            "setup_id": setup_id,
            "message": _("PIN refreshing..."),
        }

    except Exception as e:
        logger.error(f"PIN status error: {e}")
        raise HTTPInternalError(detail=_("PIN status error")) from e


@captive_portal_root_router.get(
    "/get-session-token",
    dependencies=[Depends(refuse_when_household_active)],
    status_code=200,
    summary="Get session token for validated IP on HTTPS (mirrors HTTP endpoint)",
    responses={200: {"model": CaptiveSessionToken}},
)
async def get_session_token_https(request: Request):
    import json

    from .pin_storage import _get_validated_ip_session

    try:
        client_ip = get_client_ip(request)
        if not client_ip:
            raise HTTPBadRequestError(detail=_("Cannot determine client IP"))

        session_data = _get_validated_ip_session(client_ip)
        if not session_data:
            raise HTTPNotFoundError(detail=_("No valid session for this IP"))

        return Response(
            status_code=200,
            content=json.dumps(
                {
                    "success": True,
                    "setup_id": session_data["setup_id"],
                    "session_token": session_data["session_token"],
                }
            ),
            media_type="application/json",
        )

    except (HTTPBadRequestError, HTTPNotFoundError):
        raise
    except Exception as e:
        logger.error(f"Error getting session token: {e}")
        raise HTTPInternalError(detail=_("Error retrieving session")) from e


_GADNET_HOSTNAME = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
_HTTPS_PORT = _get_system_value("GADNET_PORT", 8443, value_type=int)

register_vendor_probes(
    captive_portal_root_router,
    mode="https",
    setup_active_callable=_is_setup_mode,
    client_captive_callable=client_held_in_isolation,
    client_setup_released_callable=client_setup_captive_released,
    rfc8908_user_portal_url=(
        f"https://setup.{_GADNET_HOSTNAME}:{_HTTPS_PORT}/captive-portal/portal"
    ),
    rfc8908_waiting_portal_url=(
        f"https://{_GADNET_HOSTNAME}:{_HTTPS_PORT}/captive-portal/portal"
    ),
    can_extend_session=_get_system_value(
        "CAPTIVE_PORTAL_CAN_EXTEND_SESSION", False, value_type=bool
    ),
)


@captive_portal_root_router.get(
    "/redirect",
    response_class=HTMLResponse,
    status_code=200,
    summary="Generic redirect endpoint for captive portal",
)
async def captive_portal_redirect():
    return HTMLResponse(
        '<html><head><meta http-equiv="refresh" content="0;url=/captive-portal/portal"></head>'
        "<body>Redirecting to portal...</body></html>"
    )
