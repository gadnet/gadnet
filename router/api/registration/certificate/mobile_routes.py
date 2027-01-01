#!/usr/bin/env python3

import asyncio
import base64
import io
import secrets
import uuid
from datetime import UTC, datetime
from importlib import import_module
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from api.i18n import _

from ...auth.services import admin_user_factory
from ...core.config import _get_system_value, get_config
from ...core.database import db
from ...infrastructure.error_handling.error_responses import APIResponseHelper
from ...infrastructure.errors import PUBLIC_RESPONSES
from ...infrastructure.logging.logger_factory import get_module_logger
from ._helpers import (
    check_rate_limit,
    parse_custom_csr,
    sign_client_certificate,
    validate_client_public_key,
)

_MOBILE_SETUP_TTL_SECONDS = 300


def _escape_wifi_qr(value: str) -> str:
    for ch in ("\\", ";", ",", ":", '"'):
        value = value.replace(ch, f"\\{ch}")
    return value


async def _wifi_handoff_payload() -> dict[str, str]:
    wifi = await _setup_ap_join_data()
    if not wifi:
        return {}
    credentials = {"wifi_ssid": wifi["ssid"], "wifi_password": wifi["password"]}
    try:
        credentials["wifi_qr_code"] = await asyncio.to_thread(
            _qr_png_base64, wifi["qr"]
        )
    except Exception as exc:
        get_module_logger(__name__).warning("Wi-Fi join QR render failed: %s", exc)
    return credentials


def _qr_png_base64(payload: str) -> str:
    import qrcode

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_H,
        box_size=10,
        border=4,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    buffer = io.BytesIO()
    qr.make_image(fill_color="black", back_color="white").save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode()


async def _setup_ap_join_data() -> dict[str, str] | None:
    try:
        from ...network import setup_ap_manager
        from ...network.wireless.setup_ap import APStatus

        ap_info = getattr(setup_ap_manager, "ap_info", None)
        if not ap_info or not ap_info.ssid or not ap_info.password:
            return None
        if getattr(ap_info, "status", None) != APStatus.RUNNING:
            return None
        return {
            "ssid": ap_info.ssid,
            "password": ap_info.password,
            "qr": (
                f"WIFI:T:WPA;S:{_escape_wifi_qr(ap_info.ssid)};"
                f"P:{_escape_wifi_qr(ap_info.password)};H:false;;"
            ),
        }
    except Exception as exc:  # pragma: no cover
        get_module_logger(__name__).warning(
            "Setup-AP join data unavailable for the mobile handoff: %s", exc
        )
        return None


class MobileQRRequest(BaseModel):

    setup_id: str = Field(
        ...,
        min_length=20,
        max_length=50,
        pattern=r"^[A-Za-z0-9_-]{20,50}$",
        description="Parent setup session ID",
    )
    session_token: str = Field(
        ...,
        min_length=32,
        max_length=64,
        description="Session token from PIN validation",
    )


class MobileCompleteRequest(BaseModel):

    status: str = Field(..., pattern=r"^(passkey_registered|certificate_installed)$")


class MobileCertificateCSRRequest(BaseModel):

    csr_pem: str = Field(
        ...,
        min_length=100,
        description="Certificate Signing Request (PEM format) containing public key only",
    )
    cert_pin_hash: str = Field(
        ...,
        min_length=64,
        max_length=64,
        pattern=r"^[a-f0-9]{64}$",
        description="SHA-256 hash of PIN + salt (hex)",
    )
    cert_pin_salt: str = Field(
        ...,
        min_length=32,
        max_length=32,
        pattern=r"^[a-f0-9]{32}$",
        description="Salt used for PIN hashing (hex)",
    )


_templates_dir = Path(__file__).parent.parent.parent / "templates"
_templates = Jinja2Templates(directory=str(_templates_dir))
from api.i18n import register_asset_version as _register_asset_version
from api.i18n import register_jinja_globals as _register_jinja_globals

from ...network.utilities import get_client_ip

_register_jinja_globals(_templates)
_register_asset_version(_templates)

router = APIRouter()

@router.post("/generate-mobile-qr", response_model=dict, responses=PUBLIC_RESPONSES)
async def generate_mobile_certificate_qr(
    request: Request, body: MobileQRRequest
) -> JSONResponse:
    from ...network import setup_ap_manager

    if await setup_ap_manager.is_admin_configured():
        return APIResponseHelper.forbidden("Administrator is already configured")

    try:
        import_module("qrcode")
    except ImportError:
        return APIResponseHelper.internal_error("QR code library not available")

    rate_limit_response = await check_rate_limit(
        request, "mobile_qr_rate", max_requests=10
    )
    if rate_limit_response:
        return rate_limit_response

    try:
        client_ip = get_client_ip(request)

        from ...auth.services.session_validator import session_validator

        session_result = await session_validator.validate_for_webauthn(
            setup_id=body.setup_id,
            session_token=body.session_token,
            client_ip=client_ip,
        )
        if not session_result.is_valid:
            return APIResponseHelper.validation_error(session_result.error_message)

        mobile_setup_id = secrets.token_urlsafe(24)
        signature_key = secrets.token_bytes(32)

        mobile_session = {
            "parent_setup_id": body.setup_id,
            "parent_session_token": body.session_token,
            "signature_key": base64.b64encode(signature_key).decode(),
            "created_at": datetime.now(UTC).isoformat(),
            "client_ip": client_ip,
            "completed": False,
            "auth_method": None,
        }
        if not await db.set(
            f"mobile_setup:{mobile_setup_id}",
            mobile_session,
            expire=_MOBILE_SETUP_TTL_SECONDS,
        ):
            return APIResponseHelper.internal_error("Failed to generate QR code")

        config = get_config()
        https_port = getattr(config.network, "GADNET_PORT", 8443)
        gadnet_hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
        mobile_url = f"https://setup.{gadnet_hostname}:{https_port}/registration/certificate/mobile/{mobile_setup_id}"

        qr_base64 = await asyncio.to_thread(_qr_png_base64, mobile_url)
        wifi_payload = await _wifi_handoff_payload()

        get_module_logger(__name__).info(
            f"Generated mobile QR for setup {body.setup_id} from {client_ip}"
        )

        from ...infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="setup_mobile_handoff_issued",
            username="admin",
            ip_address=client_ip,
            details={
                "success": True,
                "parent_setup_id": body.setup_id,
                "mobile_setup_id": mobile_setup_id,
                "expires_in": _MOBILE_SETUP_TTL_SECONDS,
            },
            severity="medium",
        )

        return JSONResponse(
            content={
                "success": True,
                "qr_code": qr_base64,
                "mobile_url": mobile_url,
                "mobile_setup_id": mobile_setup_id,
                "expires_in": _MOBILE_SETUP_TTL_SECONDS,
                **wifi_payload,
            }
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Mobile QR generation error: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error("Failed to generate QR code")


@router.get(
    "/mobile/{mobile_setup_id}",
    response_class=HTMLResponse,
    responses=PUBLIC_RESPONSES,
)
async def mobile_certificate_page(
    mobile_setup_id: str, request: Request
) -> HTMLResponse:
    try:
        mobile_session = await db.get(f"mobile_setup:{mobile_setup_id}")

        if not mobile_session:
            return HTMLResponse(
                content="""
                <html>
                <head><title>Session Expired</title></head>
                <body>
                    <h1>Session Expired</h1>
                    <p>This setup link has expired. Please scan a new QR code.</p>
                </body>
                </html>
                """,
                status_code=403,
            )

        if mobile_session.get("completed"):
            return HTMLResponse(
                content="""
                <html>
                <head><title>Already Completed</title></head>
                <body>
                    <h1>Setup Already Completed</h1>
                    <p>This setup session has already been completed.</p>
                </body>
                </html>
                """,
                status_code=400,
            )

        parent_setup_id = mobile_session.get("parent_setup_id")
        setup_data = await db.get(f"setup_challenge:{parent_setup_id}")
        admin_username = (
            setup_data.get("admin_username", "admin") if setup_data else "admin"
        )

        user_agent = request.headers.get("user-agent", "").lower()
        platform = "unknown"
        if "iphone" in user_agent or "ipad" in user_agent:
            platform = "ios"
        elif "android" in user_agent:
            platform = "android"

        csp_nonce = getattr(request.state, "csp_nonce", None)

        config = get_config()

        return _templates.TemplateResponse(
            request=request,
            name="mobile_certificate_setup.html",
            context={
                "request": request,
                "mobile_setup_id": mobile_setup_id,
                "admin_username": admin_username,
                "platform": platform,
                "csp_nonce": csp_nonce,
                "config": {"domain": "GADNET"},
                "version": config.pwa.APP_VERSION,
                "current_year": datetime.now(UTC).year,
                "debug_mode": config.frontend_debug_mode,
            },
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error serving mobile setup page: {e}", exc_info=True
        )
        return HTMLResponse(
            content="""
            <html>
            <head><title>Error</title></head>
            <body>
                <h1>Error</h1>
                <p>An error occurred. Please try scanning the QR code again.</p>
            </body>
            </html>
            """,
            status_code=500,
        )


@router.get(
    "/mobile/{mobile_setup_id}/status",
    response_model=dict,
    responses=PUBLIC_RESPONSES,
)
async def get_mobile_setup_status(
    mobile_setup_id: str, request: Request
) -> JSONResponse:
    rate_limit_response = await check_rate_limit(
        request, "mobile_status_rate", max_requests=60
    )
    if rate_limit_response:
        return rate_limit_response

    try:
        mobile_session = await db.get(f"mobile_setup:{mobile_setup_id}")

        if not mobile_session:
            return JSONResponse(
                content={
                    "completed": False,
                    "expired": True,
                    "error": _("Session expired"),
                }
            )

        return JSONResponse(
            content={
                "completed": mobile_session.get("completed", False),
                "auth_method": mobile_session.get("auth_method"),
                "verification_token": mobile_session.get("verification_token"),
                "device_uuid": mobile_session.get("device_uuid"),
                "vlan_transition": mobile_session.get("vlan_transition"),
                "expired": False,
            }
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Mobile status check error: {e}", exc_info=True
        )
        return JSONResponse(
            content={"completed": False, "error": _("Status check failed")}
        )


@router.post(
    "/mobile/{mobile_setup_id}/complete",
    response_model=dict,
    responses=PUBLIC_RESPONSES,
)
async def complete_mobile_setup(
    mobile_setup_id: str, request: Request, body: MobileCompleteRequest
) -> JSONResponse:
    try:
        client_ip = get_client_ip(request)

        mobile_session = await db.get(f"mobile_setup:{mobile_setup_id}")

        if not mobile_session:
            return APIResponseHelper.validation_error("Session expired")

        if mobile_session.get("completed"):
            return JSONResponse(
                content={"success": True, "message": _("Already completed")}
            )

        mobile_session["completed"] = True
        mobile_session["auth_method"] = (
            "passkey" if body.status == "passkey_registered" else "certificate"
        )
        mobile_session["completed_at"] = datetime.now(UTC).isoformat()
        mobile_session["completed_ip"] = client_ip

        await db.set(f"mobile_setup:{mobile_setup_id}", mobile_session, expire=600)

        get_module_logger(__name__).info(
            f"Mobile setup completed: {mobile_setup_id} - {body.status}"
        )

        return JSONResponse(
            content={"success": True, "message": _("Setup completed successfully")}
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Mobile completion error: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error("Failed to complete setup")


@router.get("/mdm/signing-status", response_model=dict, responses=PUBLIC_RESPONSES)
async def get_mdm_signing_status(request: Request) -> JSONResponse:
    try:
        from ..mdm_profile import get_mdm_signing_status

        status = get_mdm_signing_status()

        return JSONResponse(content={"success": True, "mdm_signing": status})

    except Exception as e:
        get_module_logger(__name__).error(f"MDM status check error: {e}", exc_info=True)
        return JSONResponse(
            content={
                "success": False,
                "error": _("Failed to check MDM status"),
                "mdm_signing": {
                    "available": False,
                    "path": None,
                    "certificate_info": None,
                },
            },
            status_code=500,
        )


@router.post(
    "/mobile/{mobile_setup_id}/generate-certificate",
    response_model=dict,
    responses=PUBLIC_RESPONSES,
)
async def generate_mobile_certificate(
    mobile_setup_id: str, request: Request, body: MobileCertificateCSRRequest
) -> JSONResponse:
    try:
        client_ip = get_client_ip(request)

        mobile_session = await db.get(f"mobile_setup:{mobile_setup_id}")

        if not mobile_session:
            return APIResponseHelper.validation_error("Session expired")

        parent_setup_id = mobile_session.get("parent_setup_id")
        setup_data = await db.get(f"setup_challenge:{parent_setup_id}")
        admin_username = (
            setup_data.get("admin_username", "admin") if setup_data else "admin"
        )

        try:
            public_key, csr_subject, challenge, _csr_rest = parse_custom_csr(
                body.csr_pem
            )
            get_module_logger(__name__).debug(
                f"Mobile CSR parsed for subject: {csr_subject}"
            )
        except ValueError as e:
            get_module_logger(__name__).warning(f"Invalid CSR from {client_ip}: {e}")
            return APIResponseHelper.validation_error(f"Invalid CSR: {e}")

        key_error = validate_client_public_key(public_key)
        if key_error:
            return APIResponseHelper.validation_error(key_error)

        from api.certificates import InternalCAManager

        ca_manager = InternalCAManager()
        ca_result = await ca_manager.ensure_ca_infrastructure()

        if not ca_result.get("success"):
            return APIResponseHelper.internal_error(
                "Certificate authority not available"
            )

        await ca_manager.ensure_ca_bundle()

        user_uuid = str(uuid.uuid4())
        device_uuid = str(uuid.uuid4())

        cert_result = await sign_client_certificate(
            ca_manager=ca_manager,
            public_key=public_key,
            username=admin_username,
            user_uuid=user_uuid,
            device_uuid=device_uuid,
        )

        if not cert_result.get("success"):
            return APIResponseHelper.internal_error("Failed to generate certificate")

        cert_serial = cert_result["serial_number"]

        pin_data = {
            "pin_hash": body.cert_pin_hash,
            "pin_salt": body.cert_pin_salt,
            "username": admin_username,
            "user_uuid": user_uuid,
            "device_uuid": device_uuid,
            "certificate_serial": cert_serial,
            "created_at": datetime.now(UTC).isoformat(),
            "created_ip": client_ip,
            "attempts": 0,
            "locked_until": None,
        }
        await db.set(f"cert_pin:{cert_serial}", pin_data)
        await db.set(f"cert_pin:device:{device_uuid}", pin_data)

        mobile_session["certificate_data"] = {
            "certificate_pem": cert_result["certificate_pem"],
            "username": admin_username,
            "serial_number": str(cert_serial),
        }
        await db.set(f"mobile_setup:{mobile_setup_id}", mobile_session, expire=600)

        user_result = await admin_user_factory.create_admin_user(
            username=admin_username,
            auth_method="certificate",
            certificate_serial=str(cert_serial),
            two_fa_method="pin",
            client_ip=client_ip,
            user_uuid=user_uuid,
        )

        if not user_result.success:
            get_module_logger(__name__).error(
                f"Mobile certificate user creation failed: {user_result.error_message}"
            )
            return APIResponseHelper.internal_error("Failed to create admin user")

        get_module_logger(__name__).info(
            f"Mobile certificate generated for {admin_username} from {client_ip}"
        )

        user_agent = request.headers.get("user-agent", "").lower()
        platform = "android"
        if "iphone" in user_agent or "ipad" in user_agent:
            platform = "ios"

        return JSONResponse(
            content={
                "success": True,
                "message": _("Certificate generated successfully"),
                "certificate_pem": cert_result["certificate_pem"],
                "ca_chain_pem": cert_result.get("ca_chain_pem", ""),
                "serial_number": str(cert_serial),
                "platform": platform,
            }
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Mobile certificate generation error: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error("Certificate generation failed")
