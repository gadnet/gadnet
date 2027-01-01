#!/usr/bin/env python3

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from api.i18n import _
from api.registration.certificate.schemas import RetiredScepProfileResponse

from ...core.database import db
from ...infrastructure.error_handling.error_responses import APIResponseHelper
from ...infrastructure.errors import PUBLIC_RESPONSES
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.utilities import get_client_ip

class SCEPProfileRequest(BaseModel):

    username: str = Field(
        ...,
        min_length=3,
        max_length=50,
        pattern=r"^[a-zA-Z][a-zA-Z0-9_-]{2,49}$",
        description="Admin username for certificate CN",
    )
    setup_id: str = Field(
        ..., min_length=20, max_length=50, description="Setup session ID"
    )
    session_token: str = Field(
        ...,
        min_length=32,
        max_length=64,
        description="Session token from PIN validation",
    )
    scep_url: str = Field(..., description="SCEP server URL")
    challenge_password: str = Field(
        ..., min_length=32, description="One-time SCEP challenge password"
    )
    ca_thumbprint: str = Field(
        default="", description="SHA-256 fingerprint of CA certificate (hex)"
    )


router = APIRouter()

@router.get(
    "/network-status/{device_uuid}",
    response_model=dict,
    responses=PUBLIC_RESPONSES,
)
async def get_network_transition_status(
    device_uuid: str, request: Request
) -> JSONResponse:
    try:
        if not device_uuid or len(device_uuid) < 10:
            return APIResponseHelper.error("Invalid device UUID", 400)

        client_ip = get_client_ip(request)

        from ...core.config import is_setup_ap_ip

        on_setup_ap = is_setup_ap_ip(client_ip)

        transition_token = await db.get(f"zone_transition:{device_uuid}")
        transition_pending = bool(
            transition_token and transition_token.get("status") == "pending"
        )
        target_zone = transition_token.get("target_zone") if transition_token else None

        try:
            from ...core.config import get_config

            config = get_config()
            main_ssid = (
                config.network.WIFI_SSID
                if hasattr(config.network, "WIFI_SSID")
                else "GADNET"
            )
        except Exception:
            main_ssid = "GADNET"

        return JSONResponse(
            content={
                "on_setup_ap": on_setup_ap,
                "current_ip": client_ip,
                "transition_pending": transition_pending,
                "target_zone": target_zone,
                "main_network_ssid": main_ssid,
            }
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Network status check error: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error("Failed to check network status")


async def _reserved_ip_for_device(device_uuid: str) -> str | None:
    try:
        from ...certificates.network.ip_binding import cert_ip_binding_manager

        binding = await cert_ip_binding_manager.get_binding_by_uuid(device_uuid)
        serial = getattr(binding, "certificate_serial", None)
        if not serial:
            return None
        return await cert_ip_binding_manager.get_reserved_static_ip(serial)
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).debug(
            f"transition-status: reserved IP lookup for {device_uuid} failed: {exc}"
        )
        return None


@router.get(
    "/transition-status/{device_uuid}",
    response_model=dict,
    responses=PUBLIC_RESPONSES,
)
async def get_transition_status(request: Request, device_uuid: str) -> JSONResponse:
    try:
        if not device_uuid or len(device_uuid) < 10:
            return JSONResponse(
                status_code=400, content={"error": _("Invalid device UUID")}
            )

        from ...network.infrastructure.vlan_transition import vlan_transition_manager

        status = await vlan_transition_manager.get_transition_status(device_uuid)
        caller_ip = get_client_ip(request)

        if not status:
            target_ip = await _reserved_ip_for_device(device_uuid)
            return JSONResponse(
                content={
                    "found": False,
                    "status": "not_found",
                    "completed": False,
                    "caller_ip": caller_ip,
                    "target_ip": target_ip,
                    "at_target_ip": bool(target_ip) and caller_ip == target_ip,
                    "message": _("No pending transition found"),
                }
            )

        response_data = {
            "found": True,
            "status": status["status"],
            "completed": status["status"] == "completed",
            "target_zone": status.get("target_zone"),
            "target_ip": status.get("target_ip"),
            "caller_ip": caller_ip,
            "at_target_ip": bool(status.get("target_ip"))
            and caller_ip == status.get("target_ip"),
            "created_at": status.get("created_at"),
            "expires_at": status.get("expires_at"),
            "completed_at": status.get("completed_at"),
        }

        if status["status"] == "completed":
            from ...core.config import get_config

            _config = get_config()
            _admin_domain = f"admin.{_config.pwa.RP_ID}"
            _port = _config.network.GADNET_PORT
            response_data["redirect_url"] = f"https://{_admin_domain}:{_port}/admin/"
            response_data["message"] = (
                "Transition completed! Redirecting to admin panel."
            )

        return JSONResponse(content=response_data)

    except Exception as e:
        get_module_logger(__name__).error(
            f"Transition status error: {e}", exc_info=True
        )
        return JSONResponse(
            status_code=500, content={"error": _("Failed to get transition status")}
        )


@router.post(
    "/scep-profile",
    responses=PUBLIC_RESPONSES | {410: {"model": RetiredScepProfileResponse}},
    response_class=Response,
    status_code=410,
)
async def generate_scep_profile(
    request: Request, body: SCEPProfileRequest
) -> JSONResponse:
    return JSONResponse(
        status_code=410,
        content={"success": False, "error": "scep_not_supported"},
        headers={"Cache-Control": "no-store"},
    )
