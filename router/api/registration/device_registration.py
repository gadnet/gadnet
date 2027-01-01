#!/usr/bin/env python3

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from api.i18n import _

from ..admin.setup import setup_manager
from ..auth.dependencies import get_current_user
from ..auth.models import User
from ..infrastructure.errors import AUTH_RESPONSES, PUBLIC_RESPONSES
from ..infrastructure.logging.logger_factory import get_module_logger


class PinVerificationRequest(BaseModel):

    setup_id: str
    pin: str
    device_public_key: str
    signed_challenge: str


class DeviceSetupRequest(BaseModel):

    setup_id: str
    device_name: str
    mac_address: str
    device_type: str = "mobile"
    device_fingerprint: str = ""


device_registration_router = APIRouter(
    prefix="/registration/device", tags=["registration-device"]
)


@device_registration_router.post(
    "/verify-pin", response_model=dict, responses=PUBLIC_RESPONSES
)
async def verify_device_pin(request: PinVerificationRequest):
    try:
        client_ip = "unknown"

        success, message = await setup_manager.verify_pin_and_public_key(
            setup_id=request.setup_id,
            pin=request.pin,
            device_public_key_pem=request.device_public_key,
            signed_challenge=request.signed_challenge,
            client_ip=client_ip,
        )

        if success:
            return {
                "success": True,
                "message": message,
                "next_step": "device_registration",
            }
        return JSONResponse(
            status_code=400, content={"success": False, "message": message}
        )

    except Exception as e:
        get_module_logger(__name__).error(f"Device PIN verification error: {e}")
        return JSONResponse(
            status_code=500,
            content={"success": False, "message": _("PIN verification failed")},
        )


@device_registration_router.post(
    "/complete", response_model=dict, responses=AUTH_RESPONSES
)
async def complete_device_registration(
    request: DeviceSetupRequest, current_user: User = Depends(get_current_user)
):
    try:
        device_registration = {
            "device_name": request.device_name,
            "mac_address": request.mac_address,
            "device_type": request.device_type,
            "device_fingerprint": request.device_fingerprint,
        }

        success, message = await setup_manager.complete_device_setup(
            setup_id=request.setup_id,
            device_registration=device_registration,
            user=current_user,
        )

        if success:
            get_module_logger(__name__).info(
                f"Device {request.device_name} registered for user {current_user.username}"
            )
            return {
                "success": True,
                "message": message,
                "device_name": request.device_name,
                "next_step": "Device registered. You can now access the admin panel.",
            }
        return JSONResponse(
            status_code=400, content={"success": False, "message": message}
        )

    except HTTPException as e:
        raise e
    except Exception as e:
        get_module_logger(__name__).error(f"Device registration error: {e}")
        return JSONResponse(
            status_code=500,
            content={
                "success": False,
                "message": _("Device registration failed: %(e)s") % {"e": e},
            },
        )


@device_registration_router.get(
    "/status/{setup_id}",
    response_model=dict,
    responses=PUBLIC_RESPONSES | {404: {"description": "Setup not found or expired"}},
)
async def get_device_setup_status(setup_id: str):
    try:
        status = await setup_manager.get_setup_status(setup_id)

        if status is None:
            return JSONResponse(
                status_code=404,
                content={
                    "success": False,
                    "message": _("Setup request not found or expired"),
                },
            )

        return {"success": True, "status": status}

    except Exception as e:
        get_module_logger(__name__).error(f"Error getting device setup status: {e}")
        return JSONResponse(
            status_code=500,
            content={"success": False, "message": _("Error getting setup status")},
        )
