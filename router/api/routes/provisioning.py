#!/usr/bin/env python3

import re

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, field_validator

from api.infrastructure.errors.responses import media_response

from ..auth.dependencies import get_current_user_from_request, require_admin
from ..auth.models import User
from ..certificates.provisioning import provisioning_manager
from ..core.database import db
from ..core.database_keys import DatabaseKeys
from ..core.exceptions import (
    HTTPAuthorizationError,
    HTTPBadRequestError,
    HTTPInternalError,
    HTTPNotFoundError,
)
from ..i18n import _
from ..infrastructure.errors import ADMIN_RESPONSES
from ..infrastructure.logging.logger_factory import get_module_logger
from ..network.utilities import get_mac_from_ip

logger = get_module_logger(__name__)
router = APIRouter(prefix="/api/v1/provisioning", tags=["provisioning"])


class CertificateRequest(BaseModel):
    device_mac: str
    csr_pem: str | None = None
    device_fingerprint: str | None = None

    @field_validator("device_mac")
    @classmethod
    def validate_mac(cls, v: str) -> str:
        if v == "auto-detect":
            return v
        if not re.match(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$", v):
            raise ValueError("Invalid MAC address format")
        return v.lower().replace("-", ":")


class CertificateResponse(BaseModel):

    success: bool = True
    token: str
    common_name: str
    certificate: str


async def apple_scep_endpoint() -> tuple[str, str]:
    from cryptography.hazmat.primitives import hashes

    from ..certificates.scep_enrollment import identity
    from ..core.config import _get_system_value

    _, _, issuer = await identity()
    url = "https://{}:{}/scep".format(
        _get_system_value("GADNET_HOSTNAME", "gadnet.lan"),
        _get_system_value("GADNET_PORT", 8443, int),
    )
    return url, issuer.fingerprint(hashes.SHA1()).hex()


@router.get(
    "/apple-scep-profile",
    responses=ADMIN_RESPONSES
    | {
        200: media_response(
            "Apple SCEP configuration profile.",
            binary=("application/x-apple-aspen-config",),
        )
    },
    response_class=Response,
)
async def get_apple_scep_profile(current_user: User = Depends(require_admin)):
    from ..registration.mdm_profile import generate_scep_mobileconfig
    from ..routes.scep import create_scep_challenge

    scep_url, thumbprint = await apple_scep_endpoint()
    challenge = await create_scep_challenge(current_user.username)
    data, _, content_type = generate_scep_mobileconfig(
        current_user.username,
        scep_url,
        challenge.challenge_password,
        thumbprint,
    )
    return Response(
        content=data,
        media_type=content_type,
        headers={
            "Cache-Control": "no-store",
            "Content-Disposition": 'attachment; filename="gadnet-scep.mobileconfig"',
        },
    )


async def _audit(event_type: str, username: str, details: dict, severity: str) -> None:
    from ..infrastructure.logging.audit_logger import audit_logger

    await audit_logger.log_security_event(
        event_type=event_type, username=username, details=details, severity=severity
    )


@router.post(
    "/request-certificate",
    response_model=CertificateResponse,
    status_code=200,
    summary="Request a device certificate",
    responses=ADMIN_RESPONSES,
)
async def request_certificate(
    request: Request,
    cert_request: CertificateRequest,
    current_user: User = Depends(get_current_user_from_request),
):
    client_ip = request.client.host
    mac_to_provision = cert_request.device_mac
    fingerprint = cert_request.device_fingerprint or request.headers.get(
        "user-agent", "unknown"
    )

    if mac_to_provision == "auto-detect":
        resolved_mac = await get_mac_from_ip(client_ip)
        if not resolved_mac:
            raise HTTPBadRequestError(
                detail=_("Could not auto-detect MAC address from your IP")
            )
        mac_to_provision = resolved_mac.lower()

    ownership = await db.get(
        f"device_ownership:{DatabaseKeys.normalize_mac_for_key(mac_to_provision)}"
    )
    owns_device = isinstance(ownership, dict) and (
        ownership.get("owner_uuid") == current_user.uuid
        if ownership.get("owner_uuid")
        else ownership.get("owner") == current_user.username
    )
    if not owns_device:
        logger.warning(
            "Certificate provisioning refused for %s on %s",
            current_user.username,
            mac_to_provision,
        )
        await _audit(
            "device_certificate_request_refused",
            current_user.username,
            {"device_mac": mac_to_provision, "reason": "not_owner"},
            "high",
        )
        raise HTTPAuthorizationError(
            detail=_("You do not have permission to provision this device"),
        )

    logger.info(
        f"Certificate request from {current_user.username} for device {mac_to_provision} (IP: {client_ip})"
    )

    result = await provisioning_manager.issue_device_certificate(
        username=current_user.username,
        device_mac=mac_to_provision,
        csr_pem=cert_request.csr_pem,
        fingerprint=fingerprint,
    )

    if not result["success"]:
        logger.error(
            "Device certificate issuance failed for %s/%s: %s",
            current_user.username,
            mac_to_provision,
            result.get("error"),
        )
        await _audit(
            "device_certificate_issue_failed",
            current_user.username,
            {"device_mac": mac_to_provision},
            "medium",
        )
        raise HTTPInternalError(detail=_("Failed to issue device certificate"))

    await _audit(
        "device_certificate_issued",
        current_user.username,
        {"device_mac": mac_to_provision, "common_name": result["common_name"]},
        "medium",
    )

    return CertificateResponse(
        token=result["token"],
        common_name=result["common_name"],
        certificate=result["certificate"],
    )


@router.get(
    "/download/{token}",
    response_class=Response,
    responses={
        200: media_response(
            "Provisioned device certificate.", binary=("application/x-x509-ca-cert",)
        )
    },
)
async def download_certificate(token: str):
    if not re.match(
        r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        token,
        re.IGNORECASE,
    ):
        raise HTTPBadRequestError(detail=_("Invalid token format"))

    token_key = f"provisioning_token:{token}"
    data = await db.get(token_key)

    if not data:
        raise HTTPNotFoundError(detail=_("Token invalid, expired, or already used"))

    await db.delete(token_key)

    return Response(
        content=data["certificate"],
        media_type="application/x-x509-ca-cert",
        headers={
            "Content-Disposition": f"attachment; filename=device_cert_{data['device_mac'].replace(':', '')}.crt"
        },
    )
