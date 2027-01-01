#!/usr/bin/env python3

import asyncio
import base64
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, Field

from ..auth.dependencies import require_admin
from ..auth.models import User
from ..core.database import db
from ..core.exceptions import (
    HTTPInternalError,
    HTTPValidationError,
)
from ..infrastructure.errors import PUBLIC_RESPONSES
from ..infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)

scep_router = APIRouter(prefix="/scep", tags=["SCEP"])

SCEP_CHALLENGE_PREFIX = "scep_challenge"
SCEP_TRANSACTION_PREFIX = "scep_transaction"

CHALLENGE_VALIDITY_SECONDS = 300


class SCEPChallenge(BaseModel):

    challenge_id: str
    challenge_password: str
    username: str
    created_at: datetime
    expires_at: datetime
    used: bool = False
    user_uuid: str = ""
    purpose: Literal["admin", "admin_wifi_device"] = "admin"
    reservation_serial: str | None = None


async def create_scep_challenge(
    username: str,
    *,
    purpose: Literal["admin", "admin_wifi_device"] = "admin",
    reservation_serial: str | None = None,
    validity_seconds: int = CHALLENGE_VALIDITY_SECONDS,
) -> SCEPChallenge:
    from ..auth.dependencies import get_user_by_username
    from ..certificates.scep_enrollment import challenge_key

    record = await get_user_by_username(username)
    if not record:
        raise HTTPValidationError(detail="Enrollment account unavailable")
    user = User.model_validate(record)
    if not user.is_active or not user.is_admin():
        raise HTTPValidationError(detail="Enrollment requires an active administrator")
    challenge_id = str(uuid.uuid4())
    challenge_password = secrets.token_urlsafe(32)

    now = datetime.now(UTC)
    challenge = SCEPChallenge(
        challenge_id=challenge_id,
        challenge_password=challenge_password,
        username=username,
        user_uuid=user.uuid,
        created_at=now,
        expires_at=now + timedelta(seconds=validity_seconds),
        purpose=purpose,
        reservation_serial=reservation_serial,
    )

    await db.set(
        challenge_key(challenge_password),
        challenge.model_dump_json(),
        expire=validity_seconds,
    )

    get_module_logger(__name__).info(f"SCEP challenge created for user: {username}")
    return challenge


async def validate_scep_challenge(challenge_password: str) -> SCEPChallenge | None:
    from ..certificates.scep_enrollment import challenge_key

    key = challenge_key(challenge_password)
    data = await db.get(key)
    if not data:
        return None
    challenge = SCEPChallenge.model_validate_json(data)
    if challenge.used or datetime.now(UTC) >= challenge.expires_at:
        return None
    if not await db.set_nx(key + ":consumed", "legacy-consumer", expire=600):
        return None
    challenge.used = True
    return challenge


@scep_router.get(
    "",
    operation_id="SCEP-scep_endpoint_get",
    response_class=Response,
    responses=PUBLIC_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Main SCEP endpoint handling all operations",
)
@scep_router.post(
    "",
    response_class=Response,
    responses=PUBLIC_RESPONSES,
    summary="Main SCEP endpoint handling all operations",
)
async def scep_endpoint(
    request: Request,
    operation: str = Query(None, description="SCEP operation"),
    message: str | None = Query(None, description="Base64 encoded PKCS#7 message"),
):
    from cryptography.exceptions import InvalidSignature

    from ..certificates import scep_cms
    from ..certificates.scep_enrollment import enroll, identity
    from ..core.config import _get_system_value

    if operation == "GetCACert":
        cert, _, issuer = await identity()
        return Response(
            content=scep_cms.certs_only([cert, issuer]),
            media_type="application/x-x509-ca-ra-cert",
            headers={"Cache-Control": "no-store"},
        )
    if operation == "GetCACaps":
        return Response(
            content="AES\nSHA-256\nPOSTPKIOperation\n",
            media_type="text/plain",
            headers={"Cache-Control": "no-store"},
        )
    if operation != "PKIOperation":
        raise HTTPValidationError(detail="Unsupported SCEP operation")
    limit = min(
        262144, max(1024, int(_get_system_value("SCEP_MAX_MESSAGE_BYTES", 131072, int)))
    )
    raw = b""
    try:
        if request.method == "GET":
            if not message or len(message) > (limit * 4 // 3 + 4):
                raise ValueError("Invalid SCEP message size")
            raw = base64.b64decode(message, validate=True)
        else:
            payload = bytearray()
            async for chunk in request.stream():
                payload.extend(chunk)
                if len(payload) > limit:
                    raise ValueError("SCEP message size limit")
            raw = bytes(payload)
        if not raw or len(raw) > limit:
            raise ValueError("Invalid SCEP message size")
        result = await enroll(raw)
    except (ValueError, InvalidSignature) as error:
        get_module_logger(__name__).warning(
            "SCEP enrollment rejected (%s)", type(error).__name__
        )
        try:
            verified = await asyncio.to_thread(scep_cms.parse_request, raw)
        except (ValueError, InvalidSignature):
            raise HTTPValidationError(detail="Invalid SCEP message") from error
        cert, key, _ = await identity()
        result = await asyncio.to_thread(
            scep_cms.response, verified, cert, key, [], secrets.token_bytes(16), "2"
        )
    return Response(
        content=result,
        media_type="application/x-pki-message",
        headers={"Cache-Control": "no-store"},
    )


class CreateChallengeRequest(BaseModel):

    username: str = Field(..., min_length=3, max_length=50)
    session_token: str = Field(..., min_length=32)


class CreateChallengeResponse(BaseModel):

    scep_url: str
    challenge_password: str
    expires_in_seconds: int
    ca_thumbprint: str


@scep_router.post(
    "/challenge",
    response_model=CreateChallengeResponse,
    responses=PUBLIC_RESPONSES
    | {
        401: {"description": "Invalid session token"},
        422: {"description": "Invalid or unauthorized enrollment"},
    },
    status_code=status.HTTP_200_OK,
    summary="Create SCEP challenge for iOS mobileconfig profile",
)
async def create_challenge(
    request: Request,
    body: CreateChallengeRequest,
    current_user: Annotated[User, Depends(require_admin)],
) -> CreateChallengeResponse:
    from cryptography.hazmat.primitives import hashes

    from ..certificates.scep_enrollment import identity
    from ..core.config import _get_system_value

    if body.username != current_user.username:
        raise HTTPValidationError(
            detail="Enrollment identity must match the current administrator"
        )
    _, _, issuer = await identity()
    challenge = await create_scep_challenge(current_user.username)
    return CreateChallengeResponse(
        scep_url="https://{}:{}/scep".format(
            _get_system_value("GADNET_HOSTNAME", "gadnet.lan"),
            _get_system_value("GADNET_PORT", 8443, int),
        ),
        challenge_password=challenge.challenge_password,
        expires_in_seconds=CHALLENGE_VALIDITY_SECONDS,
        ca_thumbprint=issuer.fingerprint(hashes.SHA1()).hex(),
    )
