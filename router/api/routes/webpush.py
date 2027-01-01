from __future__ import annotations

import hashlib
import hmac
from typing import Annotated
from urllib.parse import urlparse

from fastapi import APIRouter, Cookie, Depends, Request, Response, status
from pydantic import BaseModel, Field, field_validator

from api.auth.dependencies import (
    get_current_user_from_request,
    rate_limit_dependency,
    verify_csrf_token_state_changing,
)
from api.auth.models import User
from api.core.admin_state import is_admin_configured
from api.core.exceptions import (
    HTTPBadRequestError,
    HTTPNotFoundError,
    HTTPServiceUnavailableError,
)
from api.infrastructure.crypto.vapid import get_or_create_keypair
from api.infrastructure.errors import AUTH_RESPONSES, PUBLIC_RESPONSES
from api.infrastructure.logging.audit_logger import audit_logger
from api.infrastructure.logging.logger_factory import get_module_logger

from ..network.utilities import get_client_ip

logger = get_module_logger(__name__)

webpush_router = APIRouter(prefix="/api/v1/push", tags=["webpush"])

_PUSH_SUBSCRIPTION_PREFIX = "push_subscription:"
_PUSH_RECEIPT_PREFIX = "push_receipt:"
_SUBSCRIPTION_TTL_SECONDS = 90 * 24 * 60 * 60


def _get_db():
    from api.core.database import db

    return db


def _validate_push_endpoint(value: str) -> str:
    from api.infrastructure.notifications.push_worker import (
        push_endpoint_syntax_error,
    )

    reason = push_endpoint_syntax_error(value)
    if reason:
        raise ValueError(reason)
    return value


async def _refuse_unroutable_endpoint(endpoint: str) -> None:
    import asyncio

    from api.infrastructure.notifications.push_worker import (
        push_endpoint_resolution_error,
    )

    reason = await asyncio.to_thread(push_endpoint_resolution_error, endpoint)
    if reason:
        raise HTTPBadRequestError(detail=f"GAD-WEBPUSH-0003-ENDPOINT: {reason}")


class _PushKeys(BaseModel):
    p256dh: str = Field(min_length=1, max_length=512)
    auth: str = Field(min_length=1, max_length=128)


class PushSubscribeRequest(BaseModel):
    endpoint: str = Field(min_length=1, max_length=2048)
    keys: _PushKeys
    user_agent: str | None = Field(default=None, max_length=512)

    @field_validator("endpoint")
    @classmethod
    def _check_endpoint(cls, v: str) -> str:
        return _validate_push_endpoint(v)


class PushUnsubscribeRequest(BaseModel):
    endpoint: str = Field(min_length=1, max_length=2048)


class PushRekeyRequest(BaseModel):

    old_endpoint: str = Field(min_length=1, max_length=2048)
    old_auth: str = Field(min_length=1, max_length=128)
    endpoint: str = Field(min_length=1, max_length=2048)
    keys: _PushKeys

    @field_validator("endpoint")
    @classmethod
    def _check_endpoint(cls, v: str) -> str:
        return _validate_push_endpoint(v)

    @field_validator("old_endpoint")
    @classmethod
    def _check_old_endpoint(cls, v: str) -> str:
        if urlparse(v).scheme != "https":
            raise ValueError("Push endpoint must use https")
        return v


class PushClientErrorRequest(BaseModel):

    stage: str = Field(default="subscribe", max_length=32)
    error_name: str = Field(default="", max_length=64)
    error_message: str = Field(default="", max_length=256)
    is_brave: bool = False
    browser: str = Field(default="", max_length=32)
    user_agent: str | None = Field(default=None, max_length=512)


class PushClientErrorResponse(BaseModel):
    success: bool


class PushReceiptRequest(BaseModel):

    receipt_id: str = Field(min_length=8, max_length=128)
    outcome: str = Field(default="displayed", max_length=16)
    reason: str = Field(default="", max_length=200)

    @field_validator("outcome")
    @classmethod
    def _known_outcome(cls, value: str) -> str:
        if value not in {"displayed", "failed"}:
            raise ValueError("outcome must be 'displayed' or 'failed'")
        return value


class PushReceiptResponse(BaseModel):
    success: bool


class PushSubscribeResponse(BaseModel):
    success: bool
    subscription_id: str


class PushUnsubscribeResponse(BaseModel):
    success: bool


class VapidPublicKeyResponse(BaseModel):
    public_key: str
    curve: str = "P-256"


async def _require_admin_configured() -> None:
    if not await is_admin_configured():
        raise HTTPServiceUnavailableError(
            detail=(
                "GAD-WEBPUSH-0001-STAGE1: Web Push enrolment is not "
                "available during initial setup."
            )
        )


def _subscription_key(user_uuid: str, endpoint: str) -> str:
    digest = hashlib.sha256(endpoint.encode("utf-8")).hexdigest()
    return f"{_PUSH_SUBSCRIPTION_PREFIX}{user_uuid}:{digest}"


@webpush_router.get(
    "/vapid-public-key",
    response_model=VapidPublicKeyResponse,
    status_code=status.HTTP_200_OK,
    summary="Return the server's VAPID application-server public key",
    responses=PUBLIC_RESPONSES,
)
async def get_vapid_public_key(response: Response) -> VapidPublicKeyResponse:
    keypair = await get_or_create_keypair()
    response.headers["Cache-Control"] = "no-store"
    return VapidPublicKeyResponse(public_key=keypair.public_b64url)


@webpush_router.post(
    "/subscribe",
    response_model=PushSubscribeResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a Web Push subscription for the current user",
    responses=AUTH_RESPONSES,
)
async def subscribe(
    payload: PushSubscribeRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_user_from_request)],
    _csrf: Annotated[bool, Depends(verify_csrf_token_state_changing)],
    _stage: Annotated[None, Depends(_require_admin_configured)],
) -> PushSubscribeResponse:
    from datetime import UTC, datetime

    await _refuse_unroutable_endpoint(payload.endpoint)
    db = _get_db()
    key = _subscription_key(current_user.uuid, payload.endpoint)
    await db.set(
        key,
        {
            "endpoint": payload.endpoint,
            "keys": payload.keys.model_dump(),
            "user_uuid": current_user.uuid,
            "client_ip": get_client_ip(request),
            "user_agent": payload.user_agent
            or request.headers.get("user-agent", "Unknown Device"),
            "created_at": datetime.now(UTC).isoformat(),
            "vapid_public_key": (await get_or_create_keypair()).public_b64url,
        },
        expire=_SUBSCRIPTION_TTL_SECONDS,
    )
    try:
        await audit_logger.log_event(
            event_type="webpush_subscription_created",
            severity="WARNING",
            username=current_user.username,
            details={
                "user_uuid": current_user.uuid,
                "endpoint_hash": key.rsplit(":", 1)[-1],
                "client_ip": get_client_ip(request),
            },
        )
    except Exception as exc:
        logger.debug(f"audit emit failed for webpush_subscription_created: {exc}")
    return PushSubscribeResponse(success=True, subscription_id=key.rsplit(":", 1)[-1])


@webpush_router.post(
    "/subscribe-guest",
    response_model=PushSubscribeResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a Web Push subscription for a guest user (by IP)",
    responses=PUBLIC_RESPONSES,
    dependencies=[Depends(rate_limit_dependency)],
)
async def subscribe_guest(
    payload: PushSubscribeRequest,
    request: Request,
    response: Response,
    _stage: Annotated[None, Depends(_require_admin_configured)],
    guest_id: Annotated[str | None, Cookie()] = None,
) -> PushSubscribeResponse:
    import uuid

    await _refuse_unroutable_endpoint(payload.endpoint)
    db = _get_db()
    client_ip = get_client_ip(request)

    if not guest_id or not guest_id.startswith("guest:"):
        guest_id = f"guest:{uuid.uuid4()}"
        response.set_cookie(
            key="guest_id",
            value=guest_id,
            max_age=_SUBSCRIPTION_TTL_SECONDS,
            httponly=True,
            samesite="lax",
            secure=request.url.scheme == "https",
        )

    from datetime import UTC, datetime

    guest_uuid = guest_id
    key = _subscription_key(guest_uuid, payload.endpoint)
    await db.set(
        key,
        {
            "endpoint": payload.endpoint,
            "keys": payload.keys.model_dump(),
            "user_uuid": guest_uuid,
            "client_ip": client_ip,
            "user_agent": payload.user_agent
            or request.headers.get("user-agent", "Unknown Device"),
            "created_at": datetime.now(UTC).isoformat(),
            "vapid_public_key": (await get_or_create_keypair()).public_b64url,
        },
        expire=_SUBSCRIPTION_TTL_SECONDS,
    )
    try:
        await audit_logger.log_event(
            event_type="webpush_guest_subscription_created",
            severity="INFO",
            username="guest",
            details={
                "client_ip": client_ip,
                "endpoint_hash": key.rsplit(":", 1)[-1],
            },
        )
    except Exception as exc:
        logger.debug(f"audit emit failed for webpush_guest_subscription_created: {exc}")
    return PushSubscribeResponse(success=True, subscription_id=key.rsplit(":", 1)[-1])


@webpush_router.post(
    "/unsubscribe",
    response_model=PushUnsubscribeResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke a Web Push subscription for the current user",
    responses=AUTH_RESPONSES,
)
async def unsubscribe(
    payload: PushUnsubscribeRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_user_from_request)],
    _csrf: Annotated[bool, Depends(verify_csrf_token_state_changing)],
    _stage: Annotated[None, Depends(_require_admin_configured)],
) -> PushUnsubscribeResponse:
    db = _get_db()
    key = _subscription_key(current_user.uuid, payload.endpoint)
    existed = await db.get(key)
    if not existed:
        raise HTTPNotFoundError(
            detail=(
                "GAD-WEBPUSH-0002-NOTFOUND: Subscription not found for this "
                "user/endpoint."
            )
        )
    await db.delete(key)
    try:
        await audit_logger.log_event(
            event_type="webpush_subscription_revoked",
            severity="WARNING",
            username=current_user.username,
            details={
                "user_uuid": current_user.uuid,
                "endpoint_hash": key.rsplit(":", 1)[-1],
                "client_ip": get_client_ip(request),
            },
        )
    except Exception as exc:
        logger.debug(f"audit emit failed for webpush_subscription_revoked: {exc}")
    return PushUnsubscribeResponse(success=True)


@webpush_router.post(
    "/client-error",
    response_model=PushClientErrorResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Report a client-side Web Push enrolment failure for diagnostics",
    responses=AUTH_RESPONSES,
)
async def report_client_error(
    payload: PushClientErrorRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_user_from_request)],
    _csrf: Annotated[bool, Depends(verify_csrf_token_state_changing)],
) -> PushClientErrorResponse:
    client_ip = get_client_ip(request)
    ua = payload.user_agent or request.headers.get("user-agent", "Unknown Device")
    logger.warning(
        "webpush client error: name=%s msg=%s browser=%s brave=%s stage=%s ip=%s ua=%s",
        payload.error_name,
        payload.error_message,
        payload.browser or "unknown",
        payload.is_brave,
        payload.stage,
        client_ip,
        ua,
    )
    try:
        await audit_logger.log_event(
            event_type="webpush_client_error",
            severity="WARNING",
            username=current_user.username,
            details={
                "user_uuid": current_user.uuid,
                "stage": payload.stage,
                "error_name": payload.error_name,
                "error_message": payload.error_message,
                "is_brave": payload.is_brave,
                "browser": payload.browser,
                "client_ip": client_ip,
                "user_agent": ua,
            },
        )
    except Exception as exc:
        logger.debug(f"audit emit failed for webpush_client_error: {exc}")
    return PushClientErrorResponse(success=True)


@webpush_router.post(
    "/receipt",
    response_model=PushReceiptResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Confirm that a delivered push was actually displayed on the device",
    responses=PUBLIC_RESPONSES,
)
async def report_delivery_receipt(
    payload: PushReceiptRequest,
    request: Request,
) -> PushReceiptResponse:
    db = _get_db()
    receipt_key = f"{_PUSH_RECEIPT_PREFIX}{payload.receipt_id}"

    try:
        record = await db.get(receipt_key)
    except Exception as exc:
        logger.debug(f"push receipt lookup failed: {exc}")
        return PushReceiptResponse(success=True)

    if not record:
        logger.debug("push receipt not found or already consumed")
        return PushReceiptResponse(success=True)

    try:
        await db.delete(receipt_key)
    except Exception as exc:
        logger.debug(f"could not consume push receipt: {exc}")

    sub_key = record.get("sub_key") or ""
    job_id = record.get("job_id") or ""

    logger.info(
        "webpush receipt: outcome=%s sub=%s job=%s reason=%s ip=%s",
        payload.outcome,
        sub_key or "unknown",
        job_id or "-",
        payload.reason or "-",
        get_client_ip(request),
    )

    from api.infrastructure.notifications.push_worker import (
        _delivery_key,
        _receipt_ttl,
        _update_job,
    )

    if sub_key:
        try:
            await db.set(
                _delivery_key(sub_key),
                {
                    "status": None,
                    "outcome": payload.outcome,
                    "reason": payload.reason[:200],
                    "at": record.get("sent_at"),
                },
                expire=_receipt_ttl(),
            )
        except Exception as exc:
            logger.debug(f"could not record receipt outcome: {exc}")

    await _update_job(
        job_id, {"sub_key": sub_key, "outcome": payload.outcome, "status": None}
    )

    return PushReceiptResponse(success=True)


@webpush_router.post(
    "/rekey",
    response_model=PushSubscribeResponse,
    status_code=status.HTTP_200_OK,
    summary="Re-bind a subscription the browser rotated on its own",
    responses=PUBLIC_RESPONSES,
    dependencies=[Depends(rate_limit_dependency)],
)
async def rekey_subscription(
    payload: PushRekeyRequest,
    request: Request,
    _stage: Annotated[None, Depends(_require_admin_configured)],
) -> PushSubscribeResponse:
    from datetime import UTC, datetime

    await _refuse_unroutable_endpoint(payload.endpoint)
    db = _get_db()
    old_key_suffix = hashlib.sha256(payload.old_endpoint.encode("utf-8")).hexdigest()

    key_tail = f":{old_key_suffix}"

    record: dict | None = None
    old_key = ""
    try:
        cursor = 0
        while True:
            cursor, keys = await db.scan(
                cursor=cursor, match=f"{_PUSH_SUBSCRIPTION_PREFIX}*", count=100
            )
            for key in keys or []:
                if str(key).endswith(key_tail):
                    old_key = str(key)
                    record = await db.get(old_key)
                    break
            if old_key or cursor == 0:
                break
    except Exception as exc:
        logger.debug(f"push rekey lookup failed: {exc}")
        return PushSubscribeResponse(success=False, subscription_id="")

    if not record or not isinstance(record, dict):
        logger.info("webpush rekey: no record for the reported old subscription")
        return PushSubscribeResponse(success=False, subscription_id="")

    stored_auth = str((record.get("keys") or {}).get("auth") or "")
    if not stored_auth or not hmac.compare_digest(stored_auth, payload.old_auth):
        logger.warning(
            "webpush rekey REFUSED: auth secret mismatch for endpoint %s... ip=%s",
            payload.old_endpoint[:40],
            get_client_ip(request),
        )
        try:
            await audit_logger.log_event(
                event_type="webpush_rekey_refused",
                severity="WARNING",
                username=str(record.get("user_uuid") or "unknown"),
                details={
                    "old_endpoint_hash": old_key_suffix,
                    "client_ip": get_client_ip(request),
                    "reason": "auth_secret_mismatch",
                },
            )
        except Exception as exc:
            logger.debug(f"audit emit failed for webpush_rekey_refused: {exc}")
        return PushSubscribeResponse(success=False, subscription_id="")

    user_uuid = str(record.get("user_uuid") or "")
    new_key = _subscription_key(user_uuid, payload.endpoint)
    stored = await db.set(
        new_key,
        {
            "endpoint": payload.endpoint,
            "keys": payload.keys.model_dump(),
            "user_uuid": user_uuid,
            "client_ip": record.get("client_ip"),
            "user_agent": record.get("user_agent"),
            "created_at": datetime.now(UTC).isoformat(),
            "vapid_public_key": (await get_or_create_keypair()).public_b64url,
            "rekeyed_from": old_key_suffix,
        },
        expire=_SUBSCRIPTION_TTL_SECONDS,
    )

    if stored is False:
        logger.warning("webpush rekey: replacement write was not confirmed")
        return PushSubscribeResponse(success=False, subscription_id="")

    if old_key and old_key != new_key:
        try:
            await db.delete(old_key)
        except Exception as exc:
            logger.debug(f"could not delete the rotated subscription: {exc}")

    subscription_id = new_key.rsplit(":", 1)[-1]
    try:
        await audit_logger.log_event(
            event_type="webpush_subscription_rekeyed",
            severity="WARNING",
            username=user_uuid or "unknown",
            details={
                "old_endpoint_hash": old_key_suffix,
                "new_endpoint_hash": subscription_id,
                "client_ip": get_client_ip(request),
            },
        )
    except Exception as exc:
        logger.debug(f"audit emit failed for webpush_subscription_rekeyed: {exc}")

    logger.info("webpush rekey: subscription re-bound for user %s", user_uuid)
    return PushSubscribeResponse(success=True, subscription_id=subscription_id)


__all__ = ["webpush_router"]
