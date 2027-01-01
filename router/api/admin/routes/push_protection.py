import base64
import binascii
import secrets
from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from api.auth import require_admin
from api.auth.dependencies import (
    get_current_user_from_request,
    rate_limit_dependency,
    verify_csrf_token_state_changing,
)
from api.auth.models import User
from api.browser.notifications import BODY_MAX, TITLE_MAX
from api.core.config import get_faq_page_path
from api.core.exceptions import (
    HTTPBadRequestError,
    HTTPInternalError,
    HTTPValidationError,
)
from api.detection.models import PUSH_PROTECTION_RULE_PREFIX, PushProtectionRule
from api.i18n import _
from api.infrastructure.errors import ADMIN_RESPONSES
from api.infrastructure.logging.audit_logger import audit_logger
from api.infrastructure.logging.logger_factory import get_module_logger
from api.infrastructure.notifications.dispatch import (
    SUBSCRIPTION_PREFIX,
    admin_only,
    collect_subscription_keys,
    delivery_key,
    enqueue_push,
    threat_detection_configured,
)

logger = get_module_logger(__name__)

push_protection_router = APIRouter(tags=["push_protection"])

REDIS_PREFIX = PUSH_PROTECTION_RULE_PREFIX


class OkResponse(BaseModel):

    success: bool = True


class CustomNotification(BaseModel):
    audience: Literal["all", "admins", "user"] = "user"
    user_uuid: str = Field(default="", max_length=64)
    level: Literal["info", "alert"] = "info"
    title: str = Field(min_length=1, max_length=TITLE_MAX)
    body: str = Field(min_length=1, max_length=BODY_MAX)


class RecipientRow(BaseModel):
    uuid: str
    username: str
    admin: bool


class RecipientsResponse(BaseModel):
    users: list[RecipientRow]


class NativeDeviceRow(BaseModel):
    username: str | None
    label: str | None
    last_seen_at: str | None
    last_displayed_at: str | None
    displayed: int
    pending: int


class NativeDevicesResponse(BaseModel):
    devices: list[NativeDeviceRow]
    enabled: bool = True


class CustomNotificationResponse(BaseModel):
    enqueued: int


@push_protection_router.get(
    "/push-protection/recipients",
    response_model=RecipientsResponse,
    responses=ADMIN_RESPONSES,
    dependencies=[Depends(require_admin)],
)
async def notification_recipients():
    from api.browser.notifications import active_users, is_admin

    users = await active_users(_get_db())
    return {
        "users": [
            {"uuid": uid, "username": row.get("username", uid), "admin": is_admin(row)}
            for uid, row in users.items()
        ]
    }


@push_protection_router.get(
    "/push-protection/native-devices",
    response_model=NativeDevicesResponse,
    responses=ADMIN_RESPONSES,
    dependencies=[Depends(require_admin)],
)
async def native_notification_devices():
    from api.browser.notifications import DEVICE, devices, pending
    from api.browser.notifications import enabled as notifications_enabled

    db = _get_db()
    out = []
    for session in await devices(db, lambda row: True):
        state = await db.get(DEVICE + session["session_id"]) or {}
        out.append(
            {
                "username": session.get("username"),
                "label": session.get("device_label"),
                "last_seen_at": state.get("last_seen_at"),
                "last_displayed_at": state.get("last_displayed_at"),
                "displayed": state.get("displayed", 0),
                "pending": len(await pending(db, session)),
            }
        )
    return {"devices": out, "enabled": notifications_enabled()}


@push_protection_router.post(
    "/push-protection/messages",
    response_model=CustomNotificationResponse,
    responses=ADMIN_RESPONSES,
    dependencies=[Depends(require_admin), Depends(rate_limit_dependency)],
)
async def send_custom_notification(
    payload: CustomNotification,
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    from api.browser.notifications import active_users, is_admin
    from api.infrastructure.notifications.dispatch import notify_targets

    db = _get_db()
    users = await active_users(db)
    if not payload.title.strip() or not payload.body.strip():
        raise HTTPValidationError(detail=_("A title and message are required"))
    if payload.audience == "user" and payload.user_uuid not in users:
        raise HTTPBadRequestError(detail=_("Unknown or inactive recipient"))
    audience = {
        uid
        for uid, row in users.items()
        if payload.audience == "all"
        or (payload.audience == "admins" and is_admin(row))
        or (payload.audience == "user" and uid == payload.user_uuid)
    }
    count = await notify_targets(
        db,
        predicate=lambda row: str(row.get("user_uuid") or "") in audience,
        admin_only_message=payload.audience == "admins",
        notification_type="admin_message",
        level=payload.level,
        title=payload.title.strip(),
        body=payload.body.strip(),
        severity="high" if payload.level == "alert" else "low",
        url="/member/",
    )
    await audit_logger.log_security_event(
        event_type="admin_custom_notification_queued",
        username=current_user.username,
        severity="low",
        details={
            "audience": payload.audience,
            "recipient": payload.user_uuid if payload.audience == "user" else None,
            "level": payload.level,
            "devices": count,
        },
    )
    return {"enqueued": count}


class EnqueueResponse(BaseModel):

    enqueued: int
    native_enqueued: int = 0
    web_enqueued: int = 0
    job_id: str = ""
    reason: str | None = None
    message: str | None = None
    guest_subscriptions: int = 0


class PushCoverageResponse(BaseModel):

    subscriptions: int
    native_devices: int = 0
    detection_enabled: bool
    reachable: bool
    warning: str = ""
    enrol_path: str = ""
    last_prune_at: str = ""


class PushJobTargetResult(BaseModel):

    sub_id: str = ""
    status: int | None = None
    outcome: str = ""


class PushJobStatusResponse(BaseModel):

    job_id: str
    enqueued: int = 0
    accepted: int = 0
    displayed: int = 0
    failed: int = 0
    expired: int = 0
    pending: int = 0
    results: list[PushJobTargetResult] = []


class SubscriptionSummary(BaseModel):

    user_uuid: str | None = None
    client_ip: str = "N/A"
    user_agent: str = "N/A"
    endpoint_hash: str
    sub_id: str
    last_delivery_outcome: str = ""
    last_delivery_status: int | None = None
    last_delivery_at: str = ""


_PUSH_JOB_PREFIX = "push_job:"


def _job_ttl() -> int:
    from api.core.config import _get_system_value

    try:
        return max(60, int(_get_system_value("PUSH_RECEIPT_TTL_SECONDS", "3600")))
    except (TypeError, ValueError):
        return 3600


def _get_db():
    from api.core.database import db

    return db


def _encode_sub_id(redis_key: str) -> str:
    return (
        base64.urlsafe_b64encode(redis_key.encode("utf-8")).decode("ascii").rstrip("=")
    )


def _decode_sub_id(sub_id: str) -> str:
    try:
        padding = "=" * (-len(sub_id) % 4)
        key = base64.urlsafe_b64decode(sub_id + padding).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        raise HTTPBadRequestError(detail=_("Invalid subscription id"))
    if not key.startswith(SUBSCRIPTION_PREFIX):
        raise HTTPBadRequestError(detail=_("Invalid subscription id"))
    return key


@push_protection_router.get(
    "/push-protection/rules",
    response_model=list[PushProtectionRule],
    status_code=200,
    summary="List push protection rules",
    responses=ADMIN_RESPONSES,
    dependencies=[Depends(rate_limit_dependency)],
)
async def get_rules(current_user: User = Depends(get_current_user_from_request)):
    db = _get_db()
    try:
        rules = []
        cursor = 0
        while True:
            cursor, keys = await db.scan(
                cursor=cursor, match=f"{REDIS_PREFIX}*", count=100
            )
            for data in await db.mget(list(keys)):
                if data:
                    rules.append(PushProtectionRule.model_validate(data))
            if cursor == 0:
                break
        return rules
    except Exception as e:
        logger.error(f"Failed to load push protection rules: {e}")
        raise HTTPInternalError(detail=_("Database error")) from e


@push_protection_router.post(
    "/push-protection/rules",
    response_model=PushProtectionRule,
    status_code=200,
    summary="Create a push protection rule",
    responses=ADMIN_RESPONSES,
    dependencies=[Depends(rate_limit_dependency)],
)
async def create_rule(
    rule: PushProtectionRule,
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    if rule.help_topic:
        from api.routes.faq import available_topics

        known = available_topics()
        if rule.help_topic not in known:
            raise HTTPValidationError(
                detail=_("Unknown help topic: %(topic)s") % {"topic": rule.help_topic}
            )

    db = _get_db()
    key = f"{REDIS_PREFIX}{rule.rule_id}"
    await db.set(key, rule.model_dump())

    await audit_logger.log_security_event(
        event_type="admin_push_protection_rule_created",
        username=current_user.username,
        severity="medium",
        details={"rule_id": rule.rule_id, "trigger_domain": rule.trigger_domain},
    )

    return rule


@push_protection_router.delete(
    "/push-protection/rules/{rule_id}",
    response_model=OkResponse,
    status_code=200,
    summary="Delete a push protection rule",
    responses=ADMIN_RESPONSES,
    dependencies=[Depends(rate_limit_dependency)],
)
async def delete_rule(
    rule_id: str,
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    db = _get_db()
    key = f"{REDIS_PREFIX}{rule_id}"
    await db.delete(key)

    await audit_logger.log_security_event(
        event_type="admin_push_protection_rule_deleted",
        username=current_user.username,
        severity="low",
        details={"rule_id": rule_id},
    )

    return OkResponse()


@push_protection_router.get(
    "/push-protection/subscriptions",
    response_model=list[SubscriptionSummary],
    status_code=200,
    summary="List active WebPush subscriptions",
    responses=ADMIN_RESPONSES,
    dependencies=[Depends(rate_limit_dependency)],
)
async def get_subscriptions(
    current_user: User = Depends(get_current_user_from_request),
):
    db = _get_db()
    try:
        subs = []
        cursor = 0
        while True:
            cursor, keys = await db.scan(
                cursor=cursor, match="push_subscription:*", count=100
            )
            page = list(keys)
            delivery_keys = [delivery_key(key) for key in page]
            deliveries = await db.mget(delivery_keys) if delivery_keys else []
            for key, data, delivery in zip(
                page,
                await db.mget(page),
                list(deliveries) + [None] * (len(page) - len(deliveries)),
                strict=False,
            ):
                if data:
                    delivery = delivery if isinstance(delivery, dict) else {}
                    subs.append(
                        {
                            "user_uuid": data.get("user_uuid"),
                            "client_ip": data.get("client_ip", "N/A"),
                            "user_agent": data.get("user_agent", "N/A"),
                            "endpoint_hash": key.rsplit(":", 1)[-1][:8] + "...",
                            "sub_id": _encode_sub_id(key),
                            "last_delivery_outcome": delivery.get("outcome", ""),
                            "last_delivery_status": delivery.get("status"),
                            "last_delivery_at": delivery.get("at", "") or "",
                        }
                    )
            if cursor == 0:
                break
        return subs
    except Exception as e:
        logger.error(f"Failed to load subscriptions: {e}")
        raise HTTPInternalError(detail=_("Database error")) from e


@push_protection_router.get(
    "/push-protection/coverage",
    response_model=PushCoverageResponse,
    status_code=200,
    summary="Whether anything can actually be notified about a threat",
    responses=ADMIN_RESPONSES,
    dependencies=[Depends(rate_limit_dependency)],
)
async def get_push_coverage(
    current_user: User = Depends(get_current_user_from_request),
) -> PushCoverageResponse:
    from api.core.config import get_webpush_page_path
    from api.infrastructure.notifications.push_worker import PUSH_LAST_PRUNE_KEY

    db = _get_db()

    try:
        subscription_count = len(await collect_subscription_keys(db))
    except Exception as exc:
        logger.warning(f"push coverage: subscription scan failed: {exc}")
        subscription_count = 0

    native_count = 0
    try:
        from api.browser.notifications import devices
        from api.infrastructure.notifications.dispatch import active_admin_uuids

        admins = await active_admin_uuids(db)
        native_count = len(
            await devices(db, lambda row: row.get("user_uuid") in admins)
        )
    except Exception as exc:
        logger.warning(f"push coverage: native receiver scan failed: {exc}")

    has_receivers = subscription_count + native_count > 0

    detection_enabled = False
    try:
        detection_enabled = threat_detection_configured()
    except Exception as exc:
        logger.debug(f"push coverage: detection probe failed: {exc}")

    last_prune = None
    try:
        record = await db.get(PUSH_LAST_PRUNE_KEY)
        if isinstance(record, dict):
            last_prune = record
    except Exception as exc:
        logger.debug(f"push coverage: prune flag read failed: {exc}")

    warning = ""
    if detection_enabled and not has_receivers:
        warning = _(
            "Threat detection is running, but no browser is signed up for "
            "notifications - nobody will be told about an alert."
        )
    elif last_prune and not has_receivers:
        warning = _(
            "This browser stopped receiving notifications and its registration "
            "was removed. Enable notifications again to restore alerts."
        )

    return PushCoverageResponse(
        subscriptions=subscription_count,
        native_devices=native_count,
        detection_enabled=detection_enabled,
        reachable=has_receivers,
        warning=warning,
        enrol_path=get_webpush_page_path(),
        last_prune_at=str((last_prune or {}).get("at") or ""),
    )


@push_protection_router.delete(
    "/push-protection/subscriptions/{sub_id}",
    response_model=OkResponse,
    status_code=200,
    summary="Revoke a WebPush subscription",
    responses=ADMIN_RESPONSES,
    dependencies=[Depends(rate_limit_dependency)],
)
async def delete_subscription(
    sub_id: str,
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    db = _get_db()
    key = _decode_sub_id(sub_id)
    await db.delete(key)

    await audit_logger.log_security_event(
        event_type="admin_push_subscription_revoked",
        username=current_user.username,
        severity="medium",
        details={"endpoint_hash": key.rsplit(":", 1)[-1][:8] + "..."},
    )

    return OkResponse()


@push_protection_router.post(
    "/push-protection/test-notification",
    response_model=EnqueueResponse,
    status_code=200,
    summary="Send a test push to all admin subscriptions",
    responses=ADMIN_RESPONSES,
    dependencies=[Depends(rate_limit_dependency)],
)
async def send_test_notification(
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    db = _get_db()
    try:
        target_keys = await collect_subscription_keys(db)
    except Exception as e:
        logger.error(f"Failed to scan subscriptions for test push: {e}")
        raise HTTPInternalError(detail=_("Database error")) from e

    from api.browser.notifications import enqueue_native

    title = _("GADNET test notification")
    body = _("If you can read this, push delivery is working.")
    faq_path = get_faq_page_path()
    try:
        native_count = await enqueue_native(
            db,
            predicate=await admin_only(db),
            admin_only=True,
            notification_type="test_notification",
            title=title,
            body=body,
            url=faq_path,
        )
    except Exception:
        logger.exception("Could not queue the native test notification")
        native_count = 0

    if not target_keys:
        if native_count:
            await audit_logger.log_security_event(
                event_type="admin_push_test_notification_sent",
                username=current_user.username,
                severity="low",
                details={
                    "targets_count": native_count,
                    "native_enqueued": native_count,
                },
            )
            return EnqueueResponse(enqueued=native_count, native_enqueued=native_count)
        try:
            is_admin = await admin_only(db)
            guest_count = len(
                await collect_subscription_keys(db, lambda data: not is_admin(data))
            )
        except Exception:
            guest_count = 0
        await audit_logger.log_security_event(
            event_type="admin_push_test_notification_no_targets",
            username=current_user.username,
            severity="low",
            details={"targets_count": 0, "guest_subscriptions": guest_count},
        )
        return EnqueueResponse(
            enqueued=0,
            reason="no_admin_subscriptions",
            guest_subscriptions=guest_count,
            message=_(
                'No push subscriptions for your account. Use "Enable on this '
                'device" on this page - a subscription made from the household '
                "page is stored as a guest and never receives router alerts."
            ),
        )

    job_id = secrets.token_urlsafe(12)
    target_count = len(target_keys)
    try:
        await db.set(
            f"{_PUSH_JOB_PREFIX}{job_id}",
            {"enqueued": target_count, "results": []},
            expire=_job_ttl(),
        )
    except Exception as exc:
        logger.debug(f"Could not seed push job summary: {exc}")

    await enqueue_push(
        db,
        notification_type="test_notification",
        target_keys=target_keys,
        title=title,
        body=body,
        domain=None,
        job_id=job_id,
        url=faq_path,
    )

    await audit_logger.log_security_event(
        event_type="admin_push_test_notification_sent",
        username=current_user.username,
        severity="medium",
        details={
            "targets_count": target_count,
            "native_enqueued": native_count,
            "job_id": job_id,
        },
    )

    return EnqueueResponse(
        enqueued=target_count + native_count,
        web_enqueued=target_count,
        native_enqueued=native_count,
        job_id=job_id,
    )


@push_protection_router.get(
    "/push-protection/test-notification/{job_id}",
    response_model=PushJobStatusResponse,
    summary="Check what actually happened to a test notification",
    responses=ADMIN_RESPONSES,
)
async def get_test_notification_status(
    job_id: str,
    current_user: User = Depends(get_current_user_from_request),
) -> PushJobStatusResponse:
    db = _get_db()
    try:
        summary = await db.get(f"{_PUSH_JOB_PREFIX}{job_id}") or {}
    except Exception as e:
        logger.error(f"Failed to read push job {job_id}: {e}")
        raise HTTPInternalError(detail=_("Database error")) from e
    return summarize_test_notification(summary, job_id)


def summarize_test_notification(summary: dict, job_id: str) -> PushJobStatusResponse:
    enqueued = int(summary.get("enqueued", 0) or 0)
    latest: dict[str, dict] = {}
    for entry in summary.get("results", []):
        if isinstance(entry, dict):
            key = entry.get("sub_key", "")
            if latest.get(key, {}).get("outcome") != "displayed":
                latest[key] = entry

    counts = {"accepted": 0, "displayed": 0, "failed": 0, "expired": 0}
    results: list[PushJobTargetResult] = []
    for sub_key, entry in latest.items():
        outcome = str(entry.get("outcome", ""))
        if outcome in counts:
            counts[outcome] += 1
        results.append(
            PushJobTargetResult(
                sub_id=_encode_sub_id(sub_key) if sub_key else "",
                status=entry.get("status"),
                outcome=outcome,
            )
        )

    return PushJobStatusResponse(
        job_id=job_id,
        enqueued=enqueued,
        accepted=counts["accepted"],
        displayed=counts["displayed"],
        failed=counts["failed"],
        expired=counts["expired"],
        pending=max(0, enqueued - len(latest)),
        results=results,
    )
