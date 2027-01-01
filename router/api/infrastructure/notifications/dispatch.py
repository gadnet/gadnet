from __future__ import annotations

import logging
import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote, urlsplit

logger = logging.getLogger(__name__)

SUBSCRIPTION_PREFIX = "push_subscription:"
PUSH_QUEUE_KEY = "push_queue"


def delivery_key(subscription_key: str) -> str:
    return f"push_delivery:{subscription_key[len(SUBSCRIPTION_PREFIX):]}"


_SAFE_PATH_RE = re.compile(r"^/(?!/)[A-Za-z0-9\-._~!$&'()*+,;=:@/%?=&#]{0,255}$")


def safe_click_path(url: str | None) -> str | None:
    if not url:
        return None
    candidate = str(url).strip()
    if not candidate or ".." in candidate or "\\" in candidate:
        return None
    if not _SAFE_PATH_RE.match(candidate):
        return None
    decoded = unquote(urlsplit(candidate).path)
    if ".." in decoded or "\\" in decoded or decoded.startswith("//"):
        return None
    return candidate


SubscriptionPredicate = Callable[[dict[str, Any]], bool]


def _is_admin_record(row: Any) -> bool:
    if not isinstance(row, dict) or not row.get("is_active", False):
        return False
    roles = row.get("roles") or []
    return bool(row.get("is_admin", False)) or (
        isinstance(roles, list | tuple) and "admin" in roles
    )


async def active_admin_records(db: Any) -> list[dict[str, Any]]:
    admins: list[dict[str, Any]] = []
    cursor = 0
    while True:
        cursor, keys = await db.scan(cursor=cursor, match="users:*", count=100)
        if keys:
            for row in await db.mget(list(keys)):
                if _is_admin_record(row):
                    admins.append(row)
        if cursor == 0:
            break
    return admins


async def active_admin_uuids(db: Any) -> frozenset[str]:
    try:
        records = await active_admin_records(db)
    except Exception:  # noqa: BLE001
        logger.exception("Could not resolve admin accounts for push targeting")
        return frozenset()
    return frozenset(str(r["uuid"]) for r in records if r.get("uuid"))


def admin_subscriptions(admins: frozenset[str]) -> SubscriptionPredicate:

    def _predicate(data: dict[str, Any]) -> bool:
        return str(data.get("user_uuid", "") or "") in admins

    return _predicate


async def admin_only(db: Any) -> SubscriptionPredicate:
    return admin_subscriptions(await active_admin_uuids(db))


def threat_detection_configured() -> bool:
    from ...core.config import _get_system_value

    anomaly = (
        str(_get_system_value("ANOMALY_DETECTION_ENABLED", "true")).strip().lower()
    )
    ips = str(_get_system_value("IPS_ENFORCEMENT_MODE", "dry_run")).strip().lower()
    return anomaly in ("true", "1", "yes", "on") or ips != "off"


def admin_or_source_ip(admins: frozenset[str], source_ip: str) -> SubscriptionPredicate:
    is_admin = admin_subscriptions(admins)

    def _predicate(data: dict[str, Any]) -> bool:
        if is_admin(data):
            return True
        return str(data.get("client_ip", "") or "") == source_ip

    return _predicate


def admin_source_ip_or_users(
    admins: frozenset[str], source_ip: str, users: frozenset[str]
) -> SubscriptionPredicate:
    base = (
        admin_or_source_ip(admins, source_ip)
        if source_ip
        else admin_subscriptions(admins)
    )

    def _predicate(data: dict[str, Any]) -> bool:
        return base(data) or str(data.get("user_uuid", "") or "") in users

    return _predicate


async def collect_subscription_keys(
    db: Any,
    predicate: SubscriptionPredicate | None = None,
) -> list[str]:
    if predicate is None:
        predicate = await admin_only(db)
    target_keys: list[str] = []
    cursor = 0
    while True:
        cursor, keys = await db.scan(
            cursor=cursor, match=f"{SUBSCRIPTION_PREFIX}*", count=100
        )
        for key, data in zip(keys, await db.mget(list(keys)), strict=False):
            if not data:
                continue
            try:
                if predicate(data):
                    target_keys.append(key)
            except Exception:  # pragma: no cover
                logger.exception("Subscription predicate failed for %s", key)
        if cursor == 0:
            break
    return target_keys


async def enqueue_push(
    db: Any,
    *,
    notification_type: str,
    target_keys: list[str],
    title: str,
    body: str,
    **extra: Any,
) -> int:
    if not target_keys:
        return 0

    job: dict[str, Any] = {
        "type": notification_type,
        "target_keys": target_keys,
        "title": title,
        "body": body,
        "timestamp": datetime.now(UTC).isoformat(),
    }
    for key, value in extra.items():
        if key in job:
            logger.warning(
                "Refusing to let extra field %r overwrite the job shape", key
            )
            continue
        if key == "url":
            safe = safe_click_path(value)
            if safe is None:
                logger.warning(
                    "Dropping unsafe notification url %r for %s",
                    value,
                    notification_type,
                )
                continue
            value = safe
        job[key] = value

    await db.rpush(PUSH_QUEUE_KEY, job)
    return len(target_keys)


async def notify_admins(
    db: Any,
    *,
    notification_type: str,
    title: str,
    body: str,
    alert_id: str | None = None,
    **extra: Any,
) -> int:
    return await notify_targets(
        db,
        predicate=await admin_only(db),
        admin_only_message=True,
        notification_type=notification_type,
        title=title,
        body=body,
        alert_id=alert_id,
        **extra,
    )


def admin_alert_suppressed(alert_id: str | None, notification_type: str) -> bool:
    from .alert_catalog import alert_enabled, resolve_alert_id

    resolved = resolve_alert_id(alert_id, notification_type)
    if resolved is None or alert_enabled(resolved):
        return False
    logger.debug("Admin alert %s switched off; not notifying", resolved)
    return True


async def notify_targets(
    db: Any,
    *,
    predicate: SubscriptionPredicate,
    notification_type: str,
    title: str,
    body: str,
    admin_only_message: bool = False,
    alert_id: str | None = None,
    subject_users: frozenset[str] = frozenset(),
    **extra: Any,
) -> int:
    from api.browser.notifications import enqueue_native

    from .alert_catalog import alert_level, resolve_alert_id

    resolved_alert = resolve_alert_id(alert_id, notification_type)
    if resolved_alert is not None:
        extra.setdefault("alert", resolved_alert)
        if admin_only_message:
            level = alert_level(resolved_alert)
            if level == "off":
                logger.debug(
                    "Admin alert %s switched off; not notifying", resolved_alert
                )
                return 0
            extra["level"] = level

    try:
        native = await enqueue_native(
            db,
            predicate=predicate,
            title=title,
            body=body,
            notification_type=notification_type,
            admin_only=admin_only_message,
            subject_users=subject_users,
            **extra,
        )
    except Exception:
        logger.exception("Native notification enqueue failed")
        native = 0
    preview = body.encode("utf-8")[:2400].decode("utf-8", "ignore")
    if preview != body:
        preview += "…"
    try:
        web = await enqueue_push(
            db,
            target_keys=await collect_subscription_keys(db, predicate),
            notification_type=notification_type,
            title=title,
            body=preview,
            **extra,
        )
    except Exception:
        logger.exception("Web Push enqueue failed")
        web = 0
    return native + web


COOLDOWN_PREFIX = "notify:cooldown:"
HOURLY_COUNTER_PREFIX = "notify:hourly:"
_HOURLY_COUNTER_TTL = 3700


def _notify_limits() -> tuple[int, int]:
    from api.core.config import _get_system_value

    def _int(name: str, default: int, floor: int) -> int:
        try:
            return max(floor, int(_get_system_value(name, str(default))))
        except (TypeError, ValueError):
            return default

    return (
        _int("NOTIFY_MAX_PER_HOUR", 50, 0),
        _int("NOTIFY_DEFAULT_COOLDOWN_SEC", 3600, 0),
    )


async def _suppressed_by_cooldown(db: Any, event_key: str, seconds: int) -> bool:
    if seconds <= 0:
        return False
    try:
        fresh = await db.set_nx(f"{COOLDOWN_PREFIX}{event_key}", "1", expire=seconds)
        return not fresh
    except Exception:  # noqa: BLE001
        logger.debug("Cooldown check failed for %s; notifying anyway", event_key)
        return False


async def _over_hourly_ceiling(db: Any, severity: str) -> bool:
    max_per_hour, _ = _notify_limits()
    if max_per_hour <= 0 or severity == "critical":
        return False

    bucket = f"{HOURLY_COUNTER_PREFIX}{int(datetime.now(UTC).timestamp() // 3600)}"
    try:
        count = await db.incr(bucket)
        if count == 1:
            await db.expire(bucket, _HOURLY_COUNTER_TTL)
    except Exception:  # noqa: BLE001
        return False

    if count is None or count <= max_per_hour:
        return False

    try:
        from api.infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="notification_rate_limited",
            username="notification_system",
            details={
                "sent_this_hour": count,
                "max_per_hour": max_per_hour,
                "severity": severity,
            },
            severity="medium",
        )
    except Exception:  # noqa: BLE001
        logger.warning("Hourly notification ceiling hit but could not be audited")
    logger.warning(
        "Notification ceiling reached (%d/%d this hour); suppressing",
        count,
        max_per_hour,
    )
    return True


async def notify_threat(
    db: Any,
    *,
    event_key: str,
    notification_type: str,
    title: str,
    body: str,
    severity: str = "high",
    cooldown_seconds: int | None = None,
    alert_id: str | None = None,
    **extra: Any,
) -> int:
    severity = str(severity or "").strip().lower()
    if admin_alert_suppressed(alert_id, notification_type):
        return 0
    _, default_cooldown = _notify_limits()
    cooldown = default_cooldown if cooldown_seconds is None else cooldown_seconds

    if severity != "critical" and await _suppressed_by_cooldown(
        db, event_key, cooldown
    ):
        logger.debug("Threat notification suppressed by cooldown: %s", event_key)
        return 0

    if await _over_hourly_ceiling(db, severity):
        return 0

    return await notify_admins(
        db,
        notification_type=notification_type,
        title=title,
        body=body,
        severity=severity,
        tag=event_key,
        alert_id=alert_id,
        **extra,
    )


async def notify_admin_alert(
    alert_id: str,
    *,
    event_key: str,
    title: str,
    body: str,
    severity: str = "medium",
    cooldown_seconds: int | None = None,
    url: str | None = None,
    db: Any = None,
) -> int:
    try:
        if db is None:
            from api.core.database import db as _db

            db = _db
        extra: dict[str, Any] = {"url": url} if url else {}
        return await notify_threat(
            db,
            event_key=f"{alert_id}:{event_key}",
            notification_type=alert_id,
            title=title,
            body=body,
            severity=severity,
            cooldown_seconds=cooldown_seconds,
            alert_id=alert_id,
            **extra,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Admin alert %s could not be sent: %r", alert_id, exc)
        return 0
