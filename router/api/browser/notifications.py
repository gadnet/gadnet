from __future__ import annotations

import re
import secrets
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote, urlsplit

PREFIX = "browser:notification:"
INDEX = "browser:notification_index:"
DEVICE = "browser:notification_device:"
RECEIPT = "browser:notification_receipt:"
ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
TITLE_MAX = 160
BODY_MAX = 4000
PAGE_SIZE = 50
_INBOX_READ_BATCH_SIZE = 100
_DEVICE_TOUCH_SECONDS = 60
SOUNDS = ("system", "soft", "alert", "silent")
CLIENT_SETTINGS: dict[str, tuple[str, str, bool | str]] = {
    "notifications": (
        "BROWSER_NOTIFY_ENABLED_DEFAULT",
        "BROWSER_NOTIFY_ENABLED_LOCKED",
        True,
    ),
    "notificationBackground": (
        "BROWSER_NOTIFY_BACKGROUND_DEFAULT",
        "BROWSER_NOTIFY_BACKGROUND_LOCKED",
        True,
    ),
    "notificationAutostart": (
        "BROWSER_NOTIFY_AUTOSTART_DEFAULT",
        "BROWSER_NOTIFY_AUTOSTART_LOCKED",
        True,
    ),
    "notificationInfoSound": (
        "BROWSER_NOTIFY_INFO_SOUND",
        "BROWSER_NOTIFY_INFO_LOCKED",
        "system",
    ),
    "notificationAlertSound": (
        "BROWSER_NOTIFY_ALERT_SOUND",
        "BROWSER_NOTIFY_ALERT_LOCKED",
        "alert",
    ),
}


def _bounded(key: str, default: int, low: int, high: int) -> int:
    from api.core.config import _get_system_value

    value = _get_system_value(key, default, int)
    return min(high, max(low, value if isinstance(value, int) else default))


def enabled() -> bool:
    from api.core.config import _get_system_value

    return bool(_get_system_value("BROWSER_NOTIFICATIONS_ENABLED", True, bool))


def message_ttl() -> int:
    return _bounded(
        "BROWSER_NOTIFICATION_TTL_SECONDS", 7 * 24 * 3600, 3600, 30 * 24 * 3600
    )


def max_pending() -> int:
    return _bounded("BROWSER_NOTIFICATION_MAX_PENDING", 200, 10, 500)


def coalesce_seconds() -> int:
    return _bounded("BROWSER_NOTIFICATION_COALESCE_SECONDS", 60, 0, 300)


def device_ttl() -> int:
    return 24 * 3600 * _bounded("BROWSER_NOTIFICATION_DEVICE_TTL_DAYS", 90, 1, 365)


def poll_seconds() -> int:
    return _bounded("BROWSER_NOTIFICATION_POLL_SECONDS", 5, 5, 300)


def client_settings() -> dict[str, Any]:
    from api.core.config import _get_system_value

    defaults: dict[str, Any] = {}
    locked: list[str] = []
    for name, (key, lock_key, builtin) in CLIENT_SETTINGS.items():
        if isinstance(builtin, bool):
            value: Any = bool(_get_system_value(key, builtin, bool))
        else:
            value = str(_get_system_value(key, builtin) or builtin)
            if value not in SOUNDS:
                value = builtin
        defaults[name] = value
        if _get_system_value(lock_key, False, bool):
            locked.append(name)
    return {
        "enabled": enabled(),
        "poll_seconds": poll_seconds(),
        "defaults": defaults,
        "locked": locked,
    }


_device_touched: dict[str, float] = {}


async def touch_device(db: Any, session_id: str) -> None:
    now_mono = time.monotonic()
    if _device_touched.get(session_id, 0.0) > now_mono:
        return
    if len(_device_touched) > 4096:
        _device_touched.clear()
    _device_touched[session_id] = now_mono + _DEVICE_TOUCH_SECONDS
    key = DEVICE + session_id
    device = await db.get(key) or {}
    now = datetime.now(UTC)
    try:
        last = datetime.fromisoformat(str(device.get("last_seen_at")))
    except ValueError:
        last = None
    if last is not None and (now - last).total_seconds() < _DEVICE_TOUCH_SECONDS:
        return
    device["last_seen_at"] = now.isoformat()
    await db.set(key, device, expire=device_ttl())


async def purge_session(db: Any, session_id: str) -> None:
    for mid in await db.smembers(INDEX + session_id) or []:
        await db.delete(f"{PREFIX}{session_id}:{mid}")
    await db.delete(INDEX + session_id)
    await db.delete(DEVICE + session_id)
    await db.delete_pattern(f"{RECEIPT}{session_id}:*")


async def active_user(db: Any, user_uuid: str) -> dict | None:
    from api.core.database_keys import DatabaseKeys

    if not user_uuid:
        return None
    row = await db.get(DatabaseKeys.user_key_by_uuid(user_uuid))
    if (
        isinstance(row, dict)
        and row.get("is_active")
        and str(row.get("uuid") or "") == user_uuid
    ):
        return row
    return None


async def active_users(db: Any, *, primary_only: bool = False) -> dict[str, dict]:
    if primary_only:
        scan, read = db.scan_primary, db.mget_primary
    else:
        scan, read = db.scan, db.mget
    out: dict[str, dict] = {}
    cursor = 0
    while True:
        cursor, keys = await scan(cursor=cursor, match="users:*", count=100)
        rows = await read(list(keys)) if keys else []
        if primary_only and len(rows) != len(keys):
            raise RuntimeError("Incomplete primary account batch")
        for row in rows:
            if isinstance(row, dict) and row.get("is_active") and row.get("uuid"):
                out[str(row["uuid"])] = row
        if cursor == 0:
            return out


def is_admin(row: dict) -> bool:
    roles = row.get("roles") or []
    return bool(row.get("is_admin")) or (
        isinstance(roles, (list, tuple)) and "admin" in roles
    )


def click_path_for_user(
    path: str | None, user: dict, *, admin_only: bool = False
) -> str:
    from api.infrastructure.notifications.dispatch import safe_click_path

    safe = safe_click_path(path)
    if safe:
        decoded = unquote(urlsplit(safe).path)
        if (decoded == "/admin" or decoded.startswith("/admin/")) and not is_admin(
            user
        ):
            return "/member/"
        return safe
    return "/admin/" if admin_only and is_admin(user) else "/member/"


async def devices(db: Any, predicate) -> list[dict]:
    users = await active_users(db)
    out = []
    cursor = 0
    while True:
        cursor, keys = await db.scan(
            cursor=cursor, match="browser:session:*", count=100
        )
        sessions = await db.mget(list(keys)) if keys else []
        candidates = [
            row
            for row in sessions
            if isinstance(row, dict)
            and not row.get("revoked")
            and row.get("session_id")
            and str(row.get("user_uuid") or "") in users
        ]
        if candidates:
            receivers = await db.mget(
                [DEVICE + str(row["session_id"]) for row in candidates]
            )
            candidates = [
                row
                for row, receiver in zip(candidates, receivers, strict=True)
                if isinstance(receiver, dict)
            ]
        seen_rows = (
            await db.mget(
                [f"browser:session_seen:{row['session_id']}" for row in candidates]
            )
            if candidates
            else []
        )
        for row, seen in zip(candidates, seen_rows, strict=True):
            target = dict(row)
            target["client_ip"] = (
                (seen.get("ip") if isinstance(seen, dict) else None)
                or row.get("last_seen_ip")
                or row.get("ip")
            )
            if predicate(target):
                out.append(target)
        if cursor == 0:
            return out


async def pending(db: Any, session: dict, *, users: dict | None = None) -> list[dict]:
    sid = session["session_id"]
    if session.get("revoked") or not enabled():
        return []
    members = await db.smembers(INDEX + sid)
    if not members:
        return []
    user_uuid = str(session.get("user_uuid") or "")
    user = (
        users.get(user_uuid) if users is not None else await active_user(db, user_uuid)
    )
    if not user:
        return []
    message_ids = list(filter(ID_RE.fullmatch, map(str, members)))
    index_key = INDEX + sid
    key_prefix = f"{PREFIX}{sid}:"
    admin = is_admin(user)
    rows = []
    for offset in range(0, len(message_ids), _INBOX_READ_BATCH_SIZE):
        batch = message_ids[offset : offset + _INBOX_READ_BATCH_SIZE]
        keys = [key_prefix + mid for mid in batch]
        for mid, key, row in zip(batch, keys, await db.mget(keys), strict=True):
            if not row or (row.get("admin_only") and not admin):
                await db.srem(index_key, mid)
                if row:
                    await db.delete(key)
                continue
            rows.append(
                {
                    **row,
                    "url": click_path_for_user(
                        row.get("url"), user, admin_only=row.get("admin_only", False)
                    ),
                }
            )
    return sorted(rows, key=lambda r: (r["created_at"], r["id"]))


async def enqueue_native(
    db: Any,
    *,
    predicate,
    title: str,
    body: str,
    notification_type: str,
    admin_only: bool = False,
    level: str | None = None,
    subject_users: frozenset[str] = frozenset(),
    **extra,
) -> int:
    from api.infrastructure.logging.logger_factory import get_module_logger
    from api.infrastructure.notifications.dispatch import safe_click_path

    if not enabled():
        return 0
    targets = await devices(db, predicate)
    users = await active_users(db)
    mid = secrets.token_urlsafe(18)
    level = level or (
        "alert"
        if extra.get("severity") in {"high", "critical"}
        or notification_type in {"security", "warning", "error", "fraud_alert"}
        else "info"
    )
    message = {
        "id": mid,
        "type": notification_type[:64],
        "title": title[:TITLE_MAX],
        "body": body[:BODY_MAX],
        "level": "alert" if level == "alert" else "info",
        "created_at": datetime.now(UTC).isoformat(),
        "admin_only": admin_only,
    }
    queued = 0
    ttl = message_ttl()
    limit = max_pending()
    duplicate_window = coalesce_seconds()
    for session in targets:
        sid = session["session_id"]
        guarded = dict(message)
        if (
            notification_type == "fraud_alert"
            and session.get("client_ip") != extra.get("client_ip")
            and str(session.get("user_uuid") or "") not in subject_users
        ):
            guarded["admin_only"] = True
        guarded["url"] = safe_click_path(extra.get("url")) or ""
        previous = await pending(db, session, users=users)
        duplicate = False
        now = datetime.fromisoformat(message["created_at"])
        for row in previous:
            try:
                age = (now - datetime.fromisoformat(row["created_at"])).total_seconds()
            except (KeyError, TypeError, ValueError):
                continue
            if 0 <= age < duplicate_window and all(
                row.get(key) == guarded[key]
                for key in ("type", "title", "body", "level", "admin_only", "url")
            ):
                duplicate = True
                break
        if duplicate and len(previous) <= limit:
            queued += 1
            continue
        keep_new = True
        if len(previous) >= limit:
            candidates = sorted(
                [*previous, guarded],
                key=lambda row: (row["level"] == "alert", row["created_at"], row["id"]),
            )
            removed = len(previous) - limit + 1
            for old in candidates[:removed]:
                if old["id"] == mid:
                    keep_new = False
                    continue
                await db.delete(f"{PREFIX}{sid}:{old['id']}")
                await db.srem(INDEX + sid, old["id"])
            get_module_logger(__name__).warning(
                "Native notification backlog trimmed: dropped=%d limit=%d",
                removed,
                limit,
            )
        if not keep_new:
            continue
        await db.set(f"{PREFIX}{sid}:{mid}", guarded, expire=ttl)
        await db.sadd(INDEX + sid, mid)
        await db.expire(INDEX + sid, ttl)
        queued += 1
    return queued


async def acknowledge(db: Any, session: dict, ids: list[str]) -> int:
    sid = session["session_id"]
    count = 0
    for mid in ids[:PAGE_SIZE]:
        if not ID_RE.fullmatch(mid):
            continue
        key = f"{PREFIX}{sid}:{mid}"
        if await db.get(key):
            await db.set(
                f"{RECEIPT}{sid}:{mid}",
                {"displayed_at": datetime.now(UTC).isoformat()},
                expire=message_ttl(),
            )
            await db.delete(key)
            count += 1
        await db.srem(INDEX + sid, mid)
    if count:
        device = await db.get(DEVICE + sid) or {}
        device["last_displayed_at"] = datetime.now(UTC).isoformat()
        device["displayed"] = int(device.get("displayed", 0)) + count
        await db.set(DEVICE + sid, device, expire=device_ttl())
    return count
