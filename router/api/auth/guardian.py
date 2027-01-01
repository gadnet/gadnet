#!/usr/bin/env python3

from __future__ import annotations

import hashlib
import math
import secrets
from collections import OrderedDict
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from time import monotonic
from typing import Any, Literal

from pydantic import BaseModel, Field

from ..core.config import _get_system_value
from ..core.database import db
from ..core.exceptions import StorageError
from ..infrastructure.logging.logger_factory import get_module_logger
from .security_lock import account_lock

_logger = get_module_logger(__name__)

_REQUEST_PREFIX = "guardian:unlock:"
_HISTORY_TTL = 7 * 86400 + 60
_HISTORY_BATCH_SIZE = 32
_HISTORY_CACHE_SECONDS = 1800
_HISTORY_CACHE_ACCOUNTS = 64
_history_indexes: OrderedDict[str, tuple[float, dict[str, tuple[float, float]]]] = (
    OrderedDict()
)
_PENDING_INDEX = "guardian:unlock_pending"
_GRANT_PREFIX = "guardian:grant:"
_RATE_PREFIX = "guardian:rate:"

Status = Literal["pending", "approved", "denied"]
TargetType = Literal["domain", "youtube_channel", "youtube_video", "social_handle"]
ENTRY_TARGETS: tuple[str, ...] = ("youtube_channel", "youtube_video", "social_handle")

_TARGET_SITES = {
    "youtube_channel": "youtube.com",
    "youtube_video": "youtube.com",
    "instagram": "instagram.com",
    "tiktok": "tiktok.com",
    "x": "x.com",
    "facebook": "facebook.com",
    "snapchat": "snapchat.com",
    "reddit": "reddit.com",
    "threads": "threads.net",
    "twitch": "twitch.tv",
}


class GuardianError(ValueError):

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class UnlockRequest(BaseModel):
    request_id: str
    username: str
    domain: str
    target_type: TargetType = "domain"
    target: str | None = None
    reason: str = Field(default="", max_length=200)
    source_ip: str | None = None
    status: Status = "pending"
    created_at: datetime
    decided_by: str | None = None
    decided_at: datetime | None = None
    granted_until: datetime | None = None
    revoked_at: datetime | None = None
    revoked_by: str | None = None


def _int_setting(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(_get_system_value(name, default, int))
    except (TypeError, ValueError):
        value = default
    return max(low, min(value, high))


def request_ttl_seconds() -> int:
    return _int_setting("GUARDIAN_REQUEST_TTL_SECONDS", 86400, 600, 7 * 86400)


def max_grant_minutes() -> int:
    return _int_setting("GUARDIAN_MAX_GRANT_MINUTES", 1440, 5, 7 * 1440)


def default_grant_minutes() -> int:
    return min(
        _int_setting("GUARDIAN_DEFAULT_GRANT_MINUTES", 60, 1, 7 * 1440),
        max_grant_minutes(),
    )


def requests_per_hour() -> int:
    return _int_setting("GUARDIAN_REQUESTS_PER_HOUR", 5, 1, 100)


def _grant_key(username: str, subject: str) -> str:
    digest = hashlib.sha256(subject.encode("utf-8")).hexdigest()[:16]
    return f"{_GRANT_PREFIX}{username}:{digest}"


def _entry_fold(target_type: str, target: str) -> str:
    if target_type == "youtube_video" or target.startswith("UC"):
        return target
    return target.lower()


def _subject(req: UnlockRequest) -> str:
    if req.target_type == "domain" or not req.target:
        return req.domain
    return f"{req.target_type}:{_entry_fold(req.target_type, req.target)}"


def _normalise_target(target_type: str, target: str) -> str:
    from ..network.dns_filter.entry_types import channel_aliases, normalise_entries

    if target_type not in ENTRY_TARGETS:
        raise GuardianError("invalid_target", "Unknown kind of blocked item.")
    ok, _ = normalise_entries(target_type, [(target or "").strip()[:256]])
    if not ok:
        raise GuardianError("invalid_target", "This blocked item cannot be named.")
    return channel_aliases(ok[0])[0] if target_type == "youtube_channel" else ok[0]


def _target_site(target_type: str, target: str) -> str:
    if target_type == "social_handle":
        return _TARGET_SITES.get(target.split(":", 1)[0], "")
    return _TARGET_SITES.get(target_type, "")


def target_label(req: UnlockRequest) -> str:
    if req.target_type != "domain" and req.target:
        return f"{req.target} ({req.domain})"
    return req.domain


def _normalise(domain: str) -> str:
    from ..network.dns_filter.parsers import normalize_domain

    raw = (domain or "").strip().lower()
    for prefix in ("https://", "http://"):
        raw = raw.removeprefix(prefix)
    raw = raw.split("/", 1)[0].split(":", 1)[0]
    clean = None if raw.startswith("*") else normalize_domain(raw, allow_tld=False)
    if not clean or "." not in clean:
        raise GuardianError("invalid_domain", "Enter a site name such as example.com.")
    return clean


def _parse_request(request_id: str, row: Any) -> UnlockRequest | None:
    if not isinstance(row, dict):
        return None
    try:
        return UnlockRequest(**row)
    except Exception as exc:
        _logger.warning("unreadable unlock request %s: %s", request_id, exc)
        return None


async def _load(request_id: str) -> UnlockRequest | None:
    return _parse_request(request_id, await db.get(f"{_REQUEST_PREFIX}{request_id}"))


async def _save(req: UnlockRequest) -> None:
    now = datetime.now(UTC)
    ttl = _request_retention(req, now)
    saved = False
    try:
        saved = await db.set(
            f"{_REQUEST_PREFIX}{req.request_id}",
            req.model_dump(mode="json"),
            expire=ttl,
        )
    finally:
        if not saved:
            _history_indexes.pop(req.username, None)
    if not saved:
        raise RuntimeError("Could not save the unlock request")
    if cached := _history_indexes.get(req.username):
        deadline, index = cached
        timestamp = now.timestamp()
        current = {rid: times for rid, times in index.items() if times[1] > timestamp}
        current[req.request_id] = (req.created_at.timestamp(), timestamp + ttl + 60)
        _history_indexes[req.username] = (deadline, current)


def _request_retention(req: UnlockRequest, now: datetime) -> int:
    remaining = (
        math.ceil((req.granted_until - now).total_seconds()) + 60
        if req.granted_until
        else 0
    )
    return max(request_ttl_seconds(), remaining)


async def _build_history_index(username: str) -> dict[str, tuple[float, float]]:
    index: dict[str, tuple[float, float]] = {}
    expires = datetime.now(UTC).timestamp() + _HISTORY_TTL
    async for page in db.iter_confirmed_key_batches(_REQUEST_PREFIX + "*", 100):
        for offset in range(0, len(page), 100):
            keys = page[offset : offset + 100]
            rows = await db.mget_confirmed_records(keys)
            for key, row in zip(keys, rows, strict=True):
                if not isinstance(row, dict) or row.get("username") != username:
                    continue
                rid = key[len(_REQUEST_PREFIX) :]
                req = _parse_request(rid, row)
                if req is not None and req.request_id == rid:
                    index[rid] = (req.created_at.timestamp(), expires)
    return index


async def iter_recent_requests(username: str) -> AsyncIterator[UnlockRequest]:
    try:
        async with account_lock(username):
            cached = _history_indexes.get(username)
            if cached is None or cached[0] <= monotonic():
                history = await _build_history_index(username)
                _history_indexes[username] = (
                    monotonic() + _HISTORY_CACHE_SECONDS,
                    history,
                )
            else:
                history = cached[1]
            _history_indexes.move_to_end(username)
            if len(_history_indexes) > _HISTORY_CACHE_ACCOUNTS:
                _history_indexes.popitem(last=False)
    except StorageError:
        for req in await list_requests(username=username):
            yield req
        return

    now = datetime.now(UTC).timestamp()
    request_ids = sorted(
        (rid for rid, times in history.items() if times[1] > now),
        key=lambda rid: history[rid][0],
        reverse=True,
    )
    for offset in range(0, len(request_ids), _HISTORY_BATCH_SIZE):
        batch = request_ids[offset : offset + _HISTORY_BATCH_SIZE]
        rows = await db.mget([_REQUEST_PREFIX + rid for rid in batch])
        for rid, row in zip(batch, rows, strict=True):
            req = _parse_request(rid, row)
            if req is not None and req.request_id == rid and req.username == username:
                yield req


async def create_request(
    username: str,
    domain: str,
    reason: str,
    source_ip: str | None,
    target_type: str | None = "domain",
    target: str | None = None,
) -> tuple[UnlockRequest, bool]:
    entry: str | None = None
    if target_type in ("domain", "", None):
        target_type = "domain"
        clean = _normalise(domain)
    else:
        entry = _normalise_target(target_type, target or "")
        site = _target_site(target_type, entry)
        try:
            clean = _normalise(domain) if domain else site
        except GuardianError:
            clean = site
        if not clean:
            raise GuardianError("invalid_target", "This blocked item cannot be named.")
    reason = (reason or "").strip()[:200]
    async with account_lock(username):
        return await _create_request(
            username, clean, reason, source_ip, target_type, entry
        )


async def _create_request(
    username: str,
    domain: str,
    reason: str,
    source_ip: str | None,
    target_type: str,
    entry: str | None,
) -> tuple[UnlockRequest, bool]:
    for existing in await list_requests(status="pending", username=username):
        if existing.target_type != target_type:
            continue
        if entry is None:
            if existing.domain == domain:
                return existing, False
        elif _entry_fold(target_type, existing.target or "") == _entry_fold(
            target_type, entry
        ):
            return existing, False

    bucket = datetime.now(UTC).strftime("%Y%m%d%H")
    counter_key = f"{_RATE_PREFIX}{username}:{bucket}"
    count = await db.incr(counter_key)
    if count == 1:
        await db.expire(counter_key, 3700)
    if count is not None and count > requests_per_hour():
        raise GuardianError(
            "rate_limited", "Too many requests this hour. Try again later."
        )

    req = UnlockRequest(
        request_id=secrets.token_hex(8),
        username=username,
        domain=domain,
        target_type=target_type,
        target=entry,
        reason=reason,
        source_ip=source_ip,
        created_at=datetime.now(UTC),
    )
    await _save(req)
    await db.sadd(_PENDING_INDEX, req.request_id)
    return req, True


async def list_requests(
    status: Status | None = None, username: str | None = None
) -> list[UnlockRequest]:
    out: list[UnlockRequest] = []
    if status == "pending":
        ids = sorted(str(i) for i in (await db.smembers(_PENDING_INDEX) or []))
        stale = []
        for offset in range(0, len(ids), 100):
            batch = ids[offset : offset + 100]
            rows = await db.mget([_REQUEST_PREFIX + rid for rid in batch])
            for rid, row in zip(batch, rows, strict=True):
                req = _parse_request(rid, row)
                if req is None or req.status != "pending":
                    stale.append(rid)
                elif username is None or req.username == username:
                    out.append(req)
        if stale:
            await db.srem(_PENDING_INDEX, *stale)
    else:
        cursor = 0
        while True:
            cursor, keys = await db.scan(
                cursor=cursor, match=f"{_REQUEST_PREFIX}*", count=100
            )
            rows = await db.mget(keys)
            for key, row in zip(keys, rows, strict=True):
                if username is not None and (
                    not isinstance(row, dict) or row.get("username") != username
                ):
                    continue
                req = _parse_request(key[len(_REQUEST_PREFIX) :], row)
                if req and (status is None or req.status == status):
                    out.append(req)
            if cursor == 0:
                break
    out.sort(key=lambda r: r.created_at, reverse=True)
    return out


async def pending_request_count(username: str) -> int:
    identifiers = list(await db.smembers_confirmed(_PENDING_INDEX, primary_only=True))
    count = 0
    for offset in range(0, len(identifiers), 100):
        batch = identifiers[offset : offset + 100]
        rows = await db.mget_primary([f"{_REQUEST_PREFIX}{item}" for item in batch])
        for item, row in zip(batch, rows, strict=True):
            if row is None:
                continue
            if not isinstance(row, dict):
                raise ValueError("Invalid guardian request record")
            if row.get("username") != username:
                continue
            request = UnlockRequest.model_validate(row)
            if request.request_id != item:
                raise ValueError("Guardian request does not match the pending index")
            if request.status == "pending":
                count += 1
    return count


async def decide(
    request_id: str, approve: bool, decided_by: str, minutes: int | None = None
) -> UnlockRequest:
    req = await _load(request_id)
    if req is None:
        raise GuardianError("not_found", "Request not found or expired.")
    async with account_lock(req.username):
        return await _decide_pending(request_id, approve, decided_by, minutes)


async def _decide_pending(
    request_id: str, approve: bool, decided_by: str, minutes: int | None
) -> UnlockRequest:
    req = await _load(request_id)
    if req is None:
        raise GuardianError("not_found", "Request not found or expired.")
    if req.status != "pending":
        raise GuardianError("not_pending", "This request was already decided.")

    now = datetime.now(UTC)
    req.decided_by = decided_by
    req.decided_at = now
    if approve:
        limit = max_grant_minutes()
        minutes = default_grant_minutes() if minutes is None else int(minutes)
        if minutes < 1 or minutes > limit:
            raise GuardianError(
                "invalid_minutes", f"Choose between 1 and {limit} minutes."
            )
        req.status = "approved"
        req.granted_until = now + timedelta(minutes=minutes)
        grant = {
            "username": req.username,
            "domain": req.domain,
            "until": req.granted_until.isoformat(),
            "request_id": req.request_id,
        }
        if req.target_type != "domain" and req.target:
            grant["target_type"] = req.target_type
            grant["target"] = req.target
        await db.set(
            _grant_key(req.username, _subject(req)), grant, expire=minutes * 60
        )
    else:
        req.status = "denied"
    await _save(req)
    await db.srem(_PENDING_INDEX, req.request_id)
    return req


async def grant_is_active(req: UnlockRequest) -> bool:
    if req.status != "approved" or req.revoked_at or not req.granted_until:
        return False
    if req.granted_until <= datetime.now(UTC):
        return False
    row = await db.get(_grant_key(req.username, _subject(req)))
    return isinstance(row, dict) and row.get("request_id") == req.request_id


async def change_grant(
    request_id: str, decided_by: str, *, extra_minutes: int | None = None
) -> UnlockRequest:
    req = await _load(request_id)
    if req is None:
        raise GuardianError("not_found", "Request not found or expired.")
    async with account_lock(req.username):
        req = await _load(request_id)
        if req is None:
            raise GuardianError("not_found", "Request not found or expired.")
        if not await grant_is_active(req):
            raise GuardianError("not_active", "This approval is no longer active.")
        key = _grant_key(req.username, _subject(req))
        now = datetime.now(UTC)
        if extra_minutes is None:
            await db.delete(key)
            remaining = await db.get(key)
            if (
                isinstance(remaining, dict)
                and remaining.get("request_id") == request_id
            ):
                raise RuntimeError("Could not revoke the approval")
            req.revoked_at = now
            req.revoked_by = decided_by
            req.granted_until = now
        else:
            limit = max_grant_minutes()
            if (
                isinstance(extra_minutes, bool)
                or not isinstance(extra_minutes, int)
                or extra_minutes < 1
            ):
                raise GuardianError(
                    "invalid_minutes", f"Choose between 1 and {limit} minutes."
                )
            until = req.granted_until + timedelta(minutes=extra_minutes)
            if until > now + timedelta(minutes=limit):
                raise GuardianError(
                    "invalid_minutes",
                    f"An approval may have at most {limit} minutes left.",
                )
            row = await db.get(key)
            if not isinstance(row, dict) or row.get("request_id") != request_id:
                raise GuardianError("not_active", "This approval is no longer active.")
            row = {**row, "until": until.isoformat()}
            if not await db.set(
                key, row, expire=max(1, math.ceil((until - now).total_seconds()))
            ):
                raise RuntimeError("Could not extend the approval")
            req.granted_until = until
        await _save(req)
        return req


def _is_entry_grant(row: dict) -> bool:
    return row.get("target_type") not in (None, "", "domain")


def _grant_expiry(row: dict) -> datetime:
    expires = datetime.fromisoformat(row["until"])
    if expires.utcoffset() is None:
        raise ValueError("Guardian grant expiry requires a time zone")
    return expires


async def active_domain_grant(
    username: str, domain: str
) -> tuple[str, datetime] | None:
    from ..network.dns_filter.domain_lookup import _suffixes

    candidates = _suffixes(domain)[:-1]
    rows = await db.mget_primary(
        [_grant_key(username, suffix) for suffix in candidates]
    )
    now = datetime.now(UTC)
    matches = []
    for suffix, row in zip(candidates, rows, strict=True):
        if row is None:
            continue
        if (
            not isinstance(row, dict)
            or row.get("username") != username
            or row.get("domain") != suffix
            or _is_entry_grant(row)
        ):
            raise ValueError("Guardian grant record does not match the domain lookup")
        expires = _grant_expiry(row)
        if expires > now:
            matches.append((suffix, expires))
    return max(matches, key=lambda match: match[1], default=None)


async def active_grants(*, require_complete: bool = False) -> dict[str, set[str]]:
    from ..core.config import IS_DEVELOPMENT, IS_WINDOWS

    grants: dict[str, set[str]] = {}
    primary_only = require_complete and not (IS_DEVELOPMENT or IS_WINDOWS)
    read = db.mget_confirmed_records if require_complete else db.mget
    if primary_only:
        read = db.mget_primary
    async for keys in _grant_key_batches(
        require_complete=require_complete, primary_only=primary_only
    ):
        for offset in range(0, len(keys), 100):
            batch = keys[offset : offset + 100]
            rows = await read(batch)
            for _, row in zip(batch, rows, strict=require_complete):
                if (
                    isinstance(row, dict)
                    and row.get("username")
                    and row.get("domain")
                    and not _is_entry_grant(row)
                ):
                    grants.setdefault(row["username"], set()).add(row["domain"])
    return grants


async def _grant_key_batches(
    *,
    require_complete: bool,
    primary_only: bool,
    pattern: str = f"{_GRANT_PREFIX}*",
    scan_count: int = 200,
) -> AsyncIterator[list[str]]:
    if require_complete and not primary_only:
        async for keys in db.iter_confirmed_key_batches(pattern, scan_count):
            yield keys
        return
    cursor = 0
    visited: set[int] = set()
    scan = db.scan_primary if primary_only else db.scan
    while True:
        if require_complete:
            if cursor in visited:
                raise RuntimeError("Guardian grant scan repeated a cursor")
            visited.add(cursor)
        cursor, keys = await scan(cursor=cursor, match=pattern, count=scan_count)
        yield keys
        if cursor == 0:
            return


async def active_grant_counts(username: str) -> tuple[int, int, datetime | None]:
    escaped = username.translate(
        str.maketrans({char: f"\\{char}" for char in "\\*?[]"})
    )
    pattern = f"{_GRANT_PREFIX}{escaped}:*"
    seen: set[str] = set()
    expiries: dict[str, list[datetime]] = {"domain": [], "entry": []}
    async for keys in _grant_key_batches(
        require_complete=True, primary_only=True, pattern=pattern, scan_count=2000
    ):
        batch = list(dict.fromkeys(key for key in keys if key not in seen))
        seen.update(batch)
        for row in await db.mget_primary(batch):
            if row is None:
                continue
            if not isinstance(row, dict):
                raise ValueError("Invalid guardian grant record")
            if row.get("username") != username:
                continue
            if not row.get("domain"):
                raise ValueError("Missing guardian grant domain")
            entry = _is_entry_grant(row)
            if entry and (
                row["target_type"] not in ENTRY_TARGETS or not row.get("target")
            ):
                raise ValueError("Invalid guardian entry grant")
            expiries["entry" if entry else "domain"].append(_grant_expiry(row))
    now = datetime.now(UTC)
    domains = [expiry for expiry in expiries["domain"] if expiry > now]
    entries = [expiry for expiry in expiries["entry"] if expiry > now]
    return len(domains), len(entries), min(domains + entries, default=None)


async def grants_for(
    username: str, *, primary_only: bool = False
) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    escaped = username.translate(
        str.maketrans({char: f"\\{char}" for char in "\\*?[]"})
    )
    read = db.mget_primary if primary_only else db.mget
    async for keys in _grant_key_batches(
        require_complete=primary_only,
        primary_only=primary_only,
        pattern=f"{_GRANT_PREFIX}{escaped}:*",
        scan_count=100,
    ):
        rows = await read(keys) if keys else []
        for row in rows:
            if (
                isinstance(row, dict)
                and row.get("username") == username
                and row.get("domain")
            ):
                view = {
                    "domain": str(row["domain"]),
                    "until": str(row.get("until") or ""),
                }
                if primary_only:
                    view["request_id"] = str(row.get("request_id") or "")
                if _is_entry_grant(row) and row.get("target"):
                    view["target_type"] = str(row["target_type"])
                    view["target"] = str(row["target"])
                out.append(view)
    out.sort(key=lambda g: g["until"])
    return out


async def entry_grant_holders() -> dict[str, set[str]]:
    holders: dict[str, set[str]] = {}
    cursor = 0
    while True:
        cursor, keys = await db.scan(
            cursor=cursor, match=f"{_GRANT_PREFIX}*", count=200
        )
        rows = await db.mget(keys) if keys else []
        for row in rows:
            if (
                isinstance(row, dict)
                and row.get("username")
                and _is_entry_grant(row)
                and row.get("target")
            ):
                holders.setdefault(row["username"], set()).add(
                    f"{row['target_type']}:{row['target']}"
                )
        if cursor == 0:
            break
    return holders


async def active_entry_grants(username: str) -> list[dict[str, str]]:
    return [
        {"type": g["target_type"], "value": g["target"]}
        for g in await grants_for(username)
        if g.get("target_type") in ENTRY_TARGETS and g.get("target")
    ]


async def notify_guardians(req: UnlockRequest) -> None:
    try:
        from ..infrastructure.notifications.dispatch import notify_admins

        await notify_admins(
            db,
            notification_type="guardian_unlock_request",
            title="Unlock request",
            body=f"{req.username} asks to open {target_label(req)}",
            url="/admin/users#guardian",
        )
    except Exception as exc:
        _logger.warning("guardian push for %s failed: %s", req.request_id, exc)


def request_view(req: UnlockRequest) -> dict[str, Any]:
    return req.model_dump(mode="json")


def member_request_view(req: UnlockRequest) -> dict[str, Any]:
    return req.model_dump(
        mode="json",
        include={
            "request_id",
            "domain",
            "target_type",
            "target",
            "reason",
            "status",
            "created_at",
            "decided_at",
            "granted_until",
        },
    )
