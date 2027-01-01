from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import secrets
import time
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from typing import Any, get_args

from pydantic import ValidationError

from ..core.config import WPAgentConfig
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger
from .errors import (
    WPAgentForbiddenError,
    WPAgentNotFoundError,
    WPAgentStorageError,
    WPAgentValidationError,
)
from .models import (
    AgentAlertRecord,
    EnrollTokenRecord,
    OpenCondition,
    Severity,
    SitePosture,
    StoredInventory,
    StoredPosture,
    StoredSitePosture,
    WPAgentRecord,
)

_logger = get_module_logger(__name__)

_REGISTRY_KEY = "wp_agent:registry"
_RECORD_PREFIX = "wp_agent:record:"
_TOKEN_PREFIX = "wp_agent:enroll_token:"
_TOKEN_CONSUMED_PREFIX = "wp_agent:enroll_consumed:"
_REENROLL_NONCE_PREFIX = "wp_agent:reenroll_nonce:"
_PUSH_COOLDOWN_PREFIX = "wp_agent:push_cd:"
_EVENT_COOLDOWN_PREFIX = "wp_agent:event_cd:"
_ALERTS_PREFIX = "wp_agent:alerts:"
_INVENTORY_PREFIX = "wp_agent:inventory:"
_POSTURE_PREFIX = "wp_agent:posture:"

_VOLATILE_FIELDS = frozenset({"last_seen_at", "last_seq"})
_DURABLE_EVERY_SECONDS = 600.0

_LIVE_STATE_CATEGORIES = ("release", "offline")
SENSOR_ERROR_REASON = "sensor_error"

_index_lock = asyncio.Lock()
_agent_locks: dict[str, asyncio.Lock] = {}
_last_durable: dict[str, float] = {}


def _get_agent_lock(agent_id: str) -> asyncio.Lock:
    lock = _agent_locks.get(agent_id)
    if lock is None:
        if len(_agent_locks) > 512:
            for key in [k for k, v in _agent_locks.items() if not v.locked()]:
                _agent_locks.pop(key, None)
        lock = asyncio.Lock()
        _agent_locks[agent_id] = lock
    return lock


def _parse_json(raw: Any) -> Any:
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8")
    if isinstance(raw, str):
        return json.loads(raw)
    return raw


async def _write(
    key: str, value: str, *, expire: int | None = None, durable: bool = True
) -> None:
    if not durable and await db.set(key, value, expire=expire, durable=False):
        return
    if not await db.set(key, value, expire=expire):
        raise WPAgentStorageError(f"write_failed:{key.rsplit(':', 1)[0]}")


async def _load_index() -> list[str]:
    raw = await db.get(_REGISTRY_KEY)
    data = _parse_json(raw)
    if isinstance(data, list):
        return [str(x) for x in data if isinstance(x, str)]
    return []


async def save_agent(record: WPAgentRecord) -> None:
    async with _index_lock:
        ids = await _load_index()
        if record.agent_id not in ids:
            ids.append(record.agent_id)
            await _write(_REGISTRY_KEY, json.dumps(ids))
    async with _get_agent_lock(record.agent_id):
        await _write(f"{_RECORD_PREFIX}{record.agent_id}", record.model_dump_json())


async def get_agent(agent_id: str) -> WPAgentRecord | None:
    raw = await db.get(f"{_RECORD_PREFIX}{agent_id}")
    data = _parse_json(raw)
    if not isinstance(data, dict):
        return None
    return WPAgentRecord.model_validate(data)


async def list_agents() -> list[WPAgentRecord]:
    agents: list[WPAgentRecord] = []
    for agent_id in await _load_index():
        try:
            rec = await get_agent(agent_id)
        except ValidationError as exc:
            _logger.error("wp-agent record %s is unreadable: %s", agent_id, exc)
            continue
        if rec is not None:
            agents.append(rec)
    agents.sort(key=lambda r: r.created_at, reverse=True)
    return agents


async def delete_agent_record(agent_id: str) -> WPAgentRecord:
    async with _get_agent_lock(agent_id):
        record = await get_agent(agent_id)
        if record is None:
            raise WPAgentNotFoundError("agent_not_found")
        if record.status not in ("revoked", "pending"):
            raise WPAgentValidationError("revoke_agent_before_delete")
        if record.ca_revocation_failed:
            raise WPAgentValidationError("repeat_revocation_before_delete")
        for prefix in (
            _ALERTS_PREFIX,
            _INVENTORY_PREFIX,
            _POSTURE_PREFIX,
            _RECORD_PREFIX,
        ):
            key = f"{prefix}{agent_id}"
            if not await db.delete(key) and await db.get(key) is not None:
                raise WPAgentStorageError(f"delete_failed:{prefix.rstrip(':')}")
    _agent_locks.pop(agent_id, None)
    _last_durable.pop(agent_id, None)
    async with _index_lock:
        ids = [i for i in await _load_index() if i != agent_id]
        await _write(_REGISTRY_KEY, json.dumps(ids))
    return record


async def save_inventory(agent_id: str, inventory: StoredInventory) -> None:
    await _write(f"{_INVENTORY_PREFIX}{agent_id}", inventory.model_dump_json())


async def get_inventory(agent_id: str) -> StoredInventory | None:
    data = _parse_json(await db.get(f"{_INVENTORY_PREFIX}{agent_id}"))
    if not isinstance(data, dict):
        return None
    try:
        return StoredInventory.model_validate(data)
    except ValidationError as exc:
        _logger.error("wp-agent %s: unreadable plugin list: %s", agent_id, exc)
        return None


_POSTURE_KEEP = timedelta(days=7)


async def save_posture(agent_id: str, sites: list[SitePosture], now_iso: str) -> None:
    stored = await get_posture(agent_id)
    cutoff = datetime.fromisoformat(now_iso) - _POSTURE_KEEP
    kept = {
        site_id: site
        for site_id, site in stored.sites.items()
        if datetime.fromisoformat(site.received_at) > cutoff
    }
    durable = kept.keys() != stored.sites.keys()
    for site in sites:
        before = kept.get(site.site_id)
        durable = durable or before is None or before.items != site.items
        kept[site.site_id] = StoredSitePosture(
            received_at=now_iso, items=site.items, web=site.web
        )
    await _write(
        f"{_POSTURE_PREFIX}{agent_id}",
        StoredPosture(sites=kept).model_dump_json(),
        durable=durable,
    )


async def get_posture(agent_id: str) -> StoredPosture:
    data = _parse_json(await db.get(f"{_POSTURE_PREFIX}{agent_id}"))
    try:
        return StoredPosture.model_validate(data or {})
    except ValidationError as exc:
        _logger.error("wp-agent %s: unreadable settings checks: %s", agent_id, exc)
        return StoredPosture()


def _alert_ttl() -> timedelta:
    return timedelta(days=WPAgentConfig().WP_AGENT_ALERT_TTL_DAYS)


def _is_expired(item: dict[str, Any], cutoff: datetime) -> bool:
    try:
        received = datetime.fromisoformat(str(item.get("received_at")))
    except ValueError:
        return False
    if received.tzinfo is None:
        received = received.replace(tzinfo=UTC)
    return received < cutoff


async def _load_alerts(agent_id: str) -> list[dict[str, Any]]:
    raw = _parse_json(await db.get(f"{_ALERTS_PREFIX}{agent_id}"))
    if not isinstance(raw, list):
        return []
    cutoff = datetime.now(UTC) - _alert_ttl()
    return [a for a in raw if isinstance(a, dict) and not _is_expired(a, cutoff)]


_SEVERITY_RANK = {name: n for n, name in enumerate(get_args(Severity))}


def _trim_history(alerts: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    excess = len(alerts) - limit
    if excess <= 0:
        return alerts

    def keep_rank(pos: int) -> tuple[bool, int, int]:
        item = alerts[pos]
        severity = _SEVERITY_RANK.get(str(item.get("severity")), 0)
        return not item.get("acknowledged"), severity, -pos

    dropped = set(sorted(range(len(alerts)), key=keep_rank)[:excess])
    return [a for pos, a in enumerate(alerts) if pos not in dropped]


def _is_open_severe(item: dict[str, Any]) -> bool:
    return (
        not item.get("acknowledged")
        and item.get("severity") in ("high", "critical")
        and item.get("category") not in _LIVE_STATE_CATEGORIES
        and item.get("reason") != SENSOR_ERROR_REASON
    )


async def list_alerts(
    agent_id: str, *, limit: int = 100, offset: int = 0
) -> tuple[int, list[AgentAlertRecord]]:
    alerts = await _load_alerts(agent_id)
    page = alerts[offset : offset + limit]
    readable: list[AgentAlertRecord] = []
    for item in page:
        try:
            readable.append(AgentAlertRecord.model_validate(item))
        except ValidationError as exc:
            _logger.error("wp-agent %s: unreadable alert skipped: %s", agent_id, exc)
    return len(alerts), readable


async def get_alert(agent_id: str, event_id: str) -> AgentAlertRecord | None:
    for item in await _load_alerts(agent_id):
        if item.get("event_id") == event_id:
            try:
                return AgentAlertRecord.model_validate(item)
            except ValidationError:
                return None
    return None


class AgentEdit:

    def __init__(self, record: WPAgentRecord) -> None:
        self.record = record
        self._alerts: list[dict[str, Any]] | None = None
        self._alerts_changed = False

    async def _get_alerts(self) -> list[dict[str, Any]]:
        if self._alerts is None:
            self._alerts = await _load_alerts(self.record.agent_id)
        return self._alerts

    async def add_alerts(self, new: list[AgentAlertRecord]) -> list[AgentAlertRecord]:
        if not new:
            return []
        alerts = await self._get_alerts()
        known = {str(a.get("event_id", "")) for a in alerts}
        accepted: list[AgentAlertRecord] = []
        for alert in new:
            if alert.event_id in known:
                continue
            known.add(alert.event_id)
            accepted.append(alert)
        if accepted:
            self._alerts = _trim_history(
                [a.model_dump() for a in accepted] + alerts,
                WPAgentConfig().WP_AGENT_ALERT_HISTORY_MAX,
            )
            self._alerts_changed = True
        return accepted

    async def acknowledge(
        self, wanted: Callable[[dict[str, Any]], bool], actor: str, ack_at: str
    ) -> int:
        matched = 0
        for item in await self._get_alerts():
            if not wanted(item):
                continue
            matched += 1
            if not item.get("acknowledged"):
                item["acknowledged"] = True
                item["acknowledged_by"] = actor
                item["acknowledged_at"] = ack_at
                self._alerts_changed = True
        return matched

    async def settle_status(self) -> None:
        record = self.record
        attention = (
            record.release_ok is False
            or any(s.state == "error" for s in record.sensors)
            or any(_is_open_severe(a) for a in await self._get_alerts())
        )
        record.status = "degraded" if attention else "online"

    def condition_event_id(self, kind: str, fingerprint: str) -> str:
        digest = hashlib.sha256(fingerprint.encode()).hexdigest()
        known = self.record.conditions.get(kind)
        if known is not None and known.fingerprint == digest:
            return known.event_id
        event_id = (
            f"{kind[:32].replace(':', '.')}_{self.record.agent_id[:8]}"
            f"_{digest[:12]}_{secrets.token_hex(4)}"
        )
        self.record.conditions[kind] = OpenCondition(
            fingerprint=digest, event_id=event_id
        )
        return event_id

    def clear_condition(self, kind: str) -> None:
        self.record.conditions.pop(kind, None)

    async def _save(self, before: dict[str, Any]) -> None:
        record = self.record
        if self._alerts is not None:
            record.open_alert_count = sum(
                1 for a in self._alerts if not a.get("acknowledged")
            )
        if self._alerts_changed:
            await _write(
                f"{_ALERTS_PREFIX}{record.agent_id}",
                json.dumps(self._alerts),
                expire=int(_alert_ttl().total_seconds()),
            )
        after = record.model_dump()
        changed = {k for k, v in after.items() if before.get(k) != v}
        if not changed:
            return
        now = time.monotonic()
        last = _last_durable.get(record.agent_id)
        durable = (
            not changed <= _VOLATILE_FIELDS
            or last is None
            or now - last >= _DURABLE_EVERY_SECONDS
        )
        await _write(
            f"{_RECORD_PREFIX}{record.agent_id}",
            record.model_dump_json(),
            durable=durable,
        )
        if durable:
            _last_durable[record.agent_id] = now


@contextlib.asynccontextmanager
async def edit_agent(
    agent_id: str, *, allow_revoked: bool = False
) -> AsyncIterator[AgentEdit]:
    async with _get_agent_lock(agent_id):
        record = await get_agent(agent_id)
        if record is None:
            raise WPAgentNotFoundError("agent_not_found")
        revoked = record.status == "revoked"
        if revoked and not allow_revoked:
            raise WPAgentForbiddenError("agent_revoked")
        before = record.model_dump()
        edit = AgentEdit(record)
        yield edit
        if revoked:
            record.status = "revoked"
        await edit._save(before)


def _names_person(alert: dict[str, Any], name: str) -> bool:
    login = str(alert.get("user_login") or "")
    return login.casefold() == name.casefold() or alert.get("acknowledged_by") == name


async def person_records(username: str) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for record in await list_agents():
        alerts = [
            a for a in await _load_alerts(record.agent_id) if _names_person(a, username)
        ]
        if alerts:
            found[f"{_ALERTS_PREFIX}{record.agent_id}"] = {"alerts": alerts}
        roles = [
            field
            for field in ("created_by", "revoked_by")
            if getattr(record, field, None) == username
        ]
        if roles:
            found[f"{_RECORD_PREFIX}{record.agent_id}"] = {
                "agent": record.label,
                "person_is": roles,
            }
    return found


def _scrub_alert(alert: dict[str, Any], name: str, substitute: str) -> None:
    if alert.get("acknowledged_by") == name:
        alert["acknowledged_by"] = substitute
    login = str(alert.get("user_login") or "")
    if login.casefold() != name.casefold():
        return
    alert.update(user_login=substitute, user_id=None, email_sha256_16=None)
    for field in ("summary", "reason"):
        if isinstance(alert.get(field), str):
            alert[field] = alert[field].replace(login, substitute)


async def scrub_person(username: str, substitute: str) -> list[str]:
    changed: list[str] = []
    for agent_id in await _load_index():
        async with _get_agent_lock(agent_id):
            alerts = await _load_alerts(agent_id)
            named = [a for a in alerts if _names_person(a, username)]
            for alert in named:
                _scrub_alert(alert, username, substitute)
            if named:
                key = f"{_ALERTS_PREFIX}{agent_id}"
                await _write(
                    key,
                    json.dumps(alerts),
                    expire=int(_alert_ttl().total_seconds()),
                )
                changed.append(key)
            record = await get_agent(agent_id)
            if record is None or username not in (record.created_by, record.revoked_by):
                continue
            if record.created_by == username:
                record.created_by = substitute
            if record.revoked_by == username:
                record.revoked_by = substitute
            key = f"{_RECORD_PREFIX}{agent_id}"
            await _write(key, record.model_dump_json())
            changed.append(key)
    return changed


async def acquire_push_cooldown(
    agent_id: str, category: str, ttl_seconds: int, rank: int
) -> bool:
    if ttl_seconds <= 0:
        return True
    key = f"{_PUSH_COOLDOWN_PREFIX}{agent_id}:{category}"
    if await db.set_nx(key, str(rank), expire=int(ttl_seconds)):
        return True
    try:
        sent_rank = int(str(_parse_json(await db.get(key))))
    except ValueError:
        sent_rank = rank - 1
    if rank <= sent_rank:
        return False
    await db.set(key, str(rank), expire=int(ttl_seconds))
    return True


async def acquire_event_cooldown(
    agent_id: str, event: str, ttl_seconds: int = 300
) -> bool:
    key = f"{_EVENT_COOLDOWN_PREFIX}{agent_id}:{event}"
    return bool(await db.set_nx(key, "1", expire=max(30, int(ttl_seconds))))


async def has_active_relay_agents() -> bool:
    for rec in await list_agents():
        if rec.transport_mode == "relay" and rec.status != "revoked":
            return True
    return False


async def active_relay_secret_digests() -> list[str]:
    import re

    digests: set[str] = set()
    for rec in await list_agents():
        digest = rec.relay_secret_digest
        if (
            rec.transport_mode == "relay"
            and rec.status != "revoked"
            and isinstance(digest, str)
            and re.fullmatch(r"[0-9a-f]{64}", digest)
        ):
            digests.add(digest)
    return sorted(digests)


async def save_enroll_token(record: EnrollTokenRecord, ttl_seconds: int) -> None:
    await _write(
        f"{_TOKEN_PREFIX}{record.token_id}",
        record.model_dump_json(),
        expire=max(60, int(ttl_seconds)),
    )


async def get_enroll_token(token_id: str) -> EnrollTokenRecord | None:
    raw = await db.get(f"{_TOKEN_PREFIX}{token_id}")
    data = _parse_json(raw)
    if not isinstance(data, dict):
        return None
    return EnrollTokenRecord.model_validate(data)


async def delete_enroll_token(token_id: str) -> None:
    await db.delete(f"{_TOKEN_PREFIX}{token_id}")


async def consume_enroll_token(token_id: str, ttl_seconds: int) -> bool:
    acquired = await db.set_nx(
        f"{_TOKEN_CONSUMED_PREFIX}{token_id}",
        "1",
        expire=max(60, int(ttl_seconds)),
    )
    if not acquired:
        return False
    await db.delete(f"{_TOKEN_PREFIX}{token_id}")
    return True


async def consume_reenroll_nonce(
    agent_id: str, nonce: str, ttl_seconds: int = 600
) -> bool:
    digest = hashlib.sha256(nonce.encode()).hexdigest()
    return bool(
        await db.set_nx(
            f"{_REENROLL_NONCE_PREFIX}{agent_id}:{digest}",
            "1",
            expire=max(60, int(ttl_seconds)),
        )
    )
