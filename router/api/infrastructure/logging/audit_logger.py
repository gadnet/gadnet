#!/usr/bin/env python3

import asyncio
import hashlib
import hmac
import json
import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any, NamedTuple
from uuid import uuid4

from ...core.db_utils.constants import TTL_AUTH_ATTEMPT, TTL_SECURITY_EVENT
from ...version import BACKEND_VERSION

_AUDIT_PII_HMAC_KEY: tuple[int, bytes] | None = None

_AUDIT_CHAIN_GENESIS = hashlib.sha3_256(b"gadnet-audit-genesis-v1").hexdigest()
_AUDIT_CHAIN_HEAD_KEY_DEFAULT = "audit_chain:head"
_AUDIT_CHAIN_INIT_AT_KEY = "audit_chain:head_initialized_at"

_AUDIT_CHAIN_LOCK: asyncio.Lock | None = None


def _get_audit_chain_lock() -> asyncio.Lock:
    global _AUDIT_CHAIN_LOCK
    if _AUDIT_CHAIN_LOCK is None:
        _AUDIT_CHAIN_LOCK = asyncio.Lock()
    return _AUDIT_CHAIN_LOCK


def _audit_chain_head_key() -> str:
    try:
        from ...core.config import _get_system_value

        return _get_system_value("AUDIT_CHAIN_HEAD_KEY", _AUDIT_CHAIN_HEAD_KEY_DEFAULT)
    except Exception:
        return _AUDIT_CHAIN_HEAD_KEY_DEFAULT


class _QueuedAuditEvent(NamedTuple):

    event: dict[str, Any]
    resolve_uuid_for: str | None


_AUDIT_QUEUE_MAXSIZE_DEFAULT = 1000
_AUDIT_QUEUE: asyncio.Queue | None = None
_AUDIT_QUEUE_DRAINER: asyncio.Task | None = None


def _audit_queue_maxsize() -> int:
    try:
        from ...core.config import _get_system_value

        return int(
            _get_system_value("AUDIT_QUEUE_MAXSIZE", str(_AUDIT_QUEUE_MAXSIZE_DEFAULT))
        )
    except Exception:
        return _AUDIT_QUEUE_MAXSIZE_DEFAULT


def _get_audit_queue() -> asyncio.Queue:
    global _AUDIT_QUEUE
    if _AUDIT_QUEUE is None:
        _AUDIT_QUEUE = asyncio.Queue(maxsize=_audit_queue_maxsize())
    return _AUDIT_QUEUE


def is_audit_queue_drainer_running() -> bool:
    return _AUDIT_QUEUE_DRAINER is not None and not _AUDIT_QUEUE_DRAINER.done()


async def _drain_audit_queue() -> None:
    queue = _get_audit_queue()
    while True:
        item = await queue.get()
        try:
            await audit_logger.persist_queued_event(item)
        except Exception as exc:
            failover_event = dict(item.event)
            failover_event["prev_hash"] = None
            failover_event["chain_break_reason"] = "drainer_error"
            _failover_audit_event_to_file(failover_event, reason=str(exc))
            _get_module_logger(__name__).error(
                "Audit queue drainer error for event %s: %s",
                item.event.get("event_id"),
                exc,
            )
        finally:
            queue.task_done()


def start_audit_queue_drainer() -> None:
    global _AUDIT_QUEUE_DRAINER
    if is_audit_queue_drainer_running():
        return
    _AUDIT_QUEUE_DRAINER = asyncio.create_task(
        _drain_audit_queue(), name="audit-queue-drainer"
    )
    _get_module_logger(__name__).info("Audit queue drainer started")


async def flush_audit_queue(timeout: float = 5.0) -> bool:
    queue = _AUDIT_QUEUE
    if queue is None:
        return True
    try:
        await asyncio.wait_for(queue.join(), timeout)
        return True
    except TimeoutError:
        drained = 0
        while True:
            try:
                item = queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            failover_event = dict(item.event)
            failover_event["prev_hash"] = None
            failover_event["chain_break_reason"] = "queue_flush_timeout"
            _failover_audit_event_to_file(
                failover_event, reason="audit queue flush timeout"
            )
            queue.task_done()
            drained += 1
        _get_module_logger(__name__).warning(
            "Audit queue flush timed out after %.1fs — %d entries written to "
            "file failover",
            timeout,
            drained,
        )
        return False


async def stop_audit_queue_drainer(flush_timeout: float = 5.0) -> None:
    global _AUDIT_QUEUE_DRAINER
    await flush_audit_queue(timeout=flush_timeout)
    if _AUDIT_QUEUE_DRAINER is not None:
        _AUDIT_QUEUE_DRAINER.cancel()
        try:
            await _AUDIT_QUEUE_DRAINER
        except asyncio.CancelledError:
            pass
        _AUDIT_QUEUE_DRAINER = None


def _canonical_event_hash(event: dict[str, Any]) -> str:
    canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha3_256(canonical.encode()).hexdigest()


async def init_audit_chain_genesis() -> None:
    try:
        db = _get_db()
        head_key = _audit_chain_head_key()
        existing = await db.get(head_key)
        if existing:
            return
        await db.set(head_key, _AUDIT_CHAIN_GENESIS, expire=None)
        await db.set(
            _AUDIT_CHAIN_INIT_AT_KEY, datetime.now(UTC).isoformat(), expire=None
        )
    except Exception as exc:
        _get_module_logger(__name__).warning(
            "Audit chain genesis init failed: %s — chain will degrade to "
            "prev_hash=null until Redis recovers",
            exc,
        )


def hash_pii_for_audit(value: str | None) -> str | None:
    if not value:
        return None
    global _AUDIT_PII_HMAC_KEY
    try:
        from ...security.key_manager import key_manager

        version = key_manager.key_version("audit_pii_hmac")
        cached = _AUDIT_PII_HMAC_KEY
        if cached is not None and cached[0] == version:
            key = cached[1]
        else:
            key = key_manager.get_or_create_key(
                "audit_pii_hmac", key_length=32
            ).encode()
            version = key_manager.key_version("audit_pii_hmac")
            _AUDIT_PII_HMAC_KEY = None if version is None else (version, key)
    except Exception as _key_load_err:
        logging.getLogger(__name__).warning(
            f"hash_pii_for_audit: key_manager unavailable, "
            f"falling back to bare SHA-256 ({_key_load_err!r})"
        )
        return hashlib.sha256(value.encode()).hexdigest()
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()


def _get_correlation_id() -> str:
    try:
        from ..middleware.correlation import correlation_id_var

        return correlation_id_var.get()
    except Exception:
        return "UNKNOWN"


def _get_request_id() -> str:
    try:
        from ..middleware.correlation import request_id_var

        return request_id_var.get()
    except Exception:
        return "UNKNOWN"


def _get_client_ip() -> str | None:
    try:
        from ..middleware.correlation import client_ip_var

        return client_ip_var.get()
    except Exception:
        return None


def _get_user_agent() -> str | None:
    try:
        from ..middleware.correlation import user_agent_var

        return user_agent_var.get()
    except Exception:
        return None


_AUDIT_CHANNEL_PREFIX_MAP: dict[str, str] = {
    "firewall_": "firewall",
    "device_": "devices",
    "zone_": "zones",
    "cert_": "certs",
    "session_": "sessions",
    "user_": "users",
}

_CHANNEL_PULSE_EVENT: dict[str, str] = {
    "sessions": "session_changed",
    "users": "user_changed",
}

AUDIT_INDEX_SECURITY = "audit_index:security_event"
AUDIT_INDEX_AUTH = "audit_index:auth_attempt"
AUDIT_INDEX_SETTINGS = "audit_index:settings_save"
AUDIT_INDEX_LOOP_GUARD = "audit_index:loop_guard"
AUDIT_INDEX_CERTIFICATE_PIN = "audit_index:certificate_pin"
AUDIT_INDEX_THREAT_IP = "audit_index:threat_ip"
AUDIT_INDEX_TELEMETRY = "audit_index:telemetry"
_TELEMETRY_PRUNE_BATCH = 20
THREAT_IP_HIT_EVENT = "threat_ip_hit"
SETTINGS_SAVE_EVENT = "system_config:update"
CERTIFICATE_PIN_EVENTS = frozenset(
    {"certificate_pin_success", "certificate_pin_failed"}
)
LOOP_GUARD_EVENTS = frozenset(
    {
        "network_loop_detected",
        "network_loop_block_failed",
        "network_loop_blocked",
        "network_loop_released",
    }
)

PROVISIONING_NOTICE_EVENTS = frozenset(
    {
        "vapid_keypair_generated",
        "backup_offsite_not_configured",
        "wifi_password_generated",
        "wifi_config_changed",
        "admin_bootstrap_token_issued",
    }
)

_NS_PER_SEC = 1_000_000_000


_TELEMETRY_EVENTS_DEFAULT = (
    "tls_handshake,api_access,dns_ech_observed,perf:admin_slowlog"
)
_TELEMETRY_RETENTION_DAYS_DEFAULT = 30
CHAIN_EXCLUDED_TELEMETRY = "telemetry"


def audit_telemetry_config() -> tuple[frozenset[str], int]:
    from ...core.config import _get_system_value

    raw = _get_system_value("AUDIT_TELEMETRY_EVENTS", _TELEMETRY_EVENTS_DEFAULT, str)
    types = frozenset(p.strip() for p in str(raw).split(",") if p.strip())
    days = int(
        _get_system_value(
            "AUDIT_TELEMETRY_RETENTION_DAYS", _TELEMETRY_RETENTION_DAYS_DEFAULT, int
        )
    )
    return types, min(max(2, days) * 86400, TTL_SECURITY_EVENT)


def is_chain_excluded(row: dict[str, Any]) -> bool:
    return (
        row.get("chain_excluded") == CHAIN_EXCLUDED_TELEMETRY
        and row.get("prev_hash") is None
    )


async def _index_telemetry_event(member: str, ts_ns: int, ttl_seconds: int) -> None:
    try:
        from ...core import database

        if not database.is_db_initialized():
            return
        db = database.db
        await db.zadd(AUDIT_INDEX_TELEMETRY, member, float(ts_ns))
        cutoff = float(ts_ns - ttl_seconds * _NS_PER_SEC)
        if cutoff <= 0:
            return
        expired = await db.zrevrangebyscore(
            AUDIT_INDEX_TELEMETRY, 0, cutoff, offset=0, count=_TELEMETRY_PRUNE_BATCH
        )
        for old in expired:
            await db.zrem(AUDIT_INDEX_SECURITY, old)
            await db.zrem(AUDIT_INDEX_TELEMETRY, old)
    except Exception:
        pass


async def _index_audit_event(
    index_key: str, member: str, ts_ns: int, ttl_seconds: int
) -> None:
    try:
        from ...core import database

        if not database.is_db_initialized():
            return
        db = database.db
        await db.zadd(index_key, member, float(ts_ns))
        cutoff = ts_ns - (ttl_seconds * _NS_PER_SEC)
        if cutoff > 0:
            await db.zremrangebyscore(index_key, 0, float(cutoff))
    except Exception:
        pass


_ENTITY_INDEX_SKIP_DEFAULT = (
    "api_access,perf:admin_slowlog,metric,device_access_granted,"
    "webauthn_authentication_success,session_created,dhcp_lease_renewed"
)


def entity_index_config() -> tuple[frozenset[str], int]:
    from ...core.config import _get_system_value

    raw = _get_system_value(
        "AUDIT_ENTITY_INDEX_SKIP_EVENTS", _ENTITY_INDEX_SKIP_DEFAULT, str
    )
    skipped = frozenset(p.strip() for p in str(raw).split(",") if p.strip())
    keep = max(1, int(_get_system_value("AUDIT_ENTITY_INDEX_MAX", 1000, int)))
    return skipped, keep


async def _index_audit_entities(
    record: dict[str, Any], member: str, ts_ns: int, ttl_seconds: int
) -> None:
    try:
        from ...core import database
        from .audit_entities import entity_index_keys, entity_refs

        if not database.is_db_initialized():
            return
        skipped, keep = entity_index_config()
        event_type = str(record.get("event_type") or "")
        if event_type in skipped:
            return
        db = database.db
        for key in entity_index_keys(entity_refs(record)):
            await db.zadd(key, member, float(ts_ns))
            await db.zremrangebyrank(key, 0, -(keep + 1))
            await db.expire(key, max(ttl_seconds, TTL_SECURITY_EVENT))
    except Exception:
        pass


async def _broadcast_audit_event(security_event: dict[str, Any]) -> None:
    try:
        from ...admin.routes.websocket import (
            ALLOWED_CHANNELS,
            broadcast,
        )

        event_type = security_event.get("event_type") or ""
        severity = str(security_event.get("severity") or "medium").strip().lower()

        domain_channel: str | None = None
        for prefix, channel in _AUDIT_CHANNEL_PREFIX_MAP.items():
            if event_type.startswith(prefix):
                domain_channel = channel
                break

        payload = {
            "event_type": event_type,
            "severity": severity,
            "username": security_event.get("username"),
            "details": security_event.get("details") or {},
            "event_id": security_event.get("event_id"),
        }

        if domain_channel and domain_channel in ALLOWED_CHANNELS:
            wire_event = _CHANNEL_PULSE_EVENT.get(domain_channel, event_type)
            await broadcast(domain_channel, wire_event, payload)

        if severity in ("high", "critical") and "audit" in ALLOWED_CHANNELS:
            await broadcast("audit", "audit_event", payload)
    except Exception:  # pragma: no cover
        pass


def _sanitize_log_field(value: object, *, max_len: int = 256) -> str:
    if value is None:
        return ""
    s = str(value)
    s = "".join(
        "_" if ch == "\n" or ch == "\r" or ch == "\t" or ord(ch) < 32 else ch
        for ch in s
    )
    if len(s) > max_len:
        s = s[:max_len] + "...[truncated]"
    return s


def _cap_additional_context(
    details: dict[str, object] | None, *, max_bytes: int = 4096
) -> dict[str, object]:
    if not details:
        return {}
    try:
        encoded = json.dumps(details, default=str)
    except Exception:
        return {"_truncated": True, "_reason": "serialization_failed"}
    if len(encoded) <= max_bytes:
        return details
    return {
        "_truncated": True,
        "_original_bytes": len(encoded),
        "_max_bytes": max_bytes,
        "_preview": encoded[: max_bytes // 4],
    }


_AUDIT_FAILOVER_PATH_DEFAULT = "/var/lib/gadnet/audit-failover.jsonl"


def _resolve_audit_failover_path() -> str:
    try:
        from ...core.config import _get_system_value

        return _get_system_value("AUDIT_FAILOVER_PATH", _AUDIT_FAILOVER_PATH_DEFAULT)
    except Exception:
        return _AUDIT_FAILOVER_PATH_DEFAULT


def _increment_audit_failover_metric(stage: str) -> None:
    try:
        from ...monitoring.metrics import audit_failover_total

        audit_failover_total.labels(stage=stage).inc()
    except Exception:
        return


def _append_failover_line(path: str, line: str) -> None:
    import os

    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags, 0o660)
    with os.fdopen(descriptor, "a", encoding="utf-8") as fh:
        if hasattr(os, "geteuid"):
            info = os.fstat(descriptor)
            if info.st_uid == os.geteuid() and info.st_mode & 0o777 != 0o660:
                os.fchmod(descriptor, 0o660)
        fh.write(line)


def _failover_audit_event_to_file(event: dict[str, object], *, reason: str) -> None:
    import os
    import tempfile

    record = dict(event)
    record["_failover_reason"] = reason
    record["_failover_written_at"] = datetime.now(UTC).isoformat()
    line = json.dumps(record, default=str) + "\n"

    _increment_audit_failover_metric("redis")

    target = _resolve_audit_failover_path()
    try:
        _append_failover_line(target, line)
        return
    except OSError:
        _increment_audit_failover_metric("file")
        try:
            tmp = os.path.join(tempfile.gettempdir(), "gadnet-audit-failover.jsonl")
            with open(tmp, "a", encoding="utf-8") as fh:
                fh.write(line)
        except OSError:
            _increment_audit_failover_metric("stderr")
            logging.getLogger("security.alerts").critical(line.rstrip())


def _increment_audit_metric(event_type: str, severity: str) -> None:
    try:
        from ...monitoring.metrics import audit_events_total

        audit_events_total.labels(event_type=event_type, severity=severity).inc()
    except Exception:
        return


def _increment_auth_metric(method: str, success: bool) -> None:
    try:
        from ...monitoring.metrics import auth_attempts_total

        auth_attempts_total.labels(
            method=method, success="true" if success else "false"
        ).inc()
    except Exception:
        return


def _get_db():
    from ...core.database import db

    return db


def _get_config():
    from ...core.config import get_config

    return get_config()


def _get_module_logger(name):
    from .logger_factory import get_module_logger

    return get_module_logger(name)


def _get_auth_attempt():
    from ...auth.models import AuthAttempt

    return AuthAttempt


@asynccontextmanager
async def _audit_chain_guard() -> AsyncIterator[None]:
    from ...core.security_lock import security_lock

    async with _get_audit_chain_lock():
        lock = security_lock("audit-chain:head", timeout=5)
        try:
            await lock.__aenter__()
        except Exception as exc:
            _get_module_logger(__name__).warning(
                "Audit chain lock unavailable: %s", type(exc).__name__
            )
            yield
            return
        try:
            yield
        finally:
            await lock.__aexit__(None, None, None)


async def _write_telemetry_event(
    event: dict[str, Any], event_id: str, ttl_seconds: int
) -> None:
    event_key = f"security_event:{event_id}"
    event["prev_hash"] = None
    event["chain_excluded"] = CHAIN_EXCLUDED_TELEMETRY
    try:
        if await _get_db().set(event_key, event, expire=ttl_seconds) is False:
            raise RuntimeError("Audit event write was not confirmed")
    except Exception as exc:
        _failover_audit_event_to_file(event, reason=str(exc))
        return
    ts_ns = time.time_ns()
    await _index_audit_event(AUDIT_INDEX_SECURITY, event_key, ts_ns, TTL_SECURITY_EVENT)
    await _index_telemetry_event(event_key, ts_ns, ttl_seconds)
    await _index_audit_entities(event, event_key, ts_ns, ttl_seconds)


async def _write_security_event_chain(event: dict[str, Any], event_id: str) -> None:
    telemetry, telemetry_ttl = audit_telemetry_config()
    if event.get("event_type") in telemetry:
        await _write_telemetry_event(event, event_id, telemetry_ttl)
        return
    event_key = f"security_event:{event_id}"
    chain_head_key = _audit_chain_head_key()
    db = _get_db()
    async with _audit_chain_guard():
        try:
            current_head = await db.get(chain_head_key)
        except Exception:
            current_head = None
        if not isinstance(current_head, str) or not current_head:
            current_head = _AUDIT_CHAIN_GENESIS

        event["prev_hash"] = current_head
        new_head = _canonical_event_hash(event)

        try:
            persisted = await db.set(event_key, event, expire=TTL_SECURITY_EVENT)
            if persisted is False:
                raise RuntimeError("Audit event write was not confirmed")
        except Exception as redis_err:
            failover_event = dict(event)
            failover_event["prev_hash"] = None
            failover_event["chain_break_reason"] = "redis_unavailable"
            _failover_audit_event_to_file(failover_event, reason=str(redis_err))
            _get_module_logger(__name__).error(
                "Audit Redis write failed, used file failover for event %s: %s",
                event_id,
                redis_err,
            )
        else:
            try:
                advanced = await db.set(chain_head_key, new_head, expire=None)
                if advanced is False:
                    raise RuntimeError("Audit head write was not confirmed")
            except Exception as head_err:
                _get_module_logger(__name__).warning(
                    "Audit chain head advance failed for event %s: %s — "
                    "next event will recompute from previous head",
                    event_id,
                    head_err,
                )
            ts_ns = time.time_ns()
            if event.get("event_type") == SETTINGS_SAVE_EVENT:
                await _index_audit_event(
                    AUDIT_INDEX_SETTINGS, event_key, ts_ns, TTL_SECURITY_EVENT
                )
            elif event.get("event_type") in LOOP_GUARD_EVENTS:
                await _index_audit_event(
                    AUDIT_INDEX_LOOP_GUARD, event_key, ts_ns, TTL_SECURITY_EVENT
                )
            elif event.get("event_type") in CERTIFICATE_PIN_EVENTS:
                await _index_audit_event(
                    AUDIT_INDEX_CERTIFICATE_PIN, event_key, ts_ns, TTL_SECURITY_EVENT
                )
            elif event.get("event_type") == THREAT_IP_HIT_EVENT:
                await _index_audit_event(
                    AUDIT_INDEX_THREAT_IP, event_key, ts_ns, TTL_SECURITY_EVENT
                )
            await _index_audit_event(
                AUDIT_INDEX_SECURITY, event_key, ts_ns, TTL_SECURITY_EVENT
            )
            await _index_audit_entities(event, event_key, ts_ns, TTL_SECURITY_EVENT)


class AuditLogger:

    def __init__(self):
        _get_module_logger(__name__).debug("Initializing AuditLogger")

    async def log_auth_attempt(
        self,
        username: str,
        success: bool,
        ip_address: str,
        method: str,
        failure_reason: str | None = None,
        additional_context: dict[str, Any] | None = None,
        user_uuid: str | None = None,
    ) -> str:
        try:
            database = _get_db()
            if not user_uuid and username:
                user_data = await database.get_user_safe(username)
                user_uuid = user_data.get("uuid") if user_data else None

            AuthAttempt = _get_auth_attempt()
            capped_context = _cap_additional_context(dict(additional_context or {}))
            _raw_user_agent = _get_user_agent()
            attempt = AuthAttempt(
                username=username,
                ip_address=ip_address,
                auth_method=method,
                success=success,
                failure_reason=failure_reason,
                user_uuid=user_uuid,
                user_agent=(
                    _sanitize_log_field(_raw_user_agent, max_len=512)
                    if _raw_user_agent
                    else None
                ),
                additional_context=capped_context,
            )

            attempt_key = f"auth_attempt:{attempt.attempt_id}"
            await database.set(
                attempt_key,
                attempt.model_dump(),
                expire=TTL_AUTH_ATTEMPT,
            )
            import time as _t

            ts_ns = _t.time_ns()
            await _index_audit_event(
                AUDIT_INDEX_AUTH, attempt_key, ts_ns, TTL_AUTH_ATTEMPT
            )
            await _index_audit_entities(
                {"username": username, "additional_context": capped_context},
                attempt_key,
                ts_ns,
                TTL_AUTH_ATTEMPT,
            )

            log_level = logging.INFO if success else logging.WARNING
            _get_module_logger(__name__).log(
                log_level,
                f"Auth attempt: {username} from {ip_address} via {method} - "
                f"{'SUCCESS' if success else 'FAILED'} [{attempt.attempt_id}]",
            )

            if _get_config().security.STRUCTURED_LOGGING_ENABLED:
                log_entry = {
                    "event_type": "authentication_attempt",
                    "attempt_id": attempt.attempt_id,
                    "username": username,
                    "ip_address": ip_address,
                    "method": method,
                    "success": success,
                    "timestamp": attempt.timestamp.isoformat(),  # pylint: disable=no-member
                    "failure_reason": failure_reason,
                    "correlation_id": _get_correlation_id(),
                    "request_id": _get_request_id(),
                    "additional_context": capped_context,
                }

                structured_logger = logging.getLogger("security.auth")
                structured_logger.info(json.dumps(log_entry, default=str))

            if not success:
                await self._track_failed_attempt_patterns(username, ip_address, method)

            _increment_auth_metric(method=method, success=success)

            return attempt.attempt_id

        except Exception as e:
            _get_module_logger(__name__).error(
                f"Failed to log authentication attempt: {e}"
            )
            return str(uuid4())

    async def log_security_event(
        self,
        event_type: str,
        username: str | None = None,
        ip_address: str | None = None,
        details: dict[str, Any] | None = None,
        severity: str = "medium",
        user_agent: str | None = None,
    ) -> str:
        try:
            security_event, resolve_uuid_for = self._build_security_event(
                event_type=event_type,
                username=username,
                ip_address=ip_address,
                details=details,
                severity=severity,
                user_agent=user_agent,
            )
            if resolve_uuid_for:
                user_data = await _get_db().get_user_safe(resolve_uuid_for)
                security_event["user_uuid"] = (
                    user_data.get("uuid") if user_data else None
                )
            await self._persist_security_event(security_event)
            return security_event["event_id"]

        except Exception as e:
            _get_module_logger(__name__).error(f"Failed to log security event: {e}")
            return str(uuid4())

    async def enqueue_security_event(
        self,
        event_type: str,
        username: str | None = None,
        ip_address: str | None = None,
        details: dict[str, Any] | None = None,
        severity: str = "medium",
        user_agent: str | None = None,
    ) -> str:
        try:
            security_event, resolve_uuid_for = self._build_security_event(
                event_type=event_type,
                username=username,
                ip_address=ip_address,
                details=details,
                severity=severity,
                user_agent=user_agent,
            )
        except Exception as e:
            _get_module_logger(__name__).error(
                f"Failed to build security event for queue: {e}"
            )
            return str(uuid4())

        if is_audit_queue_drainer_running():
            try:
                _get_audit_queue().put_nowait(
                    _QueuedAuditEvent(security_event, resolve_uuid_for)
                )
                return security_event["event_id"]
            except asyncio.QueueFull:
                _get_module_logger(__name__).warning(
                    "Audit queue full — falling back to synchronous audit write"
                )

        try:
            await self.persist_queued_event(
                _QueuedAuditEvent(security_event, resolve_uuid_for)
            )
        except Exception as e:
            _get_module_logger(__name__).error(f"Failed to log security event: {e}")
        return security_event["event_id"]

    async def persist_queued_event(self, item: _QueuedAuditEvent) -> None:
        if item.resolve_uuid_for:
            try:
                user_data = await _get_db().get_user_safe(item.resolve_uuid_for)
                item.event["user_uuid"] = user_data.get("uuid") if user_data else None
            except Exception:
                pass
        await self._persist_security_event(item.event)

    def _build_security_event(
        self,
        event_type: str,
        username: str | None,
        ip_address: str | None,
        details: dict[str, Any] | None,
        severity: str,
        user_agent: str | None,
    ) -> tuple[dict[str, Any], str | None]:
        if ip_address is None:
            ip_address = _get_client_ip()
        if user_agent is None:
            user_agent = _get_user_agent()
        severity_canonical = (severity or "medium").strip().lower()
        _severity_aliases = {
            "info": "low",
            "warn": "medium",
            "warning": "medium",
            "error": "high",
        }
        severity = _severity_aliases.get(severity_canonical, severity_canonical)
        if severity not in {"low", "medium", "high", "critical"}:
            _get_module_logger(__name__).warning(
                "log_security_event: unknown severity %r — coercing to medium",
                severity,
            )
            severity = "medium"

        event_id = str(uuid4())
        timestamp = datetime.now(UTC)

        user_uuid = None
        resolve_uuid_for: str | None = None
        if details and "user_uuid" in details:
            user_uuid = details.get("user_uuid")
        elif username:
            resolve_uuid_for = username

        safe_event_type = _sanitize_log_field(event_type, max_len=128)
        safe_username = _sanitize_log_field(username, max_len=128) if username else None
        safe_ip = _sanitize_log_field(ip_address, max_len=64) if ip_address else None
        safe_user_agent = (
            _sanitize_log_field(user_agent, max_len=512) if user_agent else None
        )
        capped_details = _cap_additional_context(details)

        security_event = {
            "event_id": event_id,
            "event_type": safe_event_type,
            "username": safe_username,
            "user_uuid": user_uuid,
            "ip_address": safe_ip,
            "user_agent": safe_user_agent,
            "severity": severity,
            "timestamp": timestamp.isoformat(),
            "correlation_id": _get_correlation_id(),
            "request_id": _get_request_id(),
            "details": capped_details,
            "system": "gadnet.pl",
            "version": BACKEND_VERSION,
        }
        return security_event, resolve_uuid_for

    async def _persist_security_event(self, security_event: dict[str, Any]) -> None:
        severity = security_event["severity"]
        safe_event_type = security_event["event_type"]
        safe_username = security_event["username"]
        safe_ip = security_event["ip_address"]
        event_id = security_event["event_id"]

        await _write_security_event_chain(security_event, event_id)

        log_levels = {
            "low": logging.INFO,
            "medium": logging.WARNING,
            "high": logging.ERROR,
            "critical": logging.CRITICAL,
        }
        log_level = log_levels.get(severity, logging.WARNING)
        is_notice = safe_event_type in PROVISIONING_NOTICE_EVENTS
        if is_notice and log_level > logging.WARNING:
            log_level = logging.WARNING

        _hr_corr = security_event["correlation_id"]
        _hr_req = security_event["request_id"]
        _get_module_logger(__name__).log(
            log_level,
            f"Security event [{severity.upper()}]: {safe_event_type} - "
            f"User: {safe_username or 'N/A'} IP: {safe_ip or 'N/A'} "
            f"[{event_id}] [corr={_hr_corr} req={_hr_req}]",
        )

        if severity in ["high", "critical"] and not is_notice:
            security_logger = logging.getLogger("security.alerts")
            if severity == "critical":
                security_logger.critical(json.dumps(security_event))
            else:
                security_logger.error(json.dumps(security_event))

            if _get_config().security.REAL_TIME_ALERTING_ENABLED:
                await self._trigger_security_alert(security_event)

        await _broadcast_audit_event(security_event)

        _increment_audit_metric(event_type=safe_event_type, severity=severity)

    async def log_event(
        self,
        event_type: str,
        username: str | None = None,
        details: dict[str, Any] | None = None,
        severity: str = "INFO",
    ) -> str:
        severity_map = {
            "INFO": "low",
            "WARNING": "medium",
            "ERROR": "high",
            "CRITICAL": "critical",
            "info": "low",
            "warning": "medium",
            "error": "high",
            "critical": "critical",
        }

        mapped_severity = severity_map.get(severity, "medium")

        return await self.log_security_event(
            event_type=event_type,
            username=username,
            details=details,
            severity=mapped_severity,
        )

    async def log_authorization_failure(
        self,
        username: str,
        resource: str,
        required_roles: list[str],
        user_roles: list[str],
        ip_address: str,
    ) -> str:
        details = {
            "resource": resource,
            "required_roles": required_roles,
            "user_roles": user_roles,
            "access_denied": True,
        }

        return await self.log_security_event(
            event_type="authorization_failure",
            username=username,
            ip_address=ip_address,
            details=details,
            severity="medium",
        )

    async def generate_audit_report(
        self,
        start_date: datetime,
        end_date: datetime,
        event_types: list[str] | None = None,
    ) -> dict[str, Any]:
        try:
            report = {
                "period": {
                    "start_date": start_date.isoformat(),
                    "end_date": end_date.isoformat(),
                },
                "summary": {
                    "total_events": 0,
                    "auth_attempts": 0,
                    "successful_logins": 0,
                    "failed_logins": 0,
                    "security_events": 0,
                    "unique_users": set(),
                    "unique_ips": set(),
                },
                "events_by_type": {},
                "top_users": {},
                "top_ips": {},
                "suspicious_activities": [],
            }

            auth_keys = await _get_db().keys("auth_attempt:*")
            for key in auth_keys:
                attempt_data = await _get_db().get(key)
                if attempt_data:
                    attempt_time = datetime.fromisoformat(
                        attempt_data["timestamp"].replace("Z", "+00:00")
                    )
                    if start_date <= attempt_time <= end_date:
                        report["summary"]["total_events"] += 1
                        report["summary"]["auth_attempts"] += 1

                        if attempt_data["success"]:
                            report["summary"]["successful_logins"] += 1
                        else:
                            report["summary"]["failed_logins"] += 1

                        report["summary"]["unique_users"].add(attempt_data["username"])
                        report["summary"]["unique_ips"].add(attempt_data["ip_address"])

            event_keys = await _get_db().keys("security_event:*")
            for key in event_keys:
                event_data = await _get_db().get(key)
                if event_data:
                    event_time = datetime.fromisoformat(
                        event_data["timestamp"].replace("Z", "+00:00")
                    )
                    if start_date <= event_time <= end_date:
                        if (
                            event_types is None
                            or event_data["event_type"] in event_types
                        ):
                            report["summary"]["total_events"] += 1
                            report["summary"]["security_events"] += 1

                            event_type = event_data["event_type"]
                            report["events_by_type"][event_type] = (
                                report["events_by_type"].get(event_type, 0) + 1
                            )

            report["summary"]["unique_users"] = len(report["summary"]["unique_users"])
            report["summary"]["unique_ips"] = len(report["summary"]["unique_ips"])

            _get_module_logger(__name__).info(
                f"Generated audit report for period {start_date} to {end_date}"
            )
            return report

        except Exception as e:
            _get_module_logger(__name__).error(f"Failed to generate audit report: {e}")
            return {"error": str(e)}

    async def _track_failed_attempt_patterns(
        self, username: str, ip_address: str, method: str
    ):
        try:
            user_key = f"failed_attempts_user:{username}"
            ip_key = f"failed_attempts_ip:{ip_address}"
            method_key = f"failed_attempts_method:{method}"
            await _get_db().increment(user_key)
            await _get_db().increment(ip_key)
            await _get_db().increment(method_key)

            _FAILED_ATTEMPTS_TTL = 86400
            for key in (user_key, ip_key, method_key):
                try:
                    await _get_db().expire(key, _FAILED_ATTEMPTS_TTL)
                except Exception as _expire_err:
                    _get_module_logger(__name__).debug(
                        "failed_attempts TTL refresh skipped (%s): %s", key, _expire_err
                    )

            user_failures = await _get_db().get(user_key) or 0
            ip_failures = await _get_db().get(ip_key) or 0

            if user_failures > 10:
                await self.log_security_event(
                    "suspicious_activity",
                    username=username,
                    ip_address=ip_address,
                    details={
                        "pattern": "excessive_failed_attempts_user",
                        "count": user_failures,
                        "method": method,
                    },
                    severity="high",
                )

            if ip_failures > 20:
                await self.log_security_event(
                    "suspicious_activity",
                    ip_address=ip_address,
                    details={
                        "pattern": "excessive_failed_attempts_ip",
                        "count": ip_failures,
                        "method": method,
                    },
                    severity="high",
                )

        except Exception as e:
            _get_module_logger(__name__).error(
                f"Failed to track failed attempt patterns: {e}"
            )

    async def _trigger_security_alert(self, security_event: dict[str, Any]):
        try:
            _get_module_logger(__name__).critical(
                f"SECURITY ALERT: {security_event['event_type']} - {security_event['event_id']}"
            )

            await _get_db().set(
                f"security_alert:{security_event['event_id']}",
                {
                    "alert_generated": datetime.now(UTC).isoformat(),
                    "event": security_event,
                    "status": "new",
                    "priority": "high",
                },
                expire=86400 * 7,
            )

        except Exception as e:
            _get_module_logger(__name__).error(f"Failed to trigger security alert: {e}")


audit_logger = AuditLogger()
