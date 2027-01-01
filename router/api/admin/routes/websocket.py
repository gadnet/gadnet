import asyncio
import json
import uuid
from collections import defaultdict, deque
from datetime import UTC, datetime
from time import monotonic
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import Response, StreamingResponse
from redis.exceptions import ResponseError

from api.auth.dependencies import require_admin
from api.i18n import _
from api.infrastructure.errors.responses import media_response
from api.infrastructure.logging.logger_factory import get_module_logger

from ...auth.models import User
from ...core.exceptions import HTTPValidationError
from ...monitoring.metrics import sse_active_connections
from ..pwa import _blocked_connections_24h, invalidate_dashboard_cache

_audit_silent_logger = get_module_logger(__name__)
websocket_router = APIRouter(
    prefix="/admin/api",
    tags=["websocket"],
    dependencies=[Depends(require_admin)],
)

from api.core.config import _get_system_value

MAX_SSE_CONNECTIONS = _get_system_value("MAX_SSE_CONNECTIONS", 100, int)

SSE_REDIS_RELAY_ENABLED = _get_system_value("SSE_REDIS_RELAY_ENABLED", True, bool)

_SSE_RELAY_POLL_TIMEOUT_SEC = _get_system_value(
    "SSE_RELAY_POLL_TIMEOUT_SEC", 15.0, float
)

ORIGIN_ID = uuid.uuid4().hex

_REDIS_EVENT_ID_KEY = "sse:event_id"


def _stream_key(channel: str) -> str:
    return f"sse:events:{channel}"


def _bcast_key(channel: str) -> str:
    return f"sse:bcast:{channel}"


_BCAST_PATTERN = "sse:bcast:*"

ALLOWED_CHANNELS: frozenset[str] = frozenset(
    {
        "devices",
        "firewall",
        "zones",
        "certs",
        "audit",
        "system",
        "connections",
        "sessions",
        "users",
        "browser",
    }
)

_DASHBOARD_INVALIDATING_CHANNELS: frozenset[str] = frozenset(
    {"devices", "firewall", "certs", "zones", "sessions", "users"}
)

_DASHBOARD_CHANNEL_PANELS: dict[str, list[str]] = {
    "devices": ["device_stats", "admin_device"],
    "firewall": ["health_checks", "security_summary"],
    "certs": ["health_checks", "crypto_summary"],
    "zones": ["device_stats", "admin_device"],
    "sessions": ["session_stats"],
    "users": ["session_stats"],
}

_REPLAY_BUFFER_MAXLEN = 1000
_channel_buffers: dict[str, deque[dict[str, Any]]] = defaultdict(
    lambda: deque(maxlen=_REPLAY_BUFFER_MAXLEN)
)

_channel_subscribers: dict[str, set[asyncio.Queue]] = defaultdict(set)

_event_counter: int = 0

_total_connections: int = 0
_state_lock = asyncio.Lock()

logger = get_module_logger(__name__)


def _redis_client() -> Any:
    try:
        from ...core.database import db

        return db.redis_backend.client
    except Exception:
        return None


def _next_event_id() -> int:
    global _event_counter
    _event_counter += 1
    return _event_counter


async def _alloc_event_id() -> int:
    if SSE_REDIS_RELAY_ENABLED:
        client = _redis_client()
        if client is not None:
            try:
                return int(await client.incr(_REDIS_EVENT_ID_KEY))
            except Exception:
                logger.debug("SSE relay: INCR failed, using local id", exc_info=True)
    return _next_event_id()


def _invalidate_caches_for(channel: str) -> None:
    if channel in _DASHBOARD_INVALIDATING_CHANNELS:
        try:
            invalidate_dashboard_cache(panels=_DASHBOARD_CHANNEL_PANELS.get(channel))
        except Exception:
            logger.debug("invalidate_dashboard_cache raised", exc_info=True)

    if channel == "devices":
        try:
            from ...devices import device_manager

            device_manager.invalidate_devices_cache()
        except Exception:
            logger.debug("invalidate_devices_cache raised", exc_info=True)


async def _fanout_local(channel: str, envelope: dict[str, Any]) -> None:
    if channel == "browser" and envelope.get("event") == "policy_dirty":
        from ...updates.family_dns_sync import request_sync

        request_sync()

    async with _state_lock:
        subscribers = list(_channel_subscribers.get(channel, ()))

    dead: list[asyncio.Queue] = []
    for queue in subscribers:
        try:
            queue.put_nowait(envelope)
        except asyncio.QueueFull:
            dead.append(queue)

    if dead:
        async with _state_lock:
            for q in dead:
                _channel_subscribers.get(channel, set()).discard(q)


async def _relay_publish(
    channel: str, eid: int, envelope: dict[str, Any], persist: bool
) -> None:
    client = _redis_client()
    if client is None:
        return
    payload = json.dumps(envelope, default=str)
    try:
        if persist:
            try:
                await client.xadd(
                    _stream_key(channel),
                    {"d": payload},
                    id=f"{eid}-0",
                    maxlen=_REPLAY_BUFFER_MAXLEN,
                    approximate=True,
                )
            except ResponseError:
                await client.xadd(
                    _stream_key(channel),
                    {"d": payload},
                    maxlen=_REPLAY_BUFFER_MAXLEN,
                    approximate=True,
                )
        await client.publish(_bcast_key(channel), payload)
    except Exception:
        logger.debug("SSE relay publish failed; delivered locally only", exc_info=True)


async def broadcast(
    channel: str,
    event_type: str,
    data: dict[str, Any],
    *,
    persist: bool = True,
) -> int:
    if channel not in ALLOWED_CHANNELS:
        logger.warning("broadcast() called with unknown channel: %s", channel)
        return 0

    eid = await _alloc_event_id()
    envelope = {
        "id": eid,
        "channel": channel,
        "event": event_type,
        "data": data,
        "ts": datetime.now(UTC).isoformat(),
        "origin": ORIGIN_ID,
    }

    if persist:
        _channel_buffers[channel].append(envelope)

    if SSE_REDIS_RELAY_ENABLED:
        await _relay_publish(channel, eid, envelope, persist)

    _invalidate_caches_for(channel)

    await _fanout_local(channel, envelope)

    return eid


async def sse_redis_subscriber() -> None:
    if not SSE_REDIS_RELAY_ENABLED:
        return

    backoff = 1.0
    while True:
        client = _redis_client()
        if client is None:
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30.0)
            continue

        pubsub = None
        try:
            pubsub = client.pubsub()
            await pubsub.psubscribe(_BCAST_PATTERN)
            backoff = 1.0
            logger.info("SSE relay subscriber: listening on %s", _BCAST_PATTERN)
            while True:
                message = await pubsub.get_message(
                    ignore_subscribe_messages=True,
                    timeout=_SSE_RELAY_POLL_TIMEOUT_SEC,
                )
                if message is None:
                    continue
                if message.get("type") != "pmessage":
                    continue
                await _handle_relay_message(message.get("data"))
        except asyncio.CancelledError:
            logger.debug("SSE relay subscriber cancelled")
            raise
        except Exception as exc:
            logger.warning(
                "SSE relay subscriber error (%s); reconnecting", exc, exc_info=True
            )
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30.0)
        finally:
            if pubsub is not None:
                try:
                    await pubsub.aclose()
                except Exception:
                    try:
                        await pubsub.close()
                    except Exception:
                        logger.debug("SSE relay: pubsub close failed", exc_info=True)


async def _handle_relay_message(raw: Any) -> bool:
    envelope = _decode_envelope(raw)
    if envelope is None:
        return False
    if envelope.get("origin") == ORIGIN_ID:
        return False
    channel = envelope.get("channel")
    if channel not in ALLOWED_CHANNELS:
        return False
    _invalidate_caches_for(channel)
    await _fanout_local(channel, envelope)
    return True


def _decode_envelope(raw: Any) -> dict[str, Any] | None:
    try:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        env = json.loads(raw)
        if isinstance(env, dict):
            return env
    except Exception:
        logger.debug("SSE relay: undecodable envelope", exc_info=True)
    return None


def _decode_stream_fields(fields: Any) -> dict[str, Any] | None:
    try:
        raw = None
        if isinstance(fields, dict):
            raw = fields.get("d")
            if raw is None:
                raw = fields.get(b"d")
        if raw is None:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        env = json.loads(raw)
        return env if isinstance(env, dict) else None
    except Exception:
        return None


async def broadcast_device_update(event_type: str, data: dict[str, Any]) -> None:
    await broadcast("devices", event_type, data)


async def _enrich_device_payload(payload: dict[str, Any]) -> dict[str, Any]:
    try:
        from ...devices.manager import device_manager

        stats = await device_manager.get_device_stats()
        if hasattr(stats, "model_dump"):
            stats_dict = stats.model_dump()
        elif isinstance(stats, dict):
            stats_dict = stats
        else:
            stats_dict = {}

        if "total_devices" in stats_dict:
            payload.setdefault("total_devices", stats_dict.get("total_devices", 0))
        if "online_devices" in stats_dict:
            payload.setdefault("online_devices", stats_dict.get("online_devices", 0))

        blocked = await _blocked_connections_24h()
        if blocked is not None:
            payload.setdefault("blocked_today", blocked)
    except Exception:
        logger.debug("device payload enrichment failed", exc_info=True)
    return payload


async def notify_device_change(
    event_type: str, mac_address: str, device_data: dict[str, Any] | None = None
) -> None:
    payload: dict[str, Any] = {"mac_address": mac_address, **(device_data or {})}
    await _enrich_device_payload(payload)
    await broadcast("devices", event_type, payload)


async def notify_firewall_change(event_type: str, rule_summary: dict[str, Any]) -> None:
    await broadcast("firewall", event_type, dict(rule_summary or {}))


async def notify_cert_change(event_type: str, cert_summary: dict[str, Any]) -> None:
    await broadcast("certs", event_type, dict(cert_summary or {}))


async def notify_zone_change(event_type: str, zone_summary: dict[str, Any]) -> None:
    await broadcast("zones", event_type, dict(zone_summary or {}))


async def _attach(queue: asyncio.Queue, channels: list[str]) -> bool:
    global _total_connections
    async with _state_lock:
        if _total_connections >= MAX_SSE_CONNECTIONS:
            logger.warning(
                "SSE connection rejected: limit exceeded (%d)", MAX_SSE_CONNECTIONS
            )
            return False
        _total_connections += 1
        for ch in channels:
            _channel_subscribers[ch].add(queue)
            sse_active_connections.labels(channel=ch).inc()
        logger.debug("SSE attached. channels=%s total=%d", channels, _total_connections)
        return True


async def _detach(queue: asyncio.Queue, channels: list[str]) -> None:
    global _total_connections
    async with _state_lock:
        for ch in channels:
            subs = _channel_subscribers.get(ch)
            if subs and queue in subs:
                subs.discard(queue)
                sse_active_connections.labels(channel=ch).dec()
        _total_connections = max(0, _total_connections - 1)
        logger.debug("SSE detached. channels=%s total=%d", channels, _total_connections)


async def _current_max_event_id() -> int:
    if SSE_REDIS_RELAY_ENABLED:
        client = _redis_client()
        if client is not None:
            try:
                cur = await client.get(_REDIS_EVENT_ID_KEY)
                if cur is not None:
                    return int(cur)
            except Exception:
                logger.debug("SSE relay: GET event_id failed", exc_info=True)
    return _event_counter


async def _parse_last_event_id(raw: str | None) -> int:
    if not raw:
        return 0
    try:
        candidate = int(raw)
    except (TypeError, ValueError):
        return 0
    if candidate < 0:
        return 0
    ceiling = await _current_max_event_id()
    if candidate > ceiling + _REPLAY_BUFFER_MAXLEN * 16:
        return 0
    return candidate


def _format_sse(envelope: dict[str, Any]) -> str:
    payload = {
        "channel": envelope["channel"],
        "ts": envelope["ts"],
        **envelope["data"],
    }
    return (
        f"id: {envelope['id']}\n"
        f"event: {envelope['event']}\n"
        f"data: {json.dumps(payload, default=str)}\n\n"
    )


async def _replay_for(channels: list[str], last_id: int) -> list[dict[str, Any]]:
    if last_id <= 0:
        return []

    if SSE_REDIS_RELAY_ENABLED:
        client = _redis_client()
        if client is not None:
            try:
                pending: list[dict[str, Any]] = []
                for ch in channels:
                    entries = await client.xrange(
                        _stream_key(ch), min=f"({last_id}-0", max="+"
                    )
                    for _sid, fields in entries:
                        env = _decode_stream_fields(fields)
                        if env is not None and env.get("id", 0) > last_id:
                            pending.append(env)
                pending.sort(key=lambda e: e["id"])
                return pending
            except Exception:
                logger.debug(
                    "SSE relay: XRANGE replay failed, deque fallback", exc_info=True
                )

    pending = []
    for ch in channels:
        for envelope in _channel_buffers.get(ch, ()):
            if envelope["id"] > last_id:
                pending.append(envelope)
    pending.sort(key=lambda e: e["id"])
    return pending


async def _multi_channel_generator(
    request: Request,
    queue: asyncio.Queue,
    channels: list[str],
    last_id: int,
):
    try:
        connected_envelope = {
            "id": 0,
            "channel": "system",
            "event": "connected",
            "data": {"channels": channels, "since_id": last_id},
            "ts": datetime.now(UTC).isoformat(),
        }
        yield _format_sse(connected_envelope)

        for envelope in await _replay_for(channels, last_id):
            yield _format_sse(envelope)
            if await request.is_disconnected():
                return

        while True:
            if await request.is_disconnected():
                break
            try:
                envelope = await asyncio.wait_for(queue.get(), timeout=30.0)
                yield _format_sse(envelope)
            except TimeoutError:
                ping = {
                    "id": 0,
                    "channel": "system",
                    "event": "ping",
                    "data": {"time": datetime.now(UTC).isoformat()},
                    "ts": datetime.now(UTC).isoformat(),
                }
                yield _format_sse(ping)
    except asyncio.CancelledError as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )
    finally:
        await _detach(queue, channels)


_SSE_HEADERS = {
    "Cache-Control": "no-cache",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no",
}


@websocket_router.get(
    "/events",
    status_code=status.HTTP_200_OK,
    summary="Multi-channel SSE bus for the admin panel",
    response_class=Response,
    responses={
        200: media_response("Administrative event stream.", text=("text/event-stream",))
    },
)
async def admin_events_stream(
    request: Request,
    channels: str = Query(
        "devices",
        description=(
            "Comma-separated list of channels to subscribe to. "
            "Allowed: " + ",".join(sorted(ALLOWED_CHANNELS))
        ),
    ),
    current_user: User = Depends(require_admin),
):
    requested = [c.strip() for c in channels.split(",") if c.strip()]
    valid = [c for c in requested if c in ALLOWED_CHANNELS]
    if not valid:
        allowed_list = ", ".join(sorted(ALLOWED_CHANNELS))
        raise HTTPValidationError(
            detail=_(
                "INVALID_CHANNELS: no requested channel is in the allowed set (%(allowed_list)s)."
            )
            % {"allowed_list": allowed_list}
        )

    last_id = await _parse_last_event_id(request.headers.get("Last-Event-ID"))
    queue: asyncio.Queue = asyncio.Queue(maxsize=200)

    if not await _attach(queue, valid):
        from fastapi.responses import JSONResponse

        return JSONResponse(
            status_code=503,
            content={
                "error": "TOO_MANY_CONNECTIONS",
                "message": _("SSE connection limit exceeded. Please try again later."),
            },
        )

    return StreamingResponse(
        _multi_channel_generator(request, queue, valid, last_id),
        media_type="text/event-stream",
        headers=_SSE_HEADERS,
    )


@websocket_router.get(
    "/devices/stream",
    status_code=status.HTTP_200_OK,
    summary="Legacy single-channel SSE alias for the devices channel",
    response_class=Response,
    responses={
        200: media_response("Device event stream.", text=("text/event-stream",))
    },
)
async def device_updates_stream(
    request: Request, current_user: User = Depends(require_admin)
):
    last_id = await _parse_last_event_id(request.headers.get("Last-Event-ID"))
    queue: asyncio.Queue = asyncio.Queue(maxsize=100)

    if not await _attach(queue, ["devices"]):
        from fastapi.responses import JSONResponse

        return JSONResponse(
            status_code=503,
            content={
                "error": "TOO_MANY_CONNECTIONS",
                "message": _("SSE connection limit exceeded. Please try again later."),
            },
        )

    return StreamingResponse(
        _multi_channel_generator(request, queue, ["devices"], last_id),
        media_type="text/event-stream",
        headers=_SSE_HEADERS,
    )


async def stream_connection_counts() -> tuple[int, dict[str, int]]:
    async with _state_lock:
        return _total_connections, {
            ch: len(subs) for ch, subs in _channel_subscribers.items()
        }


@websocket_router.get(
    "/devices/stream/status",
    status_code=status.HTTP_200_OK,
    summary="Admin-only diagnostic endpoint — total active SSE connections",
)
async def device_stream_status(
    current_user: User = Depends(require_admin),
) -> dict[str, Any]:
    del current_user
    max_event_id = await _current_max_event_id()
    total, per_channel = await stream_connection_counts()
    return {
        "active_connections": total,
        "per_channel": per_channel,
        "buffer_sizes": {ch: len(buf) for ch, buf in _channel_buffers.items()},
        "max_event_id": max_event_id,
        "relay_enabled": SSE_REDIS_RELAY_ENABLED,
        "origin_id": ORIGIN_ID,
        "uptime_monotonic": monotonic(),
        "timestamp": datetime.now(UTC).isoformat(),
    }
