from __future__ import annotations

import asyncio
import json
import re
from typing import Any
from uuid import uuid4

from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

ENFORCEMENT_CONTROL_CHANNEL = "gadnet:dns:enforce:control"

ACTION_RESYNC = "resync"
ACTION_ACTIVATE = "activate"
ACTION_DEACTIVATE = "deactivate"
ACTION_REFRESH_SOURCES = "refresh_sources"
_DEACTIVATION_RESULT_PREFIX = "gadnet:dns:enforce:result:"
_DEACTIVATION_RESULT_TTL = 120
_REQUEST_ID_RE = re.compile(r"[0-9a-f]{32}")


class DeactivationUnconfirmedError(RuntimeError):
    pass


def _client() -> Any | None:
    try:
        return db.redis_backend.client
    except Exception:
        return None


async def publish_command(action: str, **payload: Any) -> bool:
    client = _client()
    if client is None:
        _logger.warning(
            "enforcement control: Redis unavailable, '%s' not published",
            action,
        )
        return False
    try:
        message = json.dumps({"action": action, **payload})
        subscribers = await client.publish(ENFORCEMENT_CONTROL_CHANNEL, message)
        if not subscribers:
            _logger.warning("enforcement control: no subscriber for '%s'", action)
            return False
        _logger.info("enforcement control: published '%s'", action)
        return True
    except Exception as exc:
        _logger.warning("enforcement control: publish of '%s' failed: %s", action, exc)
        return False


async def request_source_refreshes(source_ids: list[str]) -> bool:
    from ...core.enforcer_mode import is_separate_enforcer_mode

    if is_separate_enforcer_mode():
        return await publish_command(ACTION_REFRESH_SOURCES, source_ids=source_ids)
    from .scheduler_tasks import schedule_catalogue_refreshes

    return bool(await schedule_catalogue_refreshes(source_ids))


async def request_deactivation(activation_id: str, *, timeout: float) -> None:
    client = _client()
    if client is None:
        raise DeactivationUnconfirmedError("Redis is unavailable")
    request_id = uuid4().hex
    key = _DEACTIVATION_RESULT_PREFIX + request_id
    try:
        async with asyncio.timeout(timeout):
            if not await publish_command(
                ACTION_DEACTIVATE, activation_id=activation_id, request_id=request_id
            ):
                raise DeactivationUnconfirmedError("No enforcer accepted the command")
            while True:
                result = await client.get(key)
                if result in (b"confirmed", "confirmed"):
                    return
                if result in (b"unconfirmed", "unconfirmed"):
                    raise DeactivationUnconfirmedError(
                        "Enforcer did not complete deactivation"
                    )
                await asyncio.sleep(0.25)
    except DeactivationUnconfirmedError:
        raise
    except Exception as exc:
        raise DeactivationUnconfirmedError(
            "Enforcer acknowledgement unavailable"
        ) from exc


async def _acknowledge_deactivation(request_id: Any, confirmed: bool) -> None:
    if not isinstance(request_id, str) or not _REQUEST_ID_RE.fullmatch(request_id):
        return
    client = _client()
    if client is None:
        return
    await client.set(
        _DEACTIVATION_RESULT_PREFIX + request_id,
        "confirmed" if confirmed else "unconfirmed",
        ex=_DEACTIVATION_RESULT_TTL,
        nx=True,
    )


async def enforcement_control_subscriber() -> None:
    from ...core.pubsub_utils import iter_pubsub_messages
    from .conditional_manager import conditional_block_manager

    backoff = 1.0
    while True:
        client = _client()
        if client is None:
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30.0)
            continue

        pubsub = None
        try:
            pubsub = client.pubsub()
            await pubsub.subscribe(ENFORCEMENT_CONTROL_CHANNEL)
            backoff = 1.0
            _logger.info(
                "enforcement control subscriber listening on %s",
                ENFORCEMENT_CONTROL_CHANNEL,
            )
            async for message in iter_pubsub_messages(pubsub):
                try:
                    raw = message.get("data")
                    if isinstance(raw, bytes):
                        raw = raw.decode("utf-8")
                    command = json.loads(raw)
                    await _apply_command(conditional_block_manager, command)
                except Exception:
                    _logger.warning(
                        "enforcement control: applying command failed", exc_info=True
                    )
        except asyncio.CancelledError:
            _logger.debug("enforcement control subscriber cancelled")
            raise
        except Exception:
            _logger.warning(
                "enforcement control subscriber error; reconnecting", exc_info=True
            )
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30.0)
        finally:
            if pubsub is not None:
                try:
                    await pubsub.aclose()
                except Exception:
                    _logger.debug(
                        "enforcement control pubsub close failed", exc_info=True
                    )


async def _apply_command(manager: Any, command: dict) -> None:
    action = command.get("action")
    if action == ACTION_REFRESH_SOURCES:
        from .scheduler_tasks import schedule_catalogue_refreshes

        source_ids = command.get("source_ids")
        if (
            not isinstance(source_ids, list)
            or len(source_ids) > 200
            or any(
                not isinstance(value, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value)
                for value in source_ids
            )
        ):
            raise ValueError("Invalid DNS source refresh request")
        await schedule_catalogue_refreshes(source_ids)
    elif action == ACTION_RESYNC:
        await manager.resync_enforcement()
    elif action == ACTION_ACTIVATE:
        await manager.activate_rule(
            command["rule_id"],
            command.get("zone_id") or "default",
            command.get("source_ip") or "",
            command.get("trigger_domain") or "manual",
        )
    elif action == ACTION_DEACTIVATE:
        confirmed = await manager.deactivate(command["activation_id"]) is True
        await _acknowledge_deactivation(command.get("request_id"), confirmed)
    else:
        _logger.warning("enforcement control: unknown action %r ignored", action)
