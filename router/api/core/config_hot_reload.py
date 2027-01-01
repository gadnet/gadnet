#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import os
from collections.abc import Iterable

from ..infrastructure.logging.logger_factory import get_module_logger
from .config import TRAFFIC_ACCT_MODE_EPOCH_KEY, _get_system_value, get_config

_logger = get_module_logger(__name__)

TRAFFIC_ACCT_MODE_PUBSUB_CHANNEL = "traffic:acct_mode_changed"

_VALID_TRAFFIC_ACCT_MODES = frozenset({"off", "aggregate", "per-device"})


def apply_traffic_acct_mode_live(new_mode: str, *, epoch: str | None = None) -> bool:
    mode = (new_mode or "").strip()
    if mode not in _VALID_TRAFFIC_ACCT_MODES:
        mode = _get_system_value("TRAFFIC_ACCT_MODE", "per-device")
        if mode not in _VALID_TRAFFIC_ACCT_MODES:
            return False
    monitoring = get_config().monitoring
    if epoch is None:
        epoch = str(_get_system_value(TRAFFIC_ACCT_MODE_EPOCH_KEY, ""))
    revision = monitoring.traffic_acct_mode_revision
    if monitoring.apply_traffic_acct_mode(mode, epoch=epoch) and (
        revision != monitoring.traffic_acct_mode_revision
    ):
        _logger.info(f"Traffic accounting mode applied live: {mode}")
        return True
    return False


def _kick_traffic_poll_job() -> None:
    try:
        from datetime import UTC, datetime

        from api.scheduling.scheduler import get_scheduler

        sched = get_scheduler()
        if sched is None:
            return
        sched.modify_job("traffic_accounting_poll", next_run_time=datetime.now(UTC))
        _logger.debug("Traffic accounting poll rescheduled to run now")
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"Traffic accounting poll kick skipped: {exc!r}")


def reconcile_traffic_mode() -> None:
    from .config import _load_system_conf

    fresh = _load_system_conf()
    if fresh:
        _apply_traffic_snapshot(fresh)


def _apply_traffic_snapshot(fresh: dict[str, str]) -> bool:
    mode = fresh.get("TRAFFIC_ACCT_MODE", "per-device")
    if mode not in _VALID_TRAFFIC_ACCT_MODES:
        return False
    _apply_live_snapshot(fresh, ("TRAFFIC_ACCT_MODE", TRAFFIC_ACCT_MODE_EPOCH_KEY))
    return apply_traffic_acct_mode_live(
        mode, epoch=fresh.get(TRAFFIC_ACCT_MODE_EPOCH_KEY, "")
    )


def reconcile_live_system_values() -> None:
    from . import config

    fresh = config._load_system_conf()
    if fresh:
        _apply_live_snapshot(fresh, _live_system_keys())


def _live_system_keys() -> frozenset[str]:
    from api.admin.routes.settings_schema import SETTINGS_FIELDS

    return frozenset(
        key
        for key, field in SETTINGS_FIELDS.items()
        if field.hot_reload_channel == f"config:changed:{key}"
        and not key.startswith("IPS_")
    )


def _apply_live_snapshot(fresh: dict[str, str], keys: Iterable[str]) -> None:
    from . import config

    for key in keys:
        if key in fresh:
            config.SYSTEM_CONFIG[key] = fresh[key]
        else:
            config.SYSTEM_CONFIG.pop(key, None)


async def traffic_acct_mode_pubsub_listener(*, kick_poll_job: bool = False) -> None:
    from redis.exceptions import TimeoutError as RedisTimeoutError

    from . import database
    from .pubsub_utils import iter_pubsub_messages

    snapshot = _SystemConfSnapshot()

    async def refresh() -> None:
        fresh = await snapshot.read_if_changed()
        if fresh and _apply_traffic_snapshot(fresh) and kick_poll_job:
            _kick_traffic_poll_job()

    subscribed_once = False
    while True:
        try:
            client = database.db.redis_backend.client if database.db else None
            if client is None:
                await refresh()
                await asyncio.sleep(5.0)
                continue

            pubsub = client.pubsub()
            try:
                await pubsub.subscribe(TRAFFIC_ACCT_MODE_PUBSUB_CHANNEL)
                (_logger.debug if subscribed_once else _logger.info)(
                    "Traffic accounting mode pubsub listener: subscribed to "
                    f"{TRAFFIC_ACCT_MODE_PUBSUB_CHANNEL}"
                )
                subscribed_once = True
                await refresh()
                async for _message in iter_pubsub_messages(pubsub, on_idle=refresh):
                    await refresh()
            finally:
                try:
                    await pubsub.aclose()
                except Exception as exc:
                    _logger.debug("Pubsub close failed: %r", exc)
        except asyncio.CancelledError:
            _logger.info("Traffic accounting mode pubsub listener cancelled")
            raise
        except (TimeoutError, RedisTimeoutError) as exc:
            _logger.debug(
                f"Traffic accounting mode pubsub listener idle/timeout: {exc!r} "
                "— reconnecting in 10s"
            )
            await asyncio.sleep(10.0)
        except Exception as exc:  # noqa: BLE001
            _logger.warning(
                f"Traffic accounting mode pubsub listener error: {exc!r} "
                "— retrying in 10s"
            )
            await asyncio.sleep(10.0)


CONFIG_CHANGED_PATTERN = "config:changed:*"
_CONFIG_CHANGED_PREFIX = CONFIG_CHANGED_PATTERN.removesuffix("*")


_SystemConfRevision = tuple[str, int, int, int, int, int]


def _system_conf_revision() -> _SystemConfRevision | None:
    from . import config

    path = config._find_system_conf_path()
    if path is None:
        return None
    try:
        stat = os.stat(path)
    except OSError:
        return None
    return (
        path,
        stat.st_dev,
        stat.st_ino,
        stat.st_size,
        stat.st_mtime_ns,
        stat.st_ctime_ns,
    )


class _SystemConfSnapshot:
    def __init__(self) -> None:
        self._loaded_revision: _SystemConfRevision | None = None

    async def read_if_changed(self) -> dict[str, str] | None:
        from . import config

        revision = await asyncio.to_thread(_system_conf_revision)
        if revision is None or revision == self._loaded_revision:
            return None
        try:
            fresh = await asyncio.to_thread(config._read_system_conf, revision[0])
        except (OSError, UnicodeError) as exc:
            _logger.warning("Live system.conf read failed: %s", exc)
            return None
        if fresh and _system_conf_revision() == revision:
            self._loaded_revision = revision
            return fresh
        return None


def apply_system_value_from_disk(key: str) -> bool:
    from . import config

    if key not in _live_system_keys():
        return False
    fresh = config._load_system_conf()
    if not fresh:
        return False
    _apply_live_snapshot(fresh, (key,))
    return True


async def config_changed_pubsub_listener() -> None:
    from redis.exceptions import TimeoutError as RedisTimeoutError

    from . import database
    from .pubsub_utils import iter_pubsub_messages

    keys = _live_system_keys()
    snapshot = _SystemConfSnapshot()

    async def refresh() -> None:
        fresh = await snapshot.read_if_changed()
        if fresh:
            _apply_live_snapshot(fresh, keys)

    subscribed_once = False
    while True:
        try:
            client = database.db.redis_backend.client if database.db else None
            if client is None:
                await asyncio.sleep(5.0)
                continue
            pubsub = client.pubsub()
            try:
                await pubsub.psubscribe(CONFIG_CHANGED_PATTERN)
                (_logger.debug if subscribed_once else _logger.info)(
                    f"Config change listener: subscribed to {CONFIG_CHANGED_PATTERN}"
                )
                subscribed_once = True
                await refresh()
                async for message in iter_pubsub_messages(
                    pubsub, pattern=True, on_idle=refresh
                ):
                    channel = message.get("channel")
                    if isinstance(channel, bytes):
                        channel = channel.decode("utf-8", "replace")
                    if isinstance(channel, str) and channel.startswith(
                        _CONFIG_CHANGED_PREFIX
                    ):
                        key = channel.removeprefix(_CONFIG_CHANGED_PREFIX)
                        if key in keys:
                            await refresh()
            finally:
                try:
                    await pubsub.aclose()
                except Exception as exc:
                    _logger.debug("Pubsub close failed: %r", exc)
        except asyncio.CancelledError:
            _logger.info("Config change listener cancelled")
            raise
        except (TimeoutError, RedisTimeoutError) as exc:
            _logger.debug(f"Config change listener idle/timeout: {exc!r}")
            await asyncio.sleep(10.0)
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"Config change listener error: {exc!r} - retrying in 10s")
            await asyncio.sleep(10.0)


__all__ = [
    "CONFIG_CHANGED_PATTERN",
    "TRAFFIC_ACCT_MODE_PUBSUB_CHANNEL",
    "apply_system_value_from_disk",
    "apply_traffic_acct_mode_live",
    "config_changed_pubsub_listener",
    "traffic_acct_mode_pubsub_listener",
]
