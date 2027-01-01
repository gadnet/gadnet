from __future__ import annotations

import asyncio
import json
from typing import Any

from ...core.config import _get_system_value
from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.privileged import _is_dev_host, _run_async
from .models import WireGuardConfig

_lock = asyncio.Lock()
_task: asyncio.Task | None = None
_logger = get_module_logger(__name__)


async def call(
    operation: str, payload: dict | None = None, *, timeout: float = 90.0
) -> dict[str, Any]:
    if _is_dev_host():
        raise RuntimeError(
            "WireGuard requires the Linux router and its privileged helper"
        )
    answer = await _run_async(
        "wireguard",
        [],
        json.dumps({"operation": operation, "payload": payload or {}}).encode(),
        timeout,
    )
    return json.loads(answer)


async def status() -> dict[str, Any]:
    return await call("get")


async def user_devices(username: str) -> list[str]:
    user = await db.get_user_safe(username)
    if not user:
        raise ValueError("Unknown user")
    devices = await db.get(f"user_devices:{user['uuid']}") if user.get("uuid") else None
    if devices is None:
        devices = await db.get(f"user_devices:{username}")
    if devices is not None and not isinstance(devices, list):
        raise RuntimeError("Device ownership is unreadable")
    return devices or []


async def expand(config: WireGuardConfig) -> list[str]:
    macs = set(config.devices)
    for username in config.users:
        macs.update(await user_devices(username))
    return WireGuardConfig.validate_devices(list(macs))


def config_from_public(value: dict) -> WireGuardConfig:
    return WireGuardConfig(
        **{
            k: v
            for k, v in value.items()
            if k not in {"has_private_key", "has_preshared_key"}
        }
    )


async def save(body: dict) -> dict[str, Any]:
    config = WireGuardConfig(**body)
    async with _lock:
        macs = (
            await expand(config)
            if config.enabled and config.scope == "selected"
            else []
        )
        stored = config.stored()
        stored["clear_preshared_key"] = config.clear_preshared_key
        result = await call("apply", {"config": stored, "macs": macs})
        from ...browser.events import notify_browser_policy_dirty
        from ...infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced

        notify_browser_policy_dirty(reason="wireguard")
        schedule_lbu_commit_debounced(reason="wireguard")
        return result


async def reconcile() -> None:
    async with _lock:
        current = await call("reconcile_state")
        if current.get("inactive") is True:
            return
        config = config_from_public(current["config"])
        if not config.enabled:
            return
        await call("reconcile", {"macs": await expand(config)})


async def protect_new_device(username: str, mac: str) -> None:
    if _is_dev_host():
        return
    async with _lock:
        current = await status()
        config = config_from_public(current["config"])
        if config.enabled and (config.scope == "all" or username in config.users):
            await call("reconcile", {"macs": WireGuardConfig.validate_devices([mac])})


async def _watch() -> None:
    interval = max(5, int(_get_system_value("WIREGUARD_RECONCILE_SECONDS", "15")))
    while True:
        try:
            await reconcile()
        except Exception:
            _logger.error("WireGuard reconciliation failed; retained leak barriers")
        await asyncio.sleep(interval)


async def start() -> None:
    global _task
    from ...core.admin_state import household_surface_active

    if _is_dev_host() or not household_surface_active() or _task is not None:
        return
    _task = asyncio.create_task(_watch(), name="wireguard-egress")


async def stop() -> None:
    global _task
    if _task:
        _task.cancel()
        try:
            await _task
        except asyncio.CancelledError:
            pass
        _task = None
