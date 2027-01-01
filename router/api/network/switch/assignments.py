#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import weakref
from typing import Any

from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

SWITCH_ASSIGNMENTS_KEY = "system:switch_port_assignments"

_LOOP_LOCKS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
    weakref.WeakKeyDictionary()
)


def _lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _LOOP_LOCKS.get(loop)
    if lock is None:
        lock = _LOOP_LOCKS[loop] = asyncio.Lock()
    return lock


class SwitchStateUnreadable(Exception):
    pass


async def _load(*, require_complete: bool = False) -> dict[str, dict[str, Any]]:
    try:
        if require_complete:
            (data,) = await db.mget_confirmed_records([SWITCH_ASSIGNMENTS_KEY])
            if data is not None and not isinstance(data, dict):
                raise ValueError("Invalid switch assignment register")
        else:
            data = await db.get(SWITCH_ASSIGNMENTS_KEY)
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"Switch port assignments unreadable: {e}")
        raise SwitchStateUnreadable(SWITCH_ASSIGNMENTS_KEY) from e
    return dict(data) if isinstance(data, dict) else {}


def _ports_of(
    entry: Any, *, require_complete: bool = False
) -> dict[int, dict[str, Any]]:
    ports = entry.get("ports") if isinstance(entry, dict) else None
    if require_complete and not isinstance(ports, dict):
        raise SwitchStateUnreadable(SWITCH_ASSIGNMENTS_KEY)
    out: dict[int, dict[str, Any]] = {}
    for key, rec in (ports or {}).items():
        try:
            port = int(key)
            vlan_id = int(rec["vlan_id"])
        except (KeyError, TypeError, ValueError):
            if require_complete:
                raise SwitchStateUnreadable(SWITCH_ASSIGNMENTS_KEY) from None
            continue
        if require_complete and (port < 1 or not 1 <= vlan_id <= 4094):
            raise SwitchStateUnreadable(SWITCH_ASSIGNMENTS_KEY)
        out[port] = {"vlan_id": vlan_id, "zone_id": str(rec.get("zone_id") or "")}
    return out


async def load_all() -> dict[str, dict[int, dict[str, Any]]]:
    return {mac: _ports_of(entry) for mac, entry in (await _load()).items()}


async def ports_of(
    mac: str, *, require_complete: bool = False
) -> dict[int, dict[str, Any]] | None:
    entry = (await _load(require_complete=require_complete)).get(mac.upper())
    return (
        None if entry is None else _ports_of(entry, require_complete=require_complete)
    )


async def replace(mac: str, ports: dict[int, dict[str, Any]], label: str) -> None:
    async with _lock():
        data = await _load()
        data[mac.upper()] = {
            "label": label,
            "ports": {
                str(p): {"vlan_id": int(r["vlan_id"]), "zone_id": r.get("zone_id", "")}
                for p, r in sorted(ports.items())
            },
        }
        await db.set(SWITCH_ASSIGNMENTS_KEY, data)


async def record(mac: str, port: int, vlan_id: int, zone_id: str, label: str) -> None:
    async with _lock():
        data = await _load()
        entry = data.get(mac.upper())
        if not isinstance(entry, dict):
            entry = {"label": label, "ports": {}}
        entry["label"] = label or entry.get("label", "")
        entry.setdefault("ports", {})[str(port)] = {
            "vlan_id": int(vlan_id),
            "zone_id": zone_id,
        }
        data[mac.upper()] = entry
        await db.set(SWITCH_ASSIGNMENTS_KEY, data)


async def forget(mac: str, port: int, label: str = "") -> None:
    async with _lock():
        data = await _load()
        entry = data.get(mac.upper())
        if not isinstance(entry, dict):
            entry = {"label": label, "ports": {}}
        entry.setdefault("ports", {}).pop(str(port), None)
        data[mac.upper()] = entry
        await db.set(SWITCH_ASSIGNMENTS_KEY, data)


async def forget_ports(mac: str, ports: list[int]) -> None:
    if not ports:
        return
    async with _lock():
        data = await _load()
        entry = data.get(mac.upper())
        if not isinstance(entry, dict):
            return
        stored = entry.setdefault("ports", {})
        for port in ports:
            stored.pop(str(port), None)
        data[mac.upper()] = entry
        await db.set(SWITCH_ASSIGNMENTS_KEY, data)


async def vlan_in_use(mac: str, vlan_id: int) -> bool:
    ports = await ports_of(mac) or {}
    return any(rec["vlan_id"] == vlan_id for rec in ports.values())


async def switch_ports_using_zone(zone_id: str) -> list[str]:
    out: list[str] = []
    for mac, entry in sorted((await _load()).items()):
        label = str(entry.get("label") or mac) if isinstance(entry, dict) else mac
        for port, rec in sorted(_ports_of(entry).items()):
            if rec["zone_id"] == zone_id:
                out.append(f"{label} port {port}")
    return out


__all__ = [
    "SWITCH_ASSIGNMENTS_KEY",
    "SwitchStateUnreadable",
    "forget",
    "forget_ports",
    "load_all",
    "ports_of",
    "record",
    "replace",
    "switch_ports_using_zone",
    "vlan_in_use",
]
