from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Callable
from typing import Any

from ...core.config import _get_system_value, _set_system_value, _set_system_values
from ...core.database import db

PinRole = str
PIN_ROLES: tuple[str, ...] = ("wan", "wan2", "lan", "trunk", "off")
ZONE_PREFIX = "zone:"
_ZONE_PIN_RE = re.compile(r"^zone:[a-z0-9][a-z0-9_-]{0,31}$")


def is_valid_role(role: str) -> bool:
    return role in PIN_ROLES or bool(_ZONE_PIN_RE.match(role))


def zone_of(role: str | None) -> str | None:
    if role and role.startswith(ZONE_PREFIX):
        return role[len(ZONE_PREFIX) :]
    return None


PINS_KEY = "PORT_ROLE_PINS"
STATE_KEY = "ports:state"
WAN_SWITCH_KEY = "ports:wan_switch"

MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def normalise_mac(mac: str) -> str:
    value = str(mac or "").strip().lower().replace("-", ":")
    if not MAC_RE.match(value):
        raise ValueError(f"not a MAC address: {mac!r}")
    return value


def parse_pins(raw: str | None) -> dict[str, PinRole]:
    pins: dict[str, PinRole] = {}
    for token in str(raw or "").split():
        mac, sep, role = token.partition("=")
        if not sep or not is_valid_role(role):
            continue
        try:
            pins[normalise_mac(mac)] = role
        except ValueError:
            continue
    return pins


def format_pins(pins: dict[str, PinRole]) -> str:
    return " ".join(f"{mac}={role}" for mac, role in sorted(pins.items()))


def read_pins() -> dict[str, PinRole]:
    return parse_pins(_get_system_value(PINS_KEY, ""))


async def write_pins(pins: dict[str, PinRole]) -> None:
    await asyncio.to_thread(_set_system_value, PINS_KEY, format_pins(pins))


SEEDED_KEY = "PORT_PINS_SEEDED"


def pins_seeded() -> bool:
    return str(_get_system_value(SEEDED_KEY, "false") or "").lower() == "true"


async def mark_pins_seeded() -> None:
    await asyncio.to_thread(_set_system_value, SEEDED_KEY, "true")


LINK_KEY = "PORT_LINK_SETTINGS"
LABELS_KEY = "ports:labels"


def read_conf(key: str) -> str:
    return str(_get_system_value(key, "") or "")


async def write_conf(key: str, value: str) -> None:
    await asyncio.to_thread(_set_system_value, key, value)


async def write_trunk_and_pins(trunks: str, pins: dict[str, PinRole]) -> None:
    from .zones import TRUNK_KEY

    await asyncio.to_thread(
        _set_system_values, {TRUNK_KEY: trunks, PINS_KEY: format_pins(pins)}
    )


async def load_labels() -> dict[str, dict[str, str]]:
    try:
        raw = await db.get(LABELS_KEY)
    except Exception:  # noqa: BLE001
        return {}
    return raw if isinstance(raw, dict) else {}


async def save_labels(labels: dict[str, dict[str, str]]) -> None:
    if await db.set(LABELS_KEY, labels) is False:
        raise OSError("port labels could not be persisted")


async def load_state() -> dict[str, dict[str, Any]]:
    try:
        raw = await db.get(STATE_KEY)
    except Exception:  # noqa: BLE001
        return {}
    if not isinstance(raw, dict):
        return {}
    return {key: dict(entry) for key, entry in raw.items() if isinstance(entry, dict)}


async def save_state(state: dict[str, dict[str, Any]]) -> bool:
    return await db.set(STATE_KEY, state) is True


_state_lock = asyncio.Lock()


async def update_state(mutate: Callable[[dict[str, dict[str, Any]]], bool]) -> bool:
    async with _state_lock:
        state = await load_state()
        if mutate(state):
            return await save_state(state)
        return True


async def merge_state(
    base: dict[str, dict[str, Any]], ours: dict[str, dict[str, Any]]
) -> None:
    async with _state_lock:
        fresh = await load_state()
        changed = False
        for key in set(base) | set(ours):
            if key not in ours:
                if fresh.pop(key, None) is not None:
                    changed = True
                continue
            if base.get(key) == ours[key]:
                continue
            entry = dict(ours[key])
            now_entry = fresh.get(key) or {}
            if now_entry.get("dismissed") and not entry.get("dismissed"):
                entry["dismissed"] = now_entry["dismissed"]
            if key in base and key not in fresh:
                continue
            fresh[key] = entry
            changed = True
        if changed:
            await save_state(fresh)


async def put_state_entry(key: str, entry: dict[str, Any]) -> bool:

    def put(state: dict[str, dict[str, Any]]) -> bool:
        state[key] = dict(entry)
        return True

    return await update_state(put)


async def forget(mac: str) -> None:
    def drop(state: dict[str, dict[str, Any]]) -> bool:
        return state.pop(mac, None) is not None

    await update_state(drop)


def now() -> int:
    return int(time.time())
