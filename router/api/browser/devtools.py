#!/usr/bin/env python3

from __future__ import annotations

from ..core.database import db

PREFIX = "browser:devtools:"


def _key(username: str) -> str:
    return f"{PREFIX}{username}"


async def enabled(username: str) -> bool:
    try:
        return bool(await db.get(_key(username)))
    except Exception:  # noqa: BLE001
        return False


async def read_enabled(username: str) -> bool:
    (value,) = await db.mget_confirmed_records([_key(username)])
    return bool(value)


async def set_enabled(username: str, on: bool) -> None:
    if on:
        await db.set(_key(username), True)
    else:
        await db.delete(_key(username))


async def erase(username: str) -> None:
    await db.delete(_key(username))


__all__ = ["PREFIX", "enabled", "erase", "read_enabled", "set_enabled"]
