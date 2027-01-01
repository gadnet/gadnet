from __future__ import annotations

import asyncio
import logging
import shutil
from pathlib import Path

from .manifest import UpdateSpaceError

logger = logging.getLogger(__name__)

_MB = 1024 * 1024


def reserve_bytes() -> int:
    from api.core.config import get_config

    return max(0, int(get_config().updates.MIN_FREE_MB)) * _MB


def existing_ancestor(path: Path) -> Path:
    for candidate in (path, *path.parents):
        if candidate.is_dir():
            return candidate
    return Path(path.anchor or ".")


def download_space_balance(path: str | Path) -> int:
    free = shutil.disk_usage(existing_ancestor(Path(path))).free
    return free - reserve_bytes()


def check_free_space(
    path: str | Path, need_bytes: int, *, label: str, reserve: int | None = None
) -> None:
    floor = reserve_bytes() if reserve is None else max(0, reserve)
    target = existing_ancestor(Path(path))
    try:
        free = shutil.disk_usage(target).free
    except OSError as exc:
        logger.warning("Could not measure free space on %s: %s", target, exc)
        return
    if free - max(0, need_bytes) < floor:
        raise UpdateSpaceError(
            f"not enough free space for {label}: needs {_mb(need_bytes)} MB "
            f"plus a {_mb(floor)} MB reserve, {_mb(free)} MB free on {target}",
            need_bytes=need_bytes,
            free_bytes=free,
            reserve_bytes=floor,
        )


async def ensure_free_space(
    path: str | Path, need_bytes: int, *, label: str, reserve: int | None = None
) -> None:
    await asyncio.to_thread(
        check_free_space, path, need_bytes, label=label, reserve=reserve
    )


def _mb(value: int) -> int:
    return -(-max(0, value) // _MB)
