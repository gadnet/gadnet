import asyncio
import json
import os
import re
import stat
from collections.abc import Awaitable
from pathlib import Path
from typing import Any, TypeVar

from ...infrastructure.logging.logger_factory import get_module_logger

_T = TypeVar("_T")
_logger = get_module_logger(__name__)


def read_runtime_record(
    path: Path, pattern: re.Pattern[bytes]
) -> re.Match[bytes] | None:
    fd = os.open(
        path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 128:
            return None
        return pattern.fullmatch(os.read(fd, 129))
    finally:
        os.close(fd)


async def read_command_json_rows(command: list[str]) -> list[dict[str, Any]]:
    from ...infrastructure.system.subprocess_manager import run_command_with_timeout

    code, stdout, _ = await run_command_with_timeout(
        command, timeout=0.8, quiet_timeout=True
    )
    if code:
        raise OSError("Status command failed")
    rows = json.loads(stdout)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Invalid status command response")
    return rows


async def optional_read(
    source: Awaitable[_T], *, timeout: float | None = 3.0
) -> _T | None:
    try:
        return (
            await asyncio.wait_for(source, timeout)
            if timeout is not None
            else await source
        )
    except Exception as exc:
        _logger.debug("Assistant status source unavailable: %s", type(exc).__name__)
        return None
