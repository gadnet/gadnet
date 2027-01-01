from __future__ import annotations

import asyncio
from dataclasses import dataclass

from api.core.config import _get_system_value

SOCKET_PATH = "/run/gadnet-conntrack/broker.sock"
MAX_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class Snapshot:
    generation: int
    raw: bytes


async def _request(request: str) -> Snapshot:
    reader, writer = await asyncio.open_unix_connection(SOCKET_PATH, limit=128)
    try:
        writer.write(request.encode("ascii") + b"\n")
        await writer.drain()
        fields = (await reader.readline()).split()
        if len(fields) != 3 or fields[0] != b"OK":
            raise ValueError("Conntrack broker rejected request")
        generation, size = int(fields[1]), int(fields[2])
        if generation < 0 or not 0 <= size <= MAX_BYTES:
            raise ValueError("Invalid conntrack broker response")
        return Snapshot(generation, await reader.readexactly(size))
    finally:
        writer.close()
        await writer.wait_closed()


async def snapshot(family: str = "all") -> Snapshot | None:
    if family not in ("all", "ipv4"):
        raise ValueError("Unsupported conntrack family")
    if not _get_system_value("CONNTRACK_BROKER_ENABLED", True, bool):
        return None
    try:
        return await asyncio.wait_for(_request(f"SNAPSHOT {family}"), timeout=8)
    except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError):
        return None


async def wait_for_change(generation: int, timeout: float) -> None:
    started = asyncio.get_running_loop().time()
    try:
        milliseconds = max(1, min(1000, int(timeout * 1000)))
        await asyncio.wait_for(
            _request(f"WAIT {generation} {milliseconds}"), timeout=timeout + 0.25
        )
    except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError):
        remaining = timeout - (asyncio.get_running_loop().time() - started)
        if remaining > 0:
            await asyncio.sleep(remaining)
