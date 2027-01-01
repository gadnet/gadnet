from __future__ import annotations

import asyncio
import socket
from typing import Any, NamedTuple

from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

RULE = "new_destination_long_session"
_RESOLVE_TIMEOUT_SECONDS = 4.0


class PersistentService(NamedTuple):
    host: str
    port: int
    name: str
    kind: str


SERVICES: tuple[PersistentService, ...] = (
    PersistentService("us.mqtt.bambulab.com", 8883, "Bambu Lab", "printer_cloud"),
    PersistentService("cn.mqtt.bambulab.com", 8883, "Bambu Lab", "printer_cloud"),
)


async def _addresses(host: str, port: int) -> set[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(
        host, port, type=socket.SOCK_STREAM
    )
    return {str(info[4][0]) for info in infos}


async def identify(event: dict[str, Any]) -> dict[str, str] | None:
    from ..network.traffic_accounting._crypto import iphash

    tag, port = event.get("dest_tag"), event.get("dest_port")
    candidates = [s for s in SERVICES if s.port == port]
    if not tag or not candidates:
        return None

    async def match(service: PersistentService) -> PersistentService | None:
        try:
            found = await _addresses(service.host, service.port)
        except OSError:
            return None
        return service if any(iphash(address) == tag for address in found) else None

    lookups = [asyncio.create_task(match(s)) for s in candidates]
    try:
        for done in asyncio.as_completed(lookups, timeout=_RESOLVE_TIMEOUT_SECONDS):
            if service := await done:
                return {
                    "name": service.name,
                    "kind": service.kind,
                    "host": service.host,
                }
    except TimeoutError:
        _logger.debug("persistent service lookup timed out")
    finally:
        for lookup in lookups:
            lookup.cancel()
    return None
