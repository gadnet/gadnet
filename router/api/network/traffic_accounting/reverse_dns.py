from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Iterable

from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.reverse_dns import reverse_hostname

_logger = get_module_logger(__name__)

_PTR_KEY_PREFIX = "dns:ptr:"
_MAX_CONCURRENCY = 8
_NEG_MARKER = ""


def _is_public(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _sanitize(hostname: str, ip: str) -> str | None:
    name = (hostname or "").strip().rstrip(".").lower()
    if not name or name == ip:
        return None
    try:
        ipaddress.ip_address(name)
        return None
    except ValueError:
        return name


async def resolve_ptr_batch(
    client,
    ips: Iterable[str],
    *,
    ttl: int,
    neg_ttl: int,
    timeout: float = 2.0,
) -> dict[str, str]:
    candidates = list({ip for ip in ips if ip and _is_public(ip)})
    if not candidates:
        return {}

    resolved: dict[str, str] = {}
    misses: list[str] = []

    try:
        keys = [f"{_PTR_KEY_PREFIX}{ip}" for ip in candidates]
        cached = await client.mget(keys)
    except Exception as exc:  # noqa: BLE001
        _logger.debug("ptr cache mget failed: %s", exc)
        cached = [None] * len(candidates)

    for ip, raw in zip(candidates, cached, strict=False):
        if raw is None:
            misses.append(ip)
            continue
        name = raw.decode() if isinstance(raw, bytes) else str(raw)
        if name:
            resolved[ip] = name

    if not misses:
        return resolved

    semaphore = asyncio.Semaphore(_MAX_CONCURRENCY)

    async def _one(ip: str) -> tuple[str, str | None] | None:
        async with semaphore:
            try:
                host = await reverse_hostname(ip, timeout=timeout)
            except TimeoutError:
                return None
            except OSError:
                return ip, None
            except Exception as exc:
                _logger.debug("PTR lookup failed (%s)", type(exc).__name__)
                return None
            return ip, _sanitize(host, ip)

    attempts = await asyncio.gather(*(_one(ip) for ip in misses))
    results = [result for result in attempts if result is not None]
    if not results:
        return resolved
    resolved.update({ip: name for ip, name in results if name})
    try:
        pipe = client.pipeline(transaction=False)
        for ip, name in results:
            key = f"{_PTR_KEY_PREFIX}{ip}"
            if name:
                pipe.setex(key, ttl, name)
            else:
                pipe.setex(key, neg_ttl, _NEG_MARKER)
        await pipe.execute()
    except Exception as exc:  # noqa: BLE001
        _logger.debug("ptr cache write failed: %s", exc)

    return resolved
