from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

_TIMEOUT_SECONDS = 20


class BadAnswerError(ValueError):
    pass


def is_https(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "https" and bool(parts.hostname) and not parts.username


def open_session() -> Any:
    import aiohttp

    return aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=_TIMEOUT_SECONDS),
        headers={"User-Agent": "GADNET", "Accept": "application/json"},
    )


async def download(session: Any, url: str, limit: int) -> bytes:
    async with session.get(url, allow_redirects=False) as resp:
        if resp.status != 200:
            raise BadAnswerError(f"http_{resp.status}")
        body = bytearray()
        async for chunk in resp.content.iter_chunked(64 * 1024):
            body += chunk
            if len(body) > limit:
                raise BadAnswerError("too_large")
        return bytes(body)
