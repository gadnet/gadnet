from __future__ import annotations

import asyncio
import socket
import time
from ipaddress import IPv4Address, IPv6Address
from typing import Any, TypeVar
from urllib.parse import urlparse

import aiohttp

from ..core.config import _get_system_value
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)
_last_verdict: str | None = None
_EXTERNAL_IPV4_URL = "https://api.ipify.org/"
_EXTERNAL_IPV6_URL = "https://api6.ipify.org/"
_Address = TypeVar("_Address", IPv4Address, IPv6Address)


async def observe_external_ipv4() -> IPv4Address | None:
    return await _observe_external_address(
        _EXTERNAL_IPV4_URL, socket.AF_INET, IPv4Address, 32
    )


async def observe_external_ipv6() -> IPv6Address | None:
    address = await _observe_external_address(
        _EXTERNAL_IPV6_URL, socket.AF_INET6, IPv6Address, 64
    )
    if address is not None and not (
        address.ipv4_mapped or address.scope_id or address.is_site_local
    ):
        return address
    return None


async def _observe_external_address(
    url: str, family: socket.AddressFamily, parse: type[_Address], body_limit: int
) -> _Address | None:
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(family=family),
        timeout=aiohttp.ClientTimeout(total=1.5),
        trust_env=False,
        auto_decompress=False,
        headers={"Accept-Encoding": "identity"},
    ) as session:
        async with session.get(url, allow_redirects=False) as response:
            if response.status != 200 or response.content_type != "text/plain":
                return None
            try:
                await response.content.readexactly(body_limit)
            except asyncio.IncompleteReadError as exc:
                try:
                    address = parse(exc.partial.decode("ascii").strip())
                except ValueError:
                    return None
                if address.is_global and not (
                    address.is_multicast or address.is_reserved
                ):
                    return address
            return None


async def _resolve(host: str, timeout: float, detail: dict | None = None) -> bool:
    detail = detail if detail is not None else {}
    try:
        addresses = await asyncio.wait_for(
            asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM),
            timeout=timeout,
        )
        detail["addresses"] = sorted({str(item[4][0]) for item in addresses})
        detail["dns_reason"] = "ok" if addresses else "dns_empty"
        return bool(addresses)
    except TimeoutError:
        detail["dns_reason"] = "timeout"
        return False
    except OSError:
        detail["dns_reason"] = "dns_error"
        return False


async def _https(
    session: aiohttp.ClientSession, url: str, detail: dict | None = None
) -> bool:
    detail = detail if detail is not None else {}
    try:
        async with session.get(url, allow_redirects=False) as response:
            detail["http_status"] = response.status
            detail["https_reason"] = (
                "ok" if response.status == 204 else "unexpected_status"
            )
            return response.status == 204
    except aiohttp.ClientConnectorCertificateError:
        detail["https_reason"] = "certificate_error"
        return False
    except aiohttp.ClientSSLError:
        detail["https_reason"] = "tls_error"
        return False
    except TimeoutError:
        detail["https_reason"] = "timeout"
        return False
    except aiohttp.ClientError:
        detail["https_reason"] = "connection_error"
        return False


async def check_internet_connectivity() -> dict:
    global _last_verdict
    raw = _get_system_value(
        "DASHBOARD_INTERNET_CHECK_URLS",
        "https://connectivitycheck.gstatic.com/generate_204 https://cp.cloudflare.com/generate_204",
        str,
    )
    urls = raw.split()[:4]
    if not urls or any(
        urlparse(url).scheme != "https"
        or not urlparse(url).hostname
        or urlparse(url).username
        or urlparse(url).password
        for url in urls
    ):
        return {"status": "unknown", "unavailable": True, "reason": "invalid_targets"}
    timeout = max(
        1.0,
        min(
            10.0, _get_system_value("DASHBOARD_INTERNET_CHECK_TIMEOUT_SEC", 6.0, float)
        ),
    )
    started = time.monotonic()
    targets: list[dict[str, Any]] = [{"host": urlparse(url).hostname} for url in urls]
    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=timeout), trust_env=False
    ) as session:
        results = await asyncio.gather(
            *(
                asyncio.gather(
                    _resolve(urlparse(url).hostname or "", timeout, detail),
                    _https(session, url, detail),
                )
                for url, detail in zip(urls, targets)
            )
        )
    dns_ok = any(dns for dns, _ in results)
    https_ok = any(https for _, https in results)
    verdict = (
        "online"
        if dns_ok and https_ok
        else "degraded" if dns_ok or https_ok else "offline"
    )
    for detail, (dns, https) in zip(targets, results):
        detail.update(dns_ok=dns, https_ok=https)
    if verdict != _last_verdict:
        if verdict != "online":
            _logger.warning("Internet connectivity %s: %s", verdict, targets)
        elif _last_verdict is not None:
            _logger.info("Internet connectivity recovered")
        _last_verdict = verdict
    return {
        "status": verdict,
        "dns_ok": dns_ok,
        "https_ok": https_ok,
        "checked_at": time.time(),
        "duration_ms": round((time.monotonic() - started) * 1000),
        "targets_checked": len(results),
        "https_targets_ok": sum(https for _, https in results),
        "targets": targets,
        "timeout_sec": timeout,
        "unavailable": False,
    }
