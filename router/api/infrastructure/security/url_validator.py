#!/usr/bin/env python3

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from ..logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
if TYPE_CHECKING:  # pragma: no cover
    import aiohttp
    from aiohttp.abc import ResolveResult

@dataclass(frozen=True)
class PinnedURL:

    url: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...] = field(default_factory=tuple)


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_reserved
        and not ip.is_unspecified
        and not ip.is_multicast
    )


def _validate_url_internal(url: str) -> PinnedURL | None:
    logger = get_module_logger(__name__)

    try:
        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            logger.warning(
                f"SSRF protection: blocked non-HTTP scheme '{parsed.scheme}' in URL"
            )
            return None

        hostname = parsed.hostname
        if not hostname:
            logger.warning("SSRF protection: blocked URL with missing hostname")
            return None

        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        try:
            ip = ipaddress.ip_address(hostname)
            if not _is_public_ip(ip):
                logger.warning(
                    f"SECURITY: SSRF attempt blocked - "
                    f"direct IP {hostname} is not public"
                )
                return None
            return PinnedURL(
                url=url,
                hostname=hostname,
                port=port,
                resolved_ips=(str(ip),),
            )
        except ValueError as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )

        try:
            addr_infos = socket.getaddrinfo(
                hostname,
                port,
                proto=socket.IPPROTO_TCP,
            )
        except socket.gaierror:
            logger.warning(f"SSRF protection: DNS resolution failed for '{hostname}'")
            return None

        if not addr_infos:
            logger.warning(f"SSRF protection: no addresses resolved for '{hostname}'")
            return None

        validated_ips: list[str] = []
        seen: set[str] = set()
        for addr_info in addr_infos:
            ip_str = addr_info[4][0]
            try:
                ip = ipaddress.ip_address(ip_str)
                if not _is_public_ip(ip):
                    logger.warning(
                        f"SECURITY: SSRF attempt blocked - "
                        f"hostname '{hostname}' resolves to private IP {ip_str}"
                    )
                    return None
            except ValueError:
                logger.warning(
                    f"SSRF protection: invalid resolved IP '{ip_str}' for '{hostname}'"
                )
                return None
            if ip_str not in seen:
                seen.add(ip_str)
                validated_ips.append(ip_str)

        return PinnedURL(
            url=url,
            hostname=hostname,
            port=port,
            resolved_ips=tuple(validated_ips),
        )

    except Exception as e:
        logger.warning(f"SSRF protection: URL validation error: {e}")
        return None


def validate_external_url(url: str) -> bool:
    return _validate_url_internal(url) is not None


def validate_and_pin(url: str) -> PinnedURL | None:
    return _validate_url_internal(url)


def make_pinned_aiohttp_connector(
    pinned: PinnedURL,
    *,
    extra_hosts: Iterable[tuple[str, int, str]] = (),
) -> aiohttp.TCPConnector:
    import aiohttp

    static_map: dict[tuple[str, int], list[ResolveResult]] = {}

    def _entries(host: str, port: int, ips: Iterable[str]) -> list[ResolveResult]:
        out: list[ResolveResult] = []
        for ip in ips:
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            family = (
                socket.AF_INET6
                if isinstance(addr, ipaddress.IPv6Address)
                else socket.AF_INET
            )
            out.append(
                {
                    "hostname": host,
                    "host": ip,
                    "port": port,
                    "family": family,
                    "proto": 0,
                    "flags": 0,
                }
            )
        return out

    static_map[(pinned.hostname, pinned.port)] = _entries(
        pinned.hostname, pinned.port, pinned.resolved_ips
    )
    for host, port, ip in extra_hosts:
        static_map.setdefault((host, port), []).extend(_entries(host, port, [ip]))

    class _PinnedResolver(aiohttp.abc.AbstractResolver):

        async def resolve(
            self,
            host: str,
            port: int = 0,
            family: int = socket.AF_INET,
        ) -> list[ResolveResult]:
            entries = static_map.get((host, port))
            if not entries:
                raise OSError(
                    f"SSRF pinned-resolver: refused to resolve {host}:{port} "
                    "— not in validator-approved set (SEC-MED-08)."
                )
            if family in (socket.AF_INET, socket.AF_INET6):
                filtered = [e for e in entries if e["family"] == family]
                return filtered or entries
            return entries

        async def close(self) -> None:
            return None

    class _PinnedConnector(aiohttp.TCPConnector):
        async def _resolve_host(self, host, port, traces=None):
            if (host, port) not in static_map:
                raise OSError("Connection target was not approved by the URL validator")
            return await super()._resolve_host(host, port, traces)

    import ssl as _ssl

    from api.certificates.ssl_manager import apply_strict_tls_options

    client_ctx = _ssl.create_default_context()
    apply_strict_tls_options(client_ctx)
    return _PinnedConnector(resolver=_PinnedResolver(), ssl=client_ctx)


def make_hardened_aiohttp_connector(
    *,
    limit_per_host: int = 4,
    enable_cleanup_closed: bool = True,
    resolver: object | None = None,
) -> aiohttp.TCPConnector:
    import ssl as _ssl

    import aiohttp

    from api.certificates.ssl_manager import apply_strict_tls_options

    ctx = _ssl.create_default_context()
    apply_strict_tls_options(ctx)
    extra: dict[str, object] = {}
    if resolver is not None:
        extra["resolver"] = resolver
    return aiohttp.TCPConnector(
        ssl=ctx,
        limit_per_host=limit_per_host,
        enable_cleanup_closed=enable_cleanup_closed,
        **extra,
    )
