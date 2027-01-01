from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from contextlib import suppress
from datetime import UTC
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.x509.oid import NameOID

from ..core.config import WPAgentConfig, _get_system_value
from .models import SiteCertificate, SiteInfoResponse

_MAX_ADDRESSES = 8


async def _resolve(host: str, port: int) -> list[str]:
    found = await asyncio.get_running_loop().getaddrinfo(
        host, port, type=socket.SOCK_STREAM
    )
    return list(dict.fromkeys(str(entry[4][0]) for entry in found))[:_MAX_ADDRESSES]


def _router_addresses() -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    addresses: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()

    def _add(raw: object) -> None:
        text = str(raw or "").strip().split("%", 1)[0]
        if not text:
            return
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            return
        addresses.add(getattr(addr, "ipv4_mapped", None) or addr)

    _add(_get_system_value("ROUTER_IP", ""))
    try:
        from ..network.zones import zone_manager

        for zone in (getattr(zone_manager, "zones", None) or {}).values():
            _add(getattr(zone, "default_gateway", None))
            _add(getattr(zone, "gateway_v6", None))
    except Exception:  # noqa: BLE001
        pass
    return addresses


def _is_this_device(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if ip.is_loopback or ip.is_unspecified or ip.is_link_local:
        return True
    cmp_ip = getattr(ip, "ipv4_mapped", None) or ip
    return cmp_ip in _router_addresses()


def _is_forbidden_address(address: str, *, allow_private: bool) -> bool:
    if _is_this_device(address):
        return True
    if allow_private:
        return False
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    return not ip.is_global


async def _peer_certificate(
    host: str, address: str, port: int, context: ssl.SSLContext
) -> bytes:
    _reader, writer = await asyncio.open_connection(
        address, port, ssl=context, server_hostname=host
    )
    try:
        der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
    finally:
        writer.close()
        with suppress(Exception):
            await writer.wait_closed()
    return bytes(der or b"")


def _describe(der: bytes, problem: str | None) -> SiteCertificate:
    cert = x509.load_der_x509_certificate(der)
    names = cert.issuer.get_attributes_for_oid(
        NameOID.ORGANIZATION_NAME
    ) or cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    return SiteCertificate(
        state="untrusted" if problem else "trusted",
        not_after=cert.not_valid_after_utc.astimezone(UTC).isoformat(),
        issuer=str(names[0].value)[:128] if names else None,
        problem=problem,
    )


async def _certificate(host: str, address: str, port: int) -> SiteCertificate:
    try:
        der = await _peer_certificate(host, address, port, ssl.create_default_context())
        return _describe(der, None)
    except ssl.SSLCertVerificationError as exc:
        problem = str(exc.verify_message or "verification failed")[:200]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return _describe(await _peer_certificate(host, address, port, context), problem)


async def inspect_site(
    site_url: str, *, allow_private: bool = True
) -> SiteInfoResponse:
    parts = urlsplit(site_url)
    host = parts.hostname or ""
    if not host:
        return SiteInfoResponse(state="no_address")
    https = parts.scheme == "https"
    port = parts.port or (443 if https else 80)
    timeout_s = WPAgentConfig().WP_AGENT_SITE_CHECK_TIMEOUT_SECONDS
    try:
        addresses = await asyncio.wait_for(_resolve(host, port), timeout_s)
    except (OSError, TimeoutError, UnicodeError):
        return SiteInfoResponse(state="unresolved")
    if not addresses or any(
        _is_forbidden_address(a, allow_private=allow_private) for a in addresses
    ):
        return SiteInfoResponse(state="local")
    info = SiteInfoResponse(state="ok", addresses=addresses)
    if https:
        try:
            info.certificate = await asyncio.wait_for(
                _certificate(host, addresses[0], port), timeout_s
            )
        except (OSError, TimeoutError, ValueError):
            info.certificate = SiteCertificate(state="unreachable")
    return info
