from __future__ import annotations

import hashlib
import ipaddress
import os

from ...core.config import IS_WINDOWS, _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger
from ..netfilter import names, nft
from ..netfilter.expr import ipv4 as nft_ipv4

logger = get_module_logger(__name__)

_SETUP_COMPLETE_DEFAULT = "/etc/gadnet/.setup-complete"


def grant_ttl_seconds() -> int:
    try:
        return max(60, int(_get_system_value("SETUP_HTTPS_GRANT_TTL_SECONDS", 3600)))
    except (TypeError, ValueError):
        return 3600


def reject_exemption_nft(ipv6: bool = False) -> str:
    if ipv6:
        return ""
    return f"ip saddr != @{names.SETUP_PIN_SET}"


def _nft_declare(script: nft.NftScript) -> nft.NftScript:
    type_, flags = names.STATIC_SETS[names.SETUP_PIN_SET]
    return script.add_set(names.SETUP_PIN_SET, type_, flags=flags)


async def flush_grant_set() -> None:
    if IS_WINDOWS:
        return
    try:
        await nft.apply(_nft_declare(nft.NftScript()).flush_set(names.SETUP_PIN_SET))
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"setup HTTPS grant: nft flush failed: {exc}")


def _setup_complete() -> bool:
    marker = _get_system_value("SETUP_COMPLETE_MARKER", _SETUP_COMPLETE_DEFAULT)
    return os.path.isfile(str(marker))


def _ipv4(client_ip: str) -> str | None:
    try:
        addr = ipaddress.ip_address(client_ip.strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address):
        mapped = addr.ipv4_mapped
        return str(mapped) if mapped is not None else None
    return str(addr)


async def grant_setup_https(client_ip: str) -> bool:
    if IS_WINDOWS or _setup_complete():
        return False
    try:
        ip = _ipv4(client_ip)
        if ip is None:
            logger.warning(
                "setup HTTPS grant: PIN-validated client has no IPv4 address; "
                "passkey enrolment on Android will need mobile data"
            )
            return False
        return await _grant_nft(ip)
    except Exception as exc:
        logger.warning(f"setup HTTPS grant error: {exc}")
        return False


async def _grant_nft(ip: str) -> bool:
    ip_tag = hashlib.sha256(ip.encode()).hexdigest()[:8]
    try:
        element = nft_ipv4(ip)
        script = _nft_declare(nft.NftScript())
        script.destroy_elements(names.SETUP_PIN_SET, [element])
        script.add_elements(names.SETUP_PIN_SET, [element], timeout=grant_ttl_seconds())
        await nft.apply(script)
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"setup HTTPS grant failed (ip {ip_tag}): {exc}")
        return False
    logger.info(
        f"setup HTTPS grant: forwarded 443 opened for ip {ip_tag} "
        f"for {grant_ttl_seconds()} s (DF26-06)"
    )
    return True
