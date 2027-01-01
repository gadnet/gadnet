#!/usr/bin/env python3

from __future__ import annotations

import os
from typing import TYPE_CHECKING

from ..logging.logger_factory import get_module_logger

if TYPE_CHECKING:
    from fastapi import Request

_TRUSTED_PROXIES: set[str] | None = None


def _get_trusted_proxies() -> set[str]:
    global _TRUSTED_PROXIES
    if _TRUSTED_PROXIES is not None:
        return _TRUSTED_PROXIES

    try:
        from ...core.config import get_config
        from ..validation.validators.unified import validate_ip_address

        config = get_config()

        proxies = {"127.0.0.1", "::1"}

        if hasattr(config, "network") and config.network:
            router_ip = getattr(config.network, "ROUTER_IP", None)
            if router_ip:
                proxies.add(router_ip)

        custom_proxies = os.getenv("ZT_NET_TRUSTED_PROXIES", "")
        if custom_proxies:
            for proxy in custom_proxies.split(","):
                proxy = proxy.strip()
                if proxy and validate_ip_address(proxy):
                    proxies.add(proxy)

        _TRUSTED_PROXIES = proxies
        get_module_logger(__name__).debug(
            f"NETWORK-UTILS: Trusted proxies configured: {proxies}"
        )
        return proxies

    except Exception as e:
        get_module_logger(__name__).warning(
            f"NETWORK-UTILS: Failed to load trusted proxies config: {e}"
        )
        return {"127.0.0.1", "::1"}


def get_client_ip(request: Request) -> str:
    direct_ip = request.client.host if request.client else None

    if not direct_ip:
        get_module_logger(__name__).warning("NETWORK-UTILS: Request has no client IP")
        return "unknown"

    direct_ip_normalized = direct_ip

    trusted_proxies = _get_trusted_proxies()

    if direct_ip_normalized not in trusted_proxies:
        return direct_ip

    from ..validation.validators.unified import validate_ip_address

    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        client_ip = forwarded.split(",")[0].strip()
        if client_ip and validate_ip_address(client_ip):
            return client_ip
        get_module_logger(__name__).warning(
            f"NETWORK-UTILS: Invalid X-Forwarded-For IP: {client_ip}"
        )

    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        real_ip = real_ip.strip()
        if validate_ip_address(real_ip):
            return real_ip
        get_module_logger(__name__).warning(
            f"NETWORK-UTILS: Invalid X-Real-IP: {real_ip}"
        )

    return direct_ip
