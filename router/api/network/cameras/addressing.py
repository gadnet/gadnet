from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit


def url_is_on_host(url: str | None, ip: str | None) -> bool:
    if not url or not ip:
        return False
    try:
        parsed = urlsplit(url)
        return parsed.scheme in ("http", "https") and ipaddress.ip_address(
            parsed.hostname or ""
        ) == ipaddress.ip_address(ip)
    except ValueError:
        return False


__all__ = ["url_is_on_host"]
