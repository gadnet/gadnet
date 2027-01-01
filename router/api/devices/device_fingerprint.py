#!/usr/bin/env python3

import hashlib
import re

from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

_GENERIC_HOSTNAME = re.compile(
    r"^(?:"
    r"|\*"
    r"|localhost"
    r"|android-[0-9a-f]+"
    r"|dhcp[-_0-9]*"
    r"|client[-_0-9]*"
    r"|unknown"
    r"|host"
    r"|[0-9.]+"
    r"|localhost\.localdomain"
    r"|(?:iphone|ipad|ipod|imac|mac|macbook(?:-pro|-air)?|android|espressif)(?:-\d+)?"
    r"|(?:galaxy|pixel|redmi|oneplus|xiaomi|huawei|samsung)(?:-[a-z0-9]+){0,2}"
    r")$",
    re.IGNORECASE,
)

_NON_VENDOR = {"", "unknown", "locally administered", "locally-administered"}


def _digest(scope: str, value: str) -> str:
    return hashlib.sha256(f"{scope}:{value}".encode()).hexdigest()


def _normalize_hostname(hostname: str | None) -> str:
    if not hostname:
        return ""
    return hostname.strip().rstrip(".").lower()


def _is_generic_hostname(hostname: str) -> bool:
    return bool(_GENERIC_HOSTNAME.match(hostname))


def _client_id_is_mac_echo(client_id: str, mac: str | None) -> bool:
    if not mac:
        return False
    mac_compact = re.sub(r"[^0-9a-f]", "", mac.lower())
    cid_compact = re.sub(r"[^0-9a-f]", "", client_id.lower())
    if not mac_compact or mac_compact not in cid_compact:
        return False
    return len(cid_compact) <= len(mac_compact) + 2


def compute_dhcp_fingerprint(
    *,
    mac: str | None = None,
    client_id: str | None = None,
    hostname: str | None = None,
    vendor_class: str | None = None,
    nic_vendor: str | None = None,
) -> str | None:
    cid = (client_id or "").strip()
    if cid and len(cid) >= 6 and not _client_id_is_mac_echo(cid, mac):
        return _digest("cid", cid.lower())

    del nic_vendor
    hn = _normalize_hostname(hostname)
    if not hn or _is_generic_hostname(hn):
        return None
    parts: list[tuple[str, str]] = [("hn", hn)]
    vc = (vendor_class or "").strip().lower()
    if vc and vc not in _NON_VENDOR:
        parts.append(("vc", vc))

    canonical = "|".join(f"{t}={v}" for t, v in sorted(parts))
    return _digest("composite", canonical)


__all__ = ["compute_dhcp_fingerprint"]
