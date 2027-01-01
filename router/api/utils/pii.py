from __future__ import annotations

import ipaddress
import re

_MAC_RE = re.compile(r"(?i)([0-9a-f]{2}[:-]){5}[0-9a-f]{2}")
_EMAIL_RE = re.compile(r"(?i)(?<![a-z0-9._%+-])[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}")


def mask_mac(value: str | None) -> str | None:
    if not value:
        return value

    def _mask(match: re.Match[str]) -> str:
        original = match.group(0)
        sep = ":" if ":" in original else "-"
        parts = original.split(sep)
        return sep.join(parts[:3] + ["XX", "XX", "XX"])

    return _MAC_RE.sub(_mask, value)


def mask_email(value: str | None) -> str | None:
    if not value or "@" not in value:
        return value

    def _mask(match: re.Match[str]) -> str:
        raw = match.group(0)
        local, _, domain = raw.partition("@")
        if not local:
            return raw
        first = local[0]
        return f"{first}***@{domain}"

    return _EMAIL_RE.sub(_mask, value)


def mask_ip_subnet(value: str | None) -> str | None:
    if not value:
        return value
    try:
        addr = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return "_redact_(invalid_ip)_"
    prefix = 24 if addr.version == 4 else 48
    network = ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
    return str(network)


def redact_secrets_inline(value: str | None) -> str | None:
    if not value:
        return value
    value = mask_mac(value)
    return mask_email(value)
