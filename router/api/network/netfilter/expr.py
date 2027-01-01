from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from logging import Logger

_MAC_RE = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
_IFNAME_RE = re.compile(r"[A-Za-z0-9_.\-]{1,15}\*?")
_IDENT_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,62}")
_COMMENT_MAX = 128


def mac(value: str) -> str:
    v = str(value).strip().lower().replace("-", ":")
    if not _MAC_RE.fullmatch(v):
        raise ValueError(f"invalid MAC {value!r}")
    return v


def ipv4(value: str) -> str:
    return str(ipaddress.IPv4Address(str(value).strip()))


def ipv6(value: str) -> str:
    return str(ipaddress.IPv6Address(str(value).strip()))


def addr(value: str) -> str:
    return str(ipaddress.ip_address(str(value).strip()))


def cidr(value: str, *, strict: bool = False) -> str:
    return str(ipaddress.ip_network(str(value).strip(), strict=strict))


def addr_family(value: str) -> str:
    net = ipaddress.ip_network(str(value).strip(), strict=False)
    return "ip6" if net.version == 6 else "ip"


def ip_range(start: str, end: str) -> str:
    a = ipaddress.ip_address(str(start).strip())
    b = ipaddress.ip_address(str(end).strip())
    if a.version != b.version or int(a) > int(b):
        raise ValueError(f"invalid range {start!r}-{end!r}")
    return f"{a}-{b}"


def port(value: int | str) -> int:
    p = int(str(value).strip())
    if not 0 < p < 65536:
        raise ValueError(f"invalid port {value!r}")
    return p


def port_spec(value: int | str) -> str:
    s = str(value).strip().replace(":", "-")
    if "-" in s:
        lo, hi = s.split("-", 1)
        lo_p, hi_p = port(lo), port(hi)
        if lo_p > hi_p:
            raise ValueError(f"invalid port range {value!r}")
        return f"{lo_p}-{hi_p}"
    return str(port(s))


def ports(values: Iterable[int | str]) -> str:
    flat: list[str] = []
    for v in values:
        for part in str(v).split(","):
            part = part.strip()
            if part:
                spec = port_spec(part)
                if spec not in flat:
                    flat.append(spec)
    if not flat:
        raise ValueError("empty port list")
    return flat[0] if len(flat) == 1 else "{ " + ", ".join(flat) + " }"


def filter_valid_ports(
    values: Iterable[str], *, logger: Logger, context: str
) -> list[str]:
    valid = []
    for value in values:
        try:
            ports([value])
        except ValueError:
            logger.warning(f"{context}: skipped malformed port {str(value)[:32]!r}")
        else:
            valid.append(value)
    return valid


def ifname(value: str) -> str:
    v = str(value).strip()
    if not _IFNAME_RE.fullmatch(v):
        raise ValueError(f"invalid interface name {value!r}")
    return f'"{v}"'


def ident(value: str) -> str:
    v = str(value).strip()
    if not _IDENT_RE.fullmatch(v):
        raise ValueError(f"invalid nft identifier {value!r}")
    return v


def comment(text: str) -> str:
    cleaned = "".join(
        ch for ch in str(text) if 0x20 <= ord(ch) < 0x7F and ch not in '"\\;'
    )
    return f'comment "{cleaned[:_COMMENT_MAX]}"'


def anon_set(items: Iterable[str]) -> str:
    lst = list(dict.fromkeys(items))
    if not lst:
        raise ValueError("empty set")
    return lst[0] if len(lst) == 1 else "{ " + ", ".join(lst) + " }"


def log_prefix(prefix: str) -> str:
    cleaned = "".join(
        ch for ch in str(prefix) if 0x20 <= ord(ch) < 0x7F and ch not in '"\\;'
    )
    return f'log prefix "{cleaned[:127]}"'


def rate(spec: str) -> str:
    m = re.fullmatch(r"\s*(\d+)\s*/\s*([a-z]+)\s*", str(spec).lower())
    if not m:
        raise ValueError(f"invalid rate {spec!r}")
    unit = {
        "s": "second",
        "sec": "second",
        "second": "second",
        "m": "minute",
        "min": "minute",
        "minute": "minute",
        "h": "hour",
        "hour": "hour",
        "d": "day",
        "day": "day",
    }.get(m.group(2))
    if unit is None:
        raise ValueError(f"invalid rate unit {spec!r}")
    return f"{int(m.group(1))}/{unit}"


__all__ = [
    "addr",
    "addr_family",
    "anon_set",
    "cidr",
    "comment",
    "ident",
    "ifname",
    "ip_range",
    "ipv4",
    "ipv6",
    "log_prefix",
    "mac",
    "port",
    "port_spec",
    "ports",
    "rate",
]
