from __future__ import annotations

import asyncio
import ipaddress
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ...core.config import _get_system_value, _set_system_value

WAN2_MODES = ("dhcp", "static")


class FailoverError(ValueError):
    pass


@dataclass
class FailoverSettings:
    enabled: bool = False
    check_ips: list[str] | None = None
    fail_count: int = 3
    recover_count: int = 6
    hold_seconds: int = 300
    failback: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BackupLink:
    mode: str = "dhcp"
    static_address: str = ""
    static_gateway: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _val(key: str, default: str = "") -> str:
    return str(_get_system_value(key, default) or default).strip()


def _int(key: str, default: int) -> int:
    raw = _val(key, str(default))
    return int(raw) if raw.isdigit() else default


def read_settings() -> FailoverSettings:
    return FailoverSettings(
        enabled=_val("WAN_FAILOVER_ENABLED", "false") == "true",
        check_ips=_val("WAN_FAILOVER_CHECK_IPS").split(),
        fail_count=_int("WAN_FAILOVER_FAIL_COUNT", 3),
        recover_count=_int("WAN_FAILOVER_RECOVER_COUNT", 6),
        hold_seconds=_int("WAN_FAILOVER_HOLD_SECONDS", 300),
        failback=_val("WAN_FAILBACK", "true") != "false",
    )


def read_backup() -> BackupLink:
    mode = _val("WAN2_MODE", "dhcp")
    return BackupLink(
        mode=mode if mode in WAN2_MODES else "dhcp",
        static_address=_val("WAN2_STATIC_ADDRESS"),
        static_gateway=_val("WAN2_STATIC_GATEWAY"),
    )


def validate_settings(s: FailoverSettings) -> None:
    ips = s.check_ips or []
    if len(ips) > 4:
        raise FailoverError("at most four check addresses")
    for item in ips:
        try:
            addr = ipaddress.IPv4Address(item)
        except ValueError as exc:
            raise FailoverError(f"{item} is not an IPv4 address") from exc
        if not addr.is_global:
            raise FailoverError(f"{item} is not a public address")
    if not 1 <= s.fail_count <= 30:
        raise FailoverError("failures before switching: 1-30")
    if not 1 <= s.recover_count <= 60:
        raise FailoverError("good checks before returning: 1-60")
    if not 60 <= s.hold_seconds <= 3600:
        raise FailoverError("hold time: 60-3600 s")


def validate_backup(b: BackupLink) -> None:
    if b.mode not in WAN2_MODES:
        raise FailoverError("the spare link is DHCP or a static address")
    if b.mode == "static":
        try:
            iface = ipaddress.IPv4Interface(b.static_address)
            gw = ipaddress.IPv4Address(b.static_gateway)
        except ValueError as exc:
            raise FailoverError("address a.b.c.d/nn and an IPv4 gateway") from exc
        if gw == iface.ip or (iface.network.prefixlen < 32 and gw not in iface.network):
            raise FailoverError("the gateway must be another address inside the subnet")


async def write_settings(s: FailoverSettings) -> None:
    pairs = {
        "WAN_FAILOVER_ENABLED": "true" if s.enabled else "false",
        "WAN_FAILOVER_CHECK_IPS": " ".join(s.check_ips or []),
        "WAN_FAILOVER_FAIL_COUNT": str(s.fail_count),
        "WAN_FAILOVER_RECOVER_COUNT": str(s.recover_count),
        "WAN_FAILOVER_HOLD_SECONDS": str(s.hold_seconds),
        "WAN_FAILBACK": "true" if s.failback else "false",
    }
    for key, value in pairs.items():
        await asyncio.to_thread(_set_system_value, key, value)


def backup_request_lines(b: BackupLink, *, primary_mac: str) -> list[str]:
    return [
        "WAN2_SET=1",
        f"WAN2_MODE={b.mode}",
        f"WAN2_STATIC_ADDRESS={b.static_address if b.mode == 'static' else ''}",
        f"WAN2_STATIC_GATEWAY={b.static_gateway if b.mode == 'static' else ''}",
        f"WAN_PRIMARY_MAC={primary_mac}",
    ]


STATUS_PATH = "/var/lib/gadnet/ports/wan-failover.status"


def status_path() -> Path:
    return Path(STATUS_PATH)


def read_status() -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        text = status_path().read_text(encoding="utf-8")
    except OSError:
        return out
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.isidentifier():
            out[key] = value.strip().strip("'")
    return out


def recent_switch(
    within_seconds: int = 600, status: dict[str, str] | None = None
) -> bool:
    raw = (status if status is not None else read_status()).get("LAST_SWAP_AT", "0")
    try:
        at = int(raw)
    except ValueError:
        return False
    return at > 0 and time.time() - at <= within_seconds
