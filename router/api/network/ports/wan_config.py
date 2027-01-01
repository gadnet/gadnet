from __future__ import annotations

import glob
import ipaddress
import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from ...core.config import _get_system_value
from ...core.database import db

PASSWORD_KEY = "password:wan_pppoe"
MODES = ("dhcp", "static", "pppoe")
_USER_RE = re.compile(r"^[A-Za-z0-9@._+-]{1,64}$")
_PASSWORD_RE = re.compile(r"^[!#-\[\]-~]{1,128}$")
_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


class WanConfigError(ValueError):
    pass


@dataclass
class WanConfig:
    mode: str = "dhcp"
    vlan_id: int | None = None
    mac_clone: str = ""
    static_address: str = ""
    static_gateway: str = ""
    static_dns: list[str] = field(default_factory=list)
    pppoe_user: str = ""
    pppoe_mtu: int = 1492

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def read_config() -> WanConfig:
    def val(key: str) -> str:
        return str(_get_system_value(key, "") or "").strip()

    vlan = val("WAN_VLAN_ID")
    mtu = val("WAN_PPPOE_MTU")
    mode = val("WAN_MODE") or "dhcp"
    return WanConfig(
        mode=mode if mode in MODES else "dhcp",
        vlan_id=int(vlan) if vlan.isdigit() else None,
        mac_clone=val("WAN_MAC_CLONE").lower(),
        static_address=val("WAN_STATIC_ADDRESS"),
        static_gateway=val("WAN_STATIC_GATEWAY"),
        static_dns=[d for d in val("WAN_STATIC_DNS").replace(",", " ").split() if d],
        pppoe_user=val("WAN_PPPOE_USER"),
        pppoe_mtu=min(int(mtu), 1492) if mtu.isdigit() else 1492,
    )


def pppoe_available(root: str = "/") -> bool:
    pppd = os.path.join(root, "usr", "sbin", "pppd")
    plugins = glob.glob(os.path.join(root, "usr", "lib", "pppd", "*", "*pppoe.so"))
    return os.path.exists(pppd) and bool(plugins)


async def stored_password() -> str:
    try:
        raw = await db.get(PASSWORD_KEY)
    except Exception:  # noqa: BLE001
        return ""
    return str(raw) if raw else ""


async def store_password(password: str) -> None:
    await db.set(PASSWORD_KEY, password)


def ipv6_enabled() -> bool:
    return str(_get_system_value("IPV6_ENABLED", "false")).lower() == "true"


def validate(cfg: WanConfig, *, password: str) -> None:
    if cfg.mode not in MODES:
        raise WanConfigError("unknown WAN mode")
    if cfg.vlan_id is not None and not 1 <= cfg.vlan_id <= 4094:
        raise WanConfigError("the VLAN id must be 1-4094 (IEEE 802.1Q)")
    if cfg.mac_clone:
        if not _MAC_RE.match(cfg.mac_clone):
            raise WanConfigError("not a MAC address")
        first = int(cfg.mac_clone[:2], 16)
        if first & 1 or cfg.mac_clone == "00:00:00:00:00:00":
            raise WanConfigError("the MAC must be a unicast address")
    if cfg.mode == "static":
        try:
            iface = ipaddress.IPv4Interface(cfg.static_address)
        except ValueError as exc:
            raise WanConfigError("the address must look like a.b.c.d/24") from exc
        if not 1 <= iface.network.prefixlen <= 32:
            raise WanConfigError("prefix length 1-32")
        if iface.network.prefixlen < 31 and iface.ip in (
            iface.network.network_address,
            iface.network.broadcast_address,
        ):
            raise WanConfigError("the address is the network or broadcast address")
        if cfg.static_gateway:
            try:
                gw = ipaddress.IPv4Address(cfg.static_gateway)
            except ValueError as exc:
                raise WanConfigError("the gateway is not an IPv4 address") from exc
            if gw == iface.ip:
                raise WanConfigError("the gateway cannot be the router's own address")
            if iface.network.prefixlen < 32 and gw not in iface.network:
                raise WanConfigError("the gateway must be inside the WAN subnet")
        if len(cfg.static_dns) > 3:
            raise WanConfigError("at most three DNS servers")
        for item in cfg.static_dns:
            try:
                ipaddress.IPv4Address(item)
            except ValueError as exc:
                raise WanConfigError(f"{item} is not an IPv4 address") from exc
    if cfg.mode == "pppoe":
        if not _USER_RE.match(cfg.pppoe_user):
            raise WanConfigError(
                "the PPPoE user name has characters the router refuses"
            )
        if not _PASSWORD_RE.match(password):
            raise WanConfigError(
                "the PPPoE password must be 1-128 printable characters without "
                'spaces, " or \\'
            )
        if not 576 <= cfg.pppoe_mtu <= 1492:
            raise WanConfigError("PPPoE MTU 576-1492 (RFC 2516 maximum)")
        if ipv6_enabled() and cfg.pppoe_mtu < 1280:
            raise WanConfigError("IPv6 requires PPPoE MTU of at least 1280")


def request_lines(cfg: WanConfig, *, port_mac: str, password: str) -> list[str]:
    return [
        "WAN_SET=1",
        f"WAN_MODE={cfg.mode}",
        f"WAN_VLAN_ID={cfg.vlan_id or ''}",
        f"WAN_MAC_CLONE={cfg.mac_clone}",
        f"WAN_PORT_MAC={port_mac if cfg.mac_clone else ''}",
        f"WAN_STATIC_ADDRESS={cfg.static_address if cfg.mode == 'static' else ''}",
        f"WAN_STATIC_GATEWAY={cfg.static_gateway if cfg.mode == 'static' else ''}",
        f"WAN_STATIC_DNS={','.join(cfg.static_dns) if cfg.mode == 'static' else ''}",
        f"WAN_PPPOE_USER={cfg.pppoe_user if cfg.mode == 'pppoe' else ''}",
        f"WAN_PPPOE_PASSWORD={password if cfg.mode == 'pppoe' else ''}",
        f"WAN_PPPOE_MTU={cfg.pppoe_mtu if cfg.mode == 'pppoe' else ''}",
    ]
