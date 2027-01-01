from __future__ import annotations

import ipaddress
import os
import subprocess
from dataclasses import dataclass, field

from ...core.config import _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger
from ..netfilter import expr as nft_expr

_logger = get_module_logger(__name__)

ENCRYPTED_DNS_ZONE_IDS: tuple[str, ...] = (
    "admin",
    "trusted",
    "iot",
    "guest",
)

ENC_DNS_CHAIN = "GADNET_ENC_DNS"


_RUNTIME_DOQ_PROBE: bool | None = None


class DoQUnsupportedError(ValueError):
    pass


@dataclass(frozen=True)
class ZoneNetInfo:

    zone_id: str
    gateway: str = ""
    subnet: str = ""
    bridge: str = ""
    flat_start: str = ""
    flat_end: str = ""


@dataclass(frozen=True)
class ZoneListener:

    zone_id: str
    listen_ip: str
    bridge: str
    source_cidrs: tuple[str, ...]


@dataclass
class ListenerPlan:

    flat_mode: bool
    listeners: list[ZoneListener] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)

    @property
    def zone_ids(self) -> list[str]:
        return [z.zone_id for z in self.listeners]

    @property
    def listen_ips(self) -> list[str]:
        seen: list[str] = []
        for z in self.listeners:
            if z.listen_ip not in seen:
                seen.append(z.listen_ip)
        return seen

    @property
    def source_cidrs(self) -> list[str]:
        seen: list[str] = []
        for z in self.listeners:
            for cidr in z.source_cidrs:
                if cidr not in seen:
                    seen.append(cidr)
        return seen


def normalize_zone_ids(
    zone_ids: list[str] | tuple[str, ...] | None, *, strict: bool = True
) -> list[str]:
    if not zone_ids:
        return []
    wanted: set[str] = set()
    for raw in zone_ids:
        zone_id = str(raw).strip().lower()
        if zone_id not in ENCRYPTED_DNS_ZONE_IDS:
            if not strict:
                _logger.warning(
                    f"Dropping zone '{raw}' from the stored encrypted-DNS selection "
                    "(not selectable)"
                )
                continue
            raise ValueError(
                f"Unknown zone '{raw}'. Encrypted DNS can be enabled for: "
                + ", ".join(ENCRYPTED_DNS_ZONE_IDS)
            )
        wanted.add(zone_id)
    return [z for z in ENCRYPTED_DNS_ZONE_IDS if z in wanted]


def zone_net_info_from_system_conf() -> dict[str, ZoneNetInfo]:
    info: dict[str, ZoneNetInfo] = {}
    for zone_id in ENCRYPTED_DNS_ZONE_IDS:
        key = zone_id.upper()
        info[zone_id] = ZoneNetInfo(
            zone_id=zone_id,
            gateway=_get_system_value(f"{key}_GATEWAY", ""),
            subnet=_get_system_value(f"{key}_SUBNET", ""),
            bridge=_get_system_value(f"{key}_BRIDGE", ""),
            flat_start=_get_system_value(f"FLAT_{key}_IP_START", ""),
            flat_end=_get_system_value(f"FLAT_{key}_IP_END", ""),
        )
    return info


def is_flat_mode() -> bool:
    mode = _get_system_value("NETWORK_MODE", "auto")
    if mode == "flat":
        return True
    if mode == "vlan":
        return False
    try:
        from ..firewall import read_persisted_topology_verdict

        verdict = read_persisted_topology_verdict()
    except Exception:  # pragma: no cover
        verdict = None
    if verdict in ("flat", "vlan"):
        return verdict == "flat"
    return os.path.exists("/sys/class/net/br-lan")


def _flat_range_cidrs(start: str, end: str) -> tuple[str, ...]:
    first = ipaddress.IPv4Address(start)
    last = ipaddress.IPv4Address(end)
    if last < first:
        raise ValueError(f"flat range end {end} precedes start {start}")
    return tuple(str(n) for n in ipaddress.summarize_address_range(first, last))


def resolve_listener_plan(
    zone_ids: list[str],
    *,
    flat_mode: bool,
    zone_info: dict[str, ZoneNetInfo],
    router_ip: str,
    lan_bridge: str,
) -> ListenerPlan:
    plan = ListenerPlan(flat_mode=flat_mode)
    for zone_id in normalize_zone_ids(zone_ids):
        info = zone_info.get(zone_id)
        if info is None:
            plan.skipped.append((zone_id, "unknown zone"))
            continue
        if flat_mode:
            if not router_ip or not lan_bridge:
                plan.skipped.append((zone_id, "ROUTER_IP/BRIDGE_LAN missing"))
                continue
            if not (info.flat_start and info.flat_end):
                plan.skipped.append(
                    (zone_id, f"FLAT_{zone_id.upper()}_IP_START/END missing")
                )
                continue
            try:
                cidrs = _flat_range_cidrs(info.flat_start, info.flat_end)
            except ValueError as exc:
                plan.skipped.append((zone_id, f"invalid flat range: {exc}"))
                continue
            plan.listeners.append(
                ZoneListener(
                    zone_id=zone_id,
                    listen_ip=router_ip,
                    bridge=lan_bridge,
                    source_cidrs=cidrs,
                )
            )
        else:
            if not (info.gateway and info.subnet and info.bridge):
                missing = next(
                    k
                    for k, v in (
                        (f"{zone_id.upper()}_GATEWAY", info.gateway),
                        (f"{zone_id.upper()}_SUBNET", info.subnet),
                        (f"{zone_id.upper()}_BRIDGE", info.bridge),
                    )
                    if not v
                )
                plan.skipped.append((zone_id, f"{missing} missing"))
                continue
            try:
                subnet = str(ipaddress.IPv4Network(info.subnet, strict=False))
            except ValueError as exc:
                plan.skipped.append((zone_id, f"invalid subnet: {exc}"))
                continue
            plan.listeners.append(
                ZoneListener(
                    zone_id=zone_id,
                    listen_ip=info.gateway,
                    bridge=info.bridge,
                    source_cidrs=(subnet,),
                )
            )
    return plan


def build_listener_plan(
    zone_ids: list[str],
    *,
    zone_info: dict[str, ZoneNetInfo] | None = None,
    flat_mode: bool | None = None,
) -> ListenerPlan:
    return resolve_listener_plan(
        zone_ids,
        flat_mode=is_flat_mode() if flat_mode is None else flat_mode,
        zone_info=zone_info or zone_net_info_from_system_conf(),
        router_ip=_get_system_value("ROUTER_IP", ""),
        lan_bridge=_get_system_value("BRIDGE_LAN", "br-lan"),
    )


async def load_zone_net_info() -> dict[str, ZoneNetInfo]:
    info = zone_net_info_from_system_conf()
    try:
        from ..zones.manager import zone_manager

        zones = await zone_manager.list_zones()
    except Exception as exc:
        _logger.debug(f"zone manager unavailable, using system.conf only: {exc}")
        return info
    for zone in zones:
        zone_id = getattr(zone, "zone_id", None)
        base = info.get(zone_id or "")
        if base is None:
            continue
        info[base.zone_id] = ZoneNetInfo(
            zone_id=base.zone_id,
            gateway=getattr(zone, "default_gateway", None) or base.gateway,
            subnet=base.subnet,
            bridge=base.bridge,
            flat_start=getattr(zone, "flat_mode_ip_start", None) or base.flat_start,
            flat_end=getattr(zone, "flat_mode_ip_end", None) or base.flat_end,
        )
    return info


def _probe_unbound_doq_server() -> bool:
    binary = _get_system_value("UNBOUND_BINARY", "/usr/sbin/unbound")
    try:
        result = subprocess.run(  # noqa: S603
            [binary, "-V"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        _logger.info(f"unbound -V probe failed, treating DoQ as unsupported: {exc}")
        return False
    return "ngtcp2" in f"{result.stdout}\n{result.stderr}".lower()


def unbound_supports_doq_server() -> bool:
    global _RUNTIME_DOQ_PROBE
    caps_path = _get_system_value("UNBOUND_CAPS_PATH", "/etc/gadnet/unbound-caps")
    try:
        with open(caps_path, encoding="utf-8") as fh:
            for line in fh:
                key, sep, value = line.strip().partition("=")
                if sep and key == "UNBOUND_SUPPORTS_DOQ_SERVER":
                    return value.strip() == "1"
    except OSError:
        pass
    if _RUNTIME_DOQ_PROBE is None:
        _RUNTIME_DOQ_PROBE = _probe_unbound_doq_server()
    return _RUNTIME_DOQ_PROBE


async def stage2_confirmed() -> bool:
    marker = _get_system_value("SETUP_COMPLETE_MARKER", "/etc/gadnet/.setup-complete")
    if not os.path.exists(marker):
        return False
    from ...core.admin_state import is_admin_configured

    return bool(await is_admin_configured())


def build_firewall_rules(
    *,
    doh_plan: ListenerPlan | None,
    doh_port: int,
    doq_plan: ListenerPlan | None,
    doq_port: int,
    lan_bridges: list[str],
    admin_configured: bool,
) -> list[list[str]]:
    rules: list[list[str]] = []
    if admin_configured:
        for plan, proto, port, reject in (
            (doh_plan, "tcp", doh_port, "tcp-reset"),
            (doq_plan, "udp", doq_port, "icmp-port-unreachable"),
        ):
            if plan is None or not plan.listeners:
                continue
            for zone in plan.listeners:
                for cidr in zone.source_cidrs:
                    rules.append(
                        [
                            "-i",
                            zone.bridge,
                            "-s",
                            cidr,
                            "-p",
                            proto,
                            "--dport",
                            str(port),
                            "-j",
                            "ACCEPT",
                        ]
                    )
            for bridge in lan_bridges:
                rules.append(
                    [
                        "-i",
                        bridge,
                        "-p",
                        proto,
                        "--dport",
                        str(port),
                        "-j",
                        "REJECT",
                        "--reject-with",
                        reject,
                    ]
                )
    rules.append(["-j", "RETURN"])
    return rules


def lan_bridges_for(
    plan_flat_mode: bool, zone_info: dict[str, ZoneNetInfo]
) -> list[str]:
    bridges: list[str] = [_get_system_value("BRIDGE_LAN", "br-lan")]
    if not plan_flat_mode:
        for info in zone_info.values():
            if info.bridge and info.bridge not in bridges:
                bridges.append(info.bridge)
    return [b for b in bridges if b]


def argv_to_nft(argv: list[str]) -> str:
    parts: list[str] = ["meta nfproto ipv4"]
    proto = dport = target = reject_with = to_port = None
    i = 0
    while i < len(argv):
        flag = argv[i]
        value = argv[i + 1] if i + 1 < len(argv) else ""
        if flag == "-m" and value == "iprange":
            i += 2
            continue
        if flag == "-i":
            parts.append(f"iifname {nft_expr.ifname(value)}")
        elif flag in ("-s", "-d"):
            net = nft_expr.cidr(value)
            if nft_expr.addr_family(net) != "ip":
                raise ValueError(f"IPv6 address in an IPv4 rule: {value!r}")
            net = net.removesuffix("/32")
            parts.append(f"ip {'saddr' if flag == '-s' else 'daddr'} {net}")
        elif flag == "--src-range":
            start, _, end = value.partition("-")
            parts.append(f"ip saddr {nft_expr.ip_range(start, end)}")
        elif flag == "-p":
            if value not in ("tcp", "udp"):
                raise ValueError(f"protocol {value!r}")
            proto = value
        elif flag == "--dport":
            dport = nft_expr.port_spec(value)
        elif flag == "-j":
            target = value
        elif flag == "--reject-with":
            reject_with = value
        elif flag == "--to-ports":
            to_port = nft_expr.port(value)
        else:
            raise ValueError(f"unsupported argument {flag!r}")
        i += 2
    if dport is not None:
        if proto is None:
            raise ValueError("--dport without -p")
        parts.append(f"{proto} dport {dport}")
    elif proto:
        parts.append(f"meta l4proto {proto}")
    parts.append("counter")
    if target == "ACCEPT":
        parts.append("accept")
    elif target == "RETURN":
        parts.append("return")
    elif target == "REJECT":
        parts.append(
            {
                "tcp-reset": "reject with tcp reset",
                "icmp-port-unreachable": "reject with icmp type port-unreachable",
                None: "reject with icmp type port-unreachable",
            }[reject_with]
        )
    elif target == "REDIRECT" and to_port:
        parts.append(f"redirect to :{to_port}")
    else:
        raise ValueError(f"unsupported target {target!r}")
    return " ".join(parts)


async def _nft_replace(chain: str, rules: list[list[str]]) -> tuple[bool, str]:
    from ..netfilter import nft

    try:
        await nft.replace_chain(chain, [argv_to_nft(r) for r in rules])
    except (ValueError, nft.NftError) as exc:
        return (False, f"nft apply failed: {str(exc)[:300]}")
    return (True, "")


async def apply_encrypted_dns_firewall(
    *,
    doh_zones: list[str],
    doh_port: int,
    doq_zones: list[str],
    doq_port: int,
) -> tuple[bool, str]:
    zone_info = await load_zone_net_info()
    flat = is_flat_mode()
    doh_plan = build_listener_plan(doh_zones, zone_info=zone_info, flat_mode=flat)
    doq_plan = build_listener_plan(doq_zones, zone_info=zone_info, flat_mode=flat)
    admin_configured = await stage2_confirmed()
    rules = build_firewall_rules(
        doh_plan=doh_plan,
        doh_port=doh_port,
        doq_plan=doq_plan,
        doq_port=doq_port,
        lan_bridges=lan_bridges_for(flat, zone_info),
        admin_configured=admin_configured,
    )
    ok, msg = await _nft_replace(ENC_DNS_CHAIN, rules)
    if not ok:
        return False, msg
    redirect_ok, redirect_msg = await _apply_admin_https_redirect(
        doh_zones=doh_plan.zone_ids,
        doh_port=doh_port,
        zone_info=zone_info,
        flat_mode=flat,
        admin_configured=admin_configured,
    )
    if not redirect_ok:
        _logger.warning(f"{ADMIN_HTTPS_CHAIN}: {redirect_msg}")
    return (
        True,
        f"{ENC_DNS_CHAIN}: {len(rules) - 1} rule(s), "
        f"doh={doh_plan.zone_ids} doq={doq_plan.zone_ids}; {redirect_msg}",
    )


ADMIN_HTTPS_CHAIN = "GADNET_ADMIN_HTTPS"
ADMIN_ZONE_ID = "admin"
WELL_KNOWN_HTTPS_PORT = 443


def build_admin_https_redirect_rules(
    *,
    flat_mode: bool,
    admin_info: ZoneNetInfo | None,
    router_ip: str,
    lan_bridge: str,
    admin_port: int,
    doh_zones: list[str],
    doh_port: int,
    admin_configured: bool,
) -> list[list[str]]:
    if not admin_configured or admin_info is None:
        return []
    if not related_origins_needed():
        return []
    if ADMIN_ZONE_ID in doh_zones and doh_port == WELL_KNOWN_HTTPS_PORT:
        return []
    if flat_mode:
        if not (
            router_ip and lan_bridge and admin_info.flat_start and admin_info.flat_end
        ):
            return []
        match = [
            "-i",
            lan_bridge,
            "-m",
            "iprange",
            "--src-range",
            f"{admin_info.flat_start}-{admin_info.flat_end}",
            "-d",
            router_ip,
        ]
    else:
        if not (admin_info.gateway and admin_info.subnet and admin_info.bridge):
            return []
        try:
            subnet = str(ipaddress.IPv4Network(admin_info.subnet, strict=False))
        except ValueError:
            return []
        match = ["-i", admin_info.bridge, "-s", subnet, "-d", admin_info.gateway]
    return [
        match
        + [
            "-p",
            "tcp",
            "--dport",
            str(WELL_KNOWN_HTTPS_PORT),
            "-j",
            "REDIRECT",
            "--to-ports",
            str(admin_port),
        ]
    ]


async def apply_admin_https_redirect(
    *, doh_zones: list[str], doh_port: int
) -> tuple[bool, str]:
    return await _apply_admin_https_redirect(
        doh_zones=doh_zones,
        doh_port=doh_port,
        zone_info=await load_zone_net_info(),
        flat_mode=is_flat_mode(),
        admin_configured=await stage2_confirmed(),
    )


async def _apply_admin_https_redirect(
    *,
    doh_zones: list[str],
    doh_port: int,
    zone_info: dict[str, ZoneNetInfo],
    flat_mode: bool,
    admin_configured: bool,
) -> tuple[bool, str]:
    rules = build_admin_https_redirect_rules(
        flat_mode=flat_mode,
        admin_info=zone_info.get(ADMIN_ZONE_ID),
        router_ip=_get_system_value("ROUTER_IP", ""),
        lan_bridge=_get_system_value("BRIDGE_LAN", "br-lan"),
        admin_port=int(_get_system_value("GADNET_PORT", "8443")),
        doh_zones=list(doh_zones),
        doh_port=int(doh_port),
        admin_configured=admin_configured,
    )
    ok, msg = await _nft_replace(ADMIN_HTTPS_CHAIN, rules)
    if not ok:
        return False, msg
    if rules:
        return (True, f"{ADMIN_HTTPS_CHAIN}: admin 443 -> panel")
    if ADMIN_ZONE_ID in doh_zones:
        return (True, f"{ADMIN_HTTPS_CHAIN}: withheld, admin zone uses DoH on 443")
    return (True, f"{ADMIN_HTTPS_CHAIN}: inactive")


def related_origins_needed() -> bool:
    hostname = str(_get_system_value("GADNET_HOSTNAME", "gadnet.lan") or "")
    return "." not in hostname.strip(".")


def admin_https_redirect_blocked_by_doh(doh_zones: list[str], doh_port: int) -> bool:
    return (
        related_origins_needed()
        and ADMIN_ZONE_ID in doh_zones
        and int(doh_port) == WELL_KNOWN_HTTPS_PORT
    )


__all__ = [
    "ENCRYPTED_DNS_ZONE_IDS",
    "DoQUnsupportedError",
    "ENC_DNS_CHAIN",
    "ADMIN_HTTPS_CHAIN",
    "ListenerPlan",
    "ZoneListener",
    "ZoneNetInfo",
    "admin_https_redirect_blocked_by_doh",
    "related_origins_needed",
    "apply_admin_https_redirect",
    "apply_encrypted_dns_firewall",
    "build_admin_https_redirect_rules",
    "build_firewall_rules",
    "build_listener_plan",
    "is_flat_mode",
    "lan_bridges_for",
    "load_zone_net_info",
    "normalize_zone_ids",
    "resolve_listener_plan",
    "stage2_confirmed",
    "unbound_supports_doq_server",
    "zone_net_info_from_system_conf",
]
