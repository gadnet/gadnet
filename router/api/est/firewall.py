from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from ..infrastructure.logging.logger_factory import get_module_logger
from ..network.netfilter import names, nft
from ..network.netfilter.expr import anon_set, comment, ifname, ip_range, port

_logger = get_module_logger(__name__)

EST_LISTEN_CHAIN = names.EST_LISTEN
_EST_COMMENT = "gadnet:est:listen"


def _lan_bridge_name() -> str:
    try:
        from ..core.config import get_config

        raw = str(
            getattr(get_config().network, "ROUTER_INTERFACE", "br-lan") or "br-lan"
        )
        ifname(raw)
        return raw.strip()
    except Exception:
        return "br-lan"


def _resolve_zone_targets(
    zones_map: dict, allowed_zones: Iterable[str], *, is_flat: bool
) -> tuple[list[str], list[tuple[str, str]], list[str], list[str]]:
    allowed = {str(z).strip().lower() for z in allowed_zones if str(z).strip()}
    allowed.discard("wan")

    bridges: list[str] = []
    v4_ranges: list[tuple[str, str]] = []
    v4_cidrs: list[str] = []
    v6_cidrs: list[str] = []

    for zone_id, zone in zones_map.items():
        zid = str(zone_id).strip().lower()
        if zid not in allowed:
            continue
        if is_flat:
            added_v4_range = False
            start = getattr(zone, "flat_mode_ip_start", None)
            end = getattr(zone, "flat_mode_ip_end", None)
            if start and end:
                try:
                    ip_range(str(start), str(end))
                    pair = (str(start).strip(), str(end).strip())
                    if pair not in v4_ranges:
                        v4_ranges.append(pair)
                    added_v4_range = True
                except ValueError:
                    pass
            if not added_v4_range:
                subnet = getattr(zone, "subnet", None)
                if subnet:
                    try:
                        net = str(
                            ipaddress.IPv4Network(str(subnet).strip(), strict=False)
                        )
                        if net not in v4_cidrs:
                            v4_cidrs.append(net)
                    except ValueError:
                        pass

            v6_candidates: list[str] = []
            subnet_v6 = getattr(zone, "subnet_v6", None)
            if subnet_v6:
                v6_candidates.append(str(subnet_v6))
            for pfx in getattr(zone, "ipv6_prefixes", None) or []:
                if pfx:
                    v6_candidates.append(str(pfx))
            for raw_v6 in v6_candidates:
                try:
                    net6 = str(ipaddress.IPv6Network(raw_v6.strip(), strict=False))
                    if net6 not in v6_cidrs:
                        v6_cidrs.append(net6)
                except ValueError:
                    pass
        else:
            raw_iface = getattr(zone, "bridge_name", None) or getattr(
                zone, "interface_name", None
            )
            if not raw_iface:
                continue
            try:
                ifname(str(raw_iface))
            except ValueError:
                _logger.warning(
                    "EST firewall: skipped invalid zone bridge %r", str(raw_iface)[:32]
                )
                continue
            bare = str(raw_iface).strip()
            if bare.lower().startswith(("wan", "ppp")):
                continue
            if bare not in bridges:
                bridges.append(bare)

    return bridges, v4_ranges, v4_cidrs, v6_cidrs


def _build_nft_rules(
    *,
    enabled: bool,
    est_port: int,
    bridges: list[str],
    v4_ranges: list[tuple[str, str]],
    v4_cidrs: list[str],
    v6_cidrs: list[str],
    is_flat: bool,
    lan_bridge: str = "br-lan",
) -> list[str]:
    if not enabled:
        return []
    dport = port(est_port)
    c = comment(_EST_COMMENT)
    rules: list[str] = []
    if is_flat:
        br_expr = ifname(lan_bridge)
        for start, end in v4_ranges:
            rules.append(
                f"iifname {br_expr} ip saddr {ip_range(start, end)} "
                f"tcp dport {dport} ct state new,established counter accept {c}"
            )
        for cidr in v4_cidrs:
            rules.append(
                f"iifname {br_expr} ip saddr {cidr} "
                f"tcp dport {dport} ct state new,established counter accept {c}"
            )
        for cidr6 in v6_cidrs:
            rules.append(
                f"iifname {br_expr} ip6 saddr {cidr6} "
                f"tcp dport {dport} ct state new,established counter accept {c}"
            )
        return rules

    if bridges:
        rules.append(
            f"iifname {anon_set([ifname(b) for b in bridges])} tcp dport {dport} "
            f"ct state new,established counter accept {c}"
        )
    return rules


async def sync_est_firewall_rules(
    *,
    enabled: bool,
    est_port: int,
    allowed_zones: list[str],
    zones_map: dict | None = None,
    is_flat: bool | None = None,
    firewall_service: object | None = None,
) -> tuple[bool, str]:
    try:
        from ..core.admin_state import is_admin_configured

        if enabled and not await is_admin_configured():
            enabled = False
    except Exception as exc:
        if enabled:
            _logger.warning(
                "EST firewall failing closed to Stage 1: admin check error: %s", exc
            )
            enabled = False

    if zones_map is None or is_flat is None or firewall_service is None:
        try:
            from ..network.zones import zone_manager
            from ..network.zones.models import NetworkTopology

            if zones_map is None:
                zones_map = getattr(zone_manager, "zones", {}) or {}
            if is_flat is None:
                topo = getattr(zone_manager, "_topology", None)
                is_flat = topo == NetworkTopology.FLAT_NETWORK
            if firewall_service is None:
                firewall_service = getattr(zone_manager, "firewall_service", None)
        except Exception as exc:
            _logger.debug("EST firewall zone lookup fallback: %s", exc)
            zones_map = zones_map or {}
            is_flat = bool(is_flat)

    lan_bridge = _lan_bridge_name()
    bridges, v4_ranges, v4_cidrs, v6_cidrs = _resolve_zone_targets(
        zones_map, allowed_zones, is_flat=bool(is_flat)
    )

    rules = _build_nft_rules(
        enabled=enabled,
        est_port=est_port,
        bridges=bridges,
        v4_ranges=v4_ranges,
        v4_cidrs=v4_cidrs,
        v6_cidrs=v6_cidrs,
        is_flat=bool(is_flat),
        lan_bridge=lan_bridge,
    )
    script = nft.NftScript()
    script.add_chain(EST_LISTEN_CHAIN).flush_chain(EST_LISTEN_CHAIN)
    for rule in rules:
        script.add_rule(EST_LISTEN_CHAIN, rule)
    await nft.apply(script)
    return True, f"nftables:{len(rules)}"


async def reconcile_est_firewall_rules(
    *,
    zones_map: dict | None = None,
    is_flat: bool | None = None,
    firewall_service: object | None = None,
) -> tuple[bool, str]:
    from ..core.config import resolve_effective_est_config

    cfg, _ = resolve_effective_est_config()
    return await sync_est_firewall_rules(
        enabled=bool(cfg.EST_ENABLED),
        est_port=int(cfg.EST_PORT),
        allowed_zones=list(cfg.EST_ALLOWED_ZONES),
        zones_map=zones_map,
        is_flat=is_flat,
        firewall_service=firewall_service,
    )


__all__ = [
    "EST_LISTEN_CHAIN",
    "reconcile_est_firewall_rules",
    "sync_est_firewall_rules",
]
