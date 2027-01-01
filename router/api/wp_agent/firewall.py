from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from ..core.config import WP_AGENT_FORBIDDEN_ZONES
from ..infrastructure.logging.logger_factory import get_module_logger
from ..network.netfilter import names, nft
from ..network.netfilter.expr import anon_set, comment, ifname, ip_range, port

_logger = get_module_logger(__name__)

WP_AGENT_LISTEN_CHAIN = names.WP_AGENT_LISTEN
_COMMENT = "gadnet:wp_agent:listen"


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
    allowed = {
        str(z).strip().lower() for z in allowed_zones if str(z).strip()
    } - WP_AGENT_FORBIDDEN_ZONES
    bridges: list[str] = []
    v4_ranges: list[tuple[str, str]] = []
    v4_cidrs: list[str] = []
    v6_cidrs: list[str] = []

    for zone_id, zone in zones_map.items():
        if str(zone_id).strip().lower() not in allowed:
            continue
        if is_flat:
            added_v4 = False
            start = getattr(zone, "flat_mode_ip_start", None)
            end = getattr(zone, "flat_mode_ip_end", None)
            if start and end:
                try:
                    ip_range(str(start), str(end))
                    pair = (str(start).strip(), str(end).strip())
                    if pair not in v4_ranges:
                        v4_ranges.append(pair)
                    added_v4 = True
                except ValueError:
                    pass
            if not added_v4:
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
            for raw_v6 in [str(getattr(zone, "subnet_v6", ""))] + [
                str(p) for p in (getattr(zone, "ipv6_prefixes", None) or [])
            ]:
                if not raw_v6.strip():
                    continue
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
    listen_port: int,
    bridges: list[str],
    v4_ranges: list[tuple[str, str]],
    v4_cidrs: list[str],
    v6_cidrs: list[str],
    is_flat: bool,
) -> list[str]:
    if not enabled:
        return []
    p = port(listen_port)
    tag = comment(_COMMENT)
    rules: list[str] = []
    if is_flat:
        br = _lan_bridge_name()
        for start, end in v4_ranges:
            rules.append(
                f'iifname "{br}" ip saddr {ip_range(start, end)} '
                f"tcp dport {p} counter accept {tag}"
            )
        if v4_cidrs:
            rules.append(
                f'iifname "{br}" ip saddr {anon_set(v4_cidrs)} '
                f"tcp dport {p} counter accept {tag}"
            )
        if v6_cidrs:
            rules.append(
                f'iifname "{br}" ip6 saddr {anon_set(v6_cidrs)} '
                f"tcp dport {p} counter accept {tag}"
            )
    else:
        for br in bridges:
            rules.append(f'iifname "{br}" tcp dport {p} counter accept {tag}')
    rules.append(f"tcp dport {p} counter drop {tag}")
    return rules


async def sync_wp_agent_firewall_rules(
    *, enabled: bool, listen_port: int, allowed_zones: Iterable[str]
) -> bool:
    from ..core.config import IS_DEVELOPMENT, IS_WINDOWS

    if IS_WINDOWS or IS_DEVELOPMENT:
        return True
    try:
        from ..network.zones import zone_manager
        from ..network.zones.models import NetworkTopology

        zones_map = zone_manager.zones or {}
        is_flat = zone_manager._topology == NetworkTopology.FLAT_NETWORK
        bridges, v4_ranges, v4_cidrs, v6_cidrs = _resolve_zone_targets(
            zones_map, allowed_zones, is_flat=is_flat
        )
        rules = _build_nft_rules(
            enabled=enabled,
            listen_port=listen_port,
            bridges=bridges,
            v4_ranges=v4_ranges,
            v4_cidrs=v4_cidrs,
            v6_cidrs=v6_cidrs,
            is_flat=is_flat,
        )
        script = nft.NftScript()
        script.add_chain(WP_AGENT_LISTEN_CHAIN).flush_chain(WP_AGENT_LISTEN_CHAIN)
        for rule in rules:
            script.add_rule(WP_AGENT_LISTEN_CHAIN, rule)
        await nft.apply(script)
        return True
    except Exception as exc:  # noqa: BLE001
        _logger.warning("WP agent firewall sync failed: %s", exc)
        return False


__all__ = ["WP_AGENT_LISTEN_CHAIN", "sync_wp_agent_firewall_rules"]
