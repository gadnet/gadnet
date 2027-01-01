from __future__ import annotations

import ipaddress
import zlib
from collections.abc import Iterable, Sequence
from typing import Any

from api.network.ipv6_policy import (
    grouped_owners,
    zone_macs,
    zone_prefixes,
    zone_sources,
)

from ....infrastructure.logging.logger_factory import get_module_logger
from ...browser.onboarding import (
    BROWSER_ONLY_MAC_SET,
    WINDOWS_PROBE_SET_V4,
    WINDOWS_PROBE_SET_V6,
)
from ...internet_access.firewall import nft_jump_rule as inet_jump_rule
from ...netfilter import expr as E
from ...netfilter import names
from ..models import zone_allows_intra_zone_traffic
from .firewall_scope import validate_flat_zone_scopes

_logger = get_module_logger(__name__)

ZONE_CHAIN_PREFIX = "ZONE_"
ZONE_INPUT_CHAIN_PREFIX = "ZONE6_IN_"
PORTSCAN_TUPLE_SET = "GADNET_PSCAN_T"
PORTSCAN_SOURCE_SET = "GADNET_PSCAN_S"
ISOLATION_MAC_SET = "GADNET_ISOLATION_MACS"
ISOLATION_LOG_SET = "GADNET_ISOLATION_LOGRL"
ISOLATION_LOG_SET_TIMEOUT = 600

_ZONE_LOG = "limit rate 5/minute burst 10 packets"

_ICMPV6 = {
    "router-solicitation": "nd-router-solicit",
    "router-advertisement": "nd-router-advert",
    "neighbour-solicitation": "nd-neighbor-solicit",
    "neighbour-advertisement": "nd-neighbor-advert",
    "redirect": "nd-redirect",
    "echo-request": "echo-request",
    "echo-reply": "echo-reply",
    "130": "mld-listener-query",
    "131": "mld-listener-report",
    "132": "mld-listener-done",
    "143": "mld2-listener-report",
}

_MLD_TYPES = ("130", "131", "132", "143")
_NDP_METER_KEY = {
    "router-solicitation": "rs",
    "router-advertisement": "ra",
    "neighbour-solicitation": "ns",
    "neighbour-advertisement": "na",
    "redirect": "rd",
}


def zone_chain_name(zone_id: str) -> str:
    return E.ident(ZONE_CHAIN_PREFIX + str(zone_id).upper().replace("-", "_"))


def zone_input_chain_name(zone_id: str) -> str:
    return E.ident(ZONE_INPUT_CHAIN_PREFIX + str(zone_id).upper().replace("-", "_"))


def ndp_meter_name(zone_id: str, scope: str, icmp_name: str) -> str:
    zid = str(zone_id).lower().replace("-", "_")
    name = f"ndp6{scope}_{_NDP_METER_KEY[icmp_name]}_{zid}"
    if len(name) > 63 or not zid.replace("_", "").isalnum():
        name = f"ndp6{scope}_{_NDP_METER_KEY[icmp_name]}_{zlib.crc32(zid.encode()):08x}"
    return E.ident(name)


def ndp_rule(zone_id: str, scope: str, icmp_name: str) -> str:
    meter = ndp_meter_name(zone_id, scope, icmp_name)
    return (
        f"icmpv6 type {_ICMPV6[icmp_name]} meter {meter} size 65535 "
        "{ ip6 saddr timeout 30s limit rate 30/second burst 60 packets } "
        "counter accept"
    )


def log_stmt(prefix: str, limit: str = _ZONE_LOG) -> str:
    return f"{limit} counter {E.log_prefix(prefix)} level warn"


def limit_spec(rate: str, burst: int | None = None) -> str:
    return f"limit rate {E.rate(rate)} burst {int(burst or 5)} packets"


def _flat_range(zone: Any) -> str | None:
    start = getattr(zone, "flat_mode_ip_start", None)
    end = getattr(zone, "flat_mode_ip_end", None)
    if start and end:
        return E.ip_range(start, end)
    return None


def zone_src4(zone: Any, *, flat_mode: bool) -> str:
    rng = _flat_range(zone) if flat_mode else None
    if rng:
        return f"ip saddr {rng}"
    return f"ip saddr {E.cidr(zone.subnet)}"


def zone_dst4(zone: Any, *, use_range: bool) -> str:
    rng = _flat_range(zone) if use_range else None
    if rng:
        return f"ip daddr {rng}"
    return f"ip daddr {E.cidr(zone.subnet)}"


def captive_gateway(zone: Any, *, flat_mode: bool, router_ip: str) -> str:
    if flat_mode and _flat_range(zone):
        return E.ipv4(router_ip)
    if getattr(zone, "default_gateway", None):
        return E.ipv4(zone.default_gateway)
    network = ipaddress.IPv4Network(zone.subnet, strict=False)
    return str(next(iter(network.hosts())))


def _captive_match4(zone: Any, *, flat_mode: bool) -> str:
    rng = _flat_range(zone) if flat_mode else None
    if rng:
        return f"ip saddr {rng}"
    return f"iifname {E.ifname(zone.bridge_name)}"


def zone_forward_rules(
    zone: Any,
    zones: dict[str, Any],
    *,
    flat_mode: bool,
    router_ip: str,
    router_ll: str | None,
    dot_reject: bool,
    doh_reject: bool,
    doh_ips: Sequence[str] = (),
    private_nets: Sequence[str] = (),
    drop_multicast: bool = False,
    multicast_net: str = "",
    wan_interface: str | None = None,
) -> list[str]:
    if flat_mode:
        validate_flat_zone_scopes(zone, zones)
    use_range = bool(flat_mode and _flat_range(zone))
    src = zone_src4(zone, flat_mode=flat_mode)
    gw = E.ipv4(router_ip)
    rules: list[str] = [
        "ct state established,related counter accept",
        "ct state invalid counter drop",
        "ip frag-off & 0x1fff != 0 counter drop",
        f"ip daddr {gw} counter accept",
        f"ip saddr {gw} counter accept",
    ]

    rules.extend(
        _forward_ipv4_rules(
            zone,
            zones,
            src,
            flat_mode=flat_mode,
            use_range=use_range,
            dot_reject=dot_reject,
            doh_reject=doh_reject,
            doh_ips=doh_ips,
            private_nets=private_nets,
            drop_multicast=drop_multicast,
            multicast_net=multicast_net,
        )
    )
    rules.extend(
        _forward_ipv6_rules(
            zone,
            zones,
            flat_mode=flat_mode,
            router_ll=router_ll,
            wan_interface=wan_interface,
        )
    )
    rules.append("counter drop")
    return rules


def _forward_ipv4_rules(
    zone: Any,
    zones: dict[str, Any],
    src: str,
    *,
    flat_mode: bool,
    use_range: bool,
    dot_reject: bool,
    doh_reject: bool,
    doh_ips: Sequence[str],
    private_nets: Sequence[str],
    drop_multicast: bool,
    multicast_net: str,
) -> list[str]:
    zid = zone.zone_id
    rules: list[str] = []
    if zone_allows_intra_zone_traffic(zid):
        if flat_mode:
            rng = _flat_range(zone)
            if not rng:
                raise ValueError(
                    f"Zone '{zid}' in flat mode is missing flat_mode_ip_start/"
                    "flat_mode_ip_end; refusing a subnet-wide intra-zone accept"
                )
            rules.append(f"ip saddr {rng} ip daddr {rng} counter accept")
        else:
            net = E.cidr(zone.subnet)
            rules.append(f"ip saddr {net} ip daddr {net} counter accept")

    for target_id, allowed in (zone.inter_zone_access or {}).items():
        target = zones.get(target_id)
        if target is None:
            continue
        try:
            dst = zone_dst4(target, use_range=use_range)
        except ValueError as exc:
            _logger.warning(f"nft zone {zid}: peer {target_id} skipped: {exc}")
            continue
        if allowed:
            rules.append(f"{src} {dst} counter accept")
        else:
            rules.append(f"{src} {dst} {log_stmt(f'ZONE_BLOCK_{zid}:')}")
            rules.append(f"{src} {dst} counter drop")

    rules.extend(
        _forward_internet_ipv4_rules(
            zone,
            src,
            dot_reject=dot_reject,
            doh_reject=doh_reject,
            doh_ips=doh_ips,
            private_nets=private_nets,
            drop_multicast=drop_multicast,
            multicast_net=multicast_net,
        )
    )
    rules.append(f"meta nfproto ipv4 {log_stmt(f'ZONE_DEFAULT_DENY_{zid}:')}")
    return rules


def _forward_internet_ipv4_rules(
    zone: Any,
    src: str,
    *,
    dot_reject: bool,
    doh_reject: bool,
    doh_ips: Sequence[str],
    private_nets: Sequence[str],
    drop_multicast: bool,
    multicast_net: str,
) -> list[str]:
    zid = zone.zone_id
    rules: list[str] = []
    if zone.internet_access:
        if drop_multicast and multicast_net:
            rules.append(f"{src} ip daddr {E.cidr(multicast_net)} counter drop")
        for private in private_nets:
            rules.append(f"{src} ip daddr {E.cidr(private)} counter drop")
        if dot_reject:
            tag = E.comment(f"gadnet:zone_dot_block:{zid}")
            rules.append(f"{src} tcp dport 853 counter reject with tcp reset {tag}")
            rules.append(
                f"{src} udp dport 853 counter reject with icmpx type "
                f"port-unreachable {tag}"
            )
        if doh_reject:
            rules.extend(_forward_doh_ipv4_rules(zid, src, doh_ips))
        rules.append(f"{src} {inet_jump_rule(zid)}")
        rules.append(f"{src} counter accept")
    else:
        tag = E.comment(f"gadnet:zone_https_reject:{zid}")
        rules.append(
            f"{src} tcp dport {{ 443, 853 }} counter reject with tcp reset {tag}"
        )
        rules.append(
            f"{src} udp dport {{ 443, 853 }} counter reject with icmpx type "
            f"port-unreachable {tag}"
        )
        rules.append(f"{src} counter drop")
    return rules


def _forward_doh_ipv4_rules(zid: str, src: str, doh_ips: Sequence[str]) -> list[str]:
    ips = []
    for ip in doh_ips:
        try:
            entry = E.cidr(ip) if "/" in str(ip) else E.ipv4(ip)
            if E.addr_family(entry) != "ip":
                raise ValueError("not IPv4")
            ips.append(entry)
        except ValueError:
            _logger.warning(f"nft zone {zid}: DoH blocklist entry {ip!r} skipped")
    if not ips:
        return []

    match = f"{src} ip daddr {E.anon_set(ips)}"
    tag = E.comment(f"gadnet:zone_doh_block:{zid}")
    return [
        f"{match} tcp dport 443 counter reject with tcp reset {tag}",
        f"{match} udp dport 443 counter reject with icmpx type port-unreachable {tag}",
    ]


def _forward_ipv6_rules(
    zone: Any,
    zones: dict[str, Any],
    *,
    flat_mode: bool,
    router_ll: str | None,
    wan_interface: str | None,
) -> list[str]:
    zid = zone.zone_id
    rules: list[str] = []
    v6 = "meta nfproto ipv6"
    rules.append(f"{v6} frag frag-off 0 counter drop")
    if router_ll:
        rules.append(f"ip6 daddr {E.ipv6(router_ll)} counter accept")
    for name in (
        "router-solicitation",
        "router-advertisement",
        "neighbour-solicitation",
        "neighbour-advertisement",
        "redirect",
    ):
        rules.append(ndp_rule(zid, "f", name))
    for name in ("echo-request", "echo-reply"):
        rules.append(
            f"icmpv6 type {_ICMPV6[name]} limit rate 10/second burst 20 packets "
            "counter accept"
        )
    for name in _MLD_TYPES:
        rules.append(
            f"icmpv6 type {_ICMPV6[name]} limit rate 30/second burst 60 packets "
            "counter accept"
        )

    rules.extend(_forward_ipv6_zone_rules(zone, zones, flat_mode=flat_mode))
    if wan_interface and zone.internet_access:
        rules.append(
            f"{v6} ip6 saddr != fc00::/7 ip6 saddr != fe80::/10 oifname {E.ifname(wan_interface)} counter accept"
        )
    rules.append(f"{v6} udp dport 546 counter accept")
    rules.append(f"{v6} udp dport 547 counter accept")
    rules.append(f"{v6} {log_stmt(f'ZONE6_DENY_{zid}:')}")
    return rules


def _forward_ipv6_zone_rules(
    zone: Any, zones: dict[str, Any], *, flat_mode: bool
) -> list[str]:
    zid = zone.zone_id
    subnets = zone_prefixes(zone)
    shared = bool(getattr(zone, "ipv6_shared", False))
    rules: list[str] = []
    if zone_allows_intra_zone_traffic(zid):
        rules.extend(
            _forward_ipv6_intra_zone_rules(
                zone, flat_mode=flat_mode, shared=shared, subnets=subnets
            )
        )
    for target_id, allowed in (zone.inter_zone_access or {}).items():
        target = zones.get(target_id)
        if target is None:
            continue
        try:
            matches = _forward_ipv6_peer_matches(
                target, flat_mode=flat_mode, shared=shared, subnets=subnets
            )
        except ValueError as error:
            _logger.warning("IPv6 peer %s skipped: %s", target_id, error)
            continue
        for match in matches:
            if allowed:
                rules.append(f"{match} counter accept")
            else:
                rules.append(f"{match} {log_stmt(f'ZONE6_BLOCK_{zid}:')}")
                rules.append(f"{match} counter drop")
    return rules


def _forward_ipv6_intra_zone_rules(
    zone: Any, *, flat_mode: bool, shared: bool, subnets: Sequence[str]
) -> list[str]:
    if not flat_mode:
        br = E.ifname(zone.bridge_name)
        return [f"meta nfproto ipv6 iifname {br} oifname {br} counter accept"]
    if shared:
        rules = []
        macs = zone_macs(zone)
        if macs:
            rules.append(
                f"meta nfproto ipv6 ether daddr {E.anon_set(macs)} counter accept"
            )
        rules.extend(
            f"ip6 daddr {E.cidr(host)} counter accept" for host in zone_sources(zone)
        )
        return rules
    if not subnets:
        return []
    scope = _ipv6_prefix_match(subnets)
    return [f"ip6 saddr {scope} ip6 daddr {scope} counter accept"]


def _ipv6_prefix_match(prefixes: Sequence[str]) -> str:
    return E.cidr(prefixes[0]) if len(prefixes) == 1 else E.anon_set(prefixes)


def _forward_ipv6_peer_matches(
    target: Any, *, flat_mode: bool, shared: bool, subnets: Sequence[str]
) -> list[str]:
    if not flat_mode:
        return [f"meta nfproto ipv6 oifname {E.ifname(target.bridge_name)}"]
    if shared:
        matches = [f"ip6 daddr {E.cidr(prefix)}" for prefix in zone_sources(target)]
        macs = zone_macs(target)
        if macs:
            matches.insert(0, f"meta nfproto ipv6 ether daddr {E.anon_set(macs)}")
        return matches

    if not subnets:
        return []
    target_prefixes = zone_prefixes(target)
    if not target_prefixes:
        return []
    return [
        f"ip6 saddr {_ipv6_prefix_match(subnets)} ip6 daddr {_ipv6_prefix_match(target_prefixes)}"
    ]


def zone_input_rules(
    zone: Any,
    *,
    admin_port: int,
    privileged_types: Iterable[Any],
    isolated_type: Any,
    dns_front_port: int | None = None,
) -> list[str]:
    zid = zone.zone_id
    rules = [
        "meta nfproto != ipv6 return",
        "ct state established,related counter accept",
    ]
    for name in (
        "router-solicitation",
        "router-advertisement",
        "neighbour-solicitation",
        "neighbour-advertisement",
    ):
        rules.append(ndp_rule(zid, "i", name))
    for name in ("echo-request", "echo-reply"):
        rules.append(
            f"icmpv6 type {_ICMPV6[name]} limit rate 30/second burst 60 packets "
            "counter accept"
        )
    mld = E.anon_set(_ICMPV6[name] for name in _MLD_TYPES)
    rules.append(f"icmpv6 type {mld} ip6 saddr fe80::/10 ip6 hoplimit 1 counter accept")
    rules.append("udp dport 53 counter accept")
    rules.append("tcp dport 53 counter accept")
    if dns_front_port:
        rules.extend(
            f"{proto} dport {E.port(dns_front_port)} counter accept"
            for proto in ("udp", "tcp")
        )
    if getattr(zone, "dhcp_enabled", True):
        rules.append("udp dport 547 counter accept")
    if zone.zone_type in tuple(privileged_types):
        rules.append(f"tcp dport {E.port(admin_port)} counter accept")
    if zone.zone_type == isolated_type or not zone.internet_access:
        rules.append("tcp dport 80 counter accept")
    rules.append(log_stmt(f"ZONE6_IN_DENY_{zid}:"))
    rules.append("counter drop")
    return rules


def zone_dispatch_rules(
    zones: Sequence[Any],
    *,
    flat_mode: bool,
    router_ip: str,
    first_boot_iface: str | None,
    ra_guard_lls: Sequence[str] | None,
    ra_guard_macs: Sequence[str] = (),
) -> list[str]:
    rules: list[str] = []
    gw_flat = E.ipv4(router_ip)
    if first_boot_iface:
        rules.append(
            "ct state established,related counter accept "
            + E.comment("gadnet:first_boot:conntrack")
        )
        rules.append(
            f"ip daddr {gw_flat} counter accept "
            + E.comment("gadnet:first_boot:gw_accept")
        )
        rules.append(
            f"ip saddr {gw_flat} counter accept "
            + E.comment("gadnet:first_boot:gw_accept")
        )

    rules.extend(
        _captive_dispatch_rejects(zones, flat_mode=flat_mode, router_ip=router_ip)
    )
    if ra_guard_lls is not None:
        rules.extend(_dispatch_ra_guard_rules(ra_guard_lls, ra_guard_macs))
    rules.extend(_dispatch_zone_jumps(zones, flat_mode=flat_mode))

    if first_boot_iface:
        rules.append(
            f"meta nfproto ipv4 iifname {E.ifname(first_boot_iface)} counter accept "
            + E.comment("gadnet:first_boot:lan_permissive")
        )
    return rules


def _captive_dispatch_rejects(
    zones: Sequence[Any], *, flat_mode: bool, router_ip: str
) -> list[str]:
    rules: list[str] = []
    for zone in zones:
        if zone.internet_access:
            continue
        try:
            match = _captive_match4(zone, flat_mode=flat_mode)
            gw = captive_gateway(zone, flat_mode=flat_mode, router_ip=router_ip)
        except ValueError as exc:
            _logger.warning(
                f"nft dispatch: fast-reject for {zone.zone_id} skipped: {exc}"
            )
            continue
        tag = E.comment(f"gadnet:zone_fast_reject:{zone.zone_id}")
        rules.append(
            f"{match} ip daddr != {gw} tcp dport {{ 443, 853 }} counter "
            f"reject with tcp reset {tag}"
        )
        rules.append(
            f"{match} ip daddr != {gw} udp dport {{ 443, 853 }} counter "
            f"reject with icmpx type port-unreachable {tag}"
        )
    return rules


def _dispatch_ra_guard_rules(
    ra_guard_lls: Sequence[str], ra_guard_macs: Sequence[str]
) -> list[str]:
    rules: list[str] = []
    tag = E.comment("GADNET_RA_GUARD")
    lls = []
    for ll in ra_guard_lls:
        try:
            lls.append(E.ipv6(ll))
        except ValueError:
            continue
    macs = []
    for mac in ra_guard_macs:
        try:
            macs.append(E.mac(mac))
        except ValueError:
            continue
    if lls and macs:
        rules.append(
            f"icmpv6 type nd-router-advert ip6 saddr {E.anon_set(sorted(set(lls)))} "
            f"ether saddr {E.anon_set(sorted(set(macs)))} counter accept {tag}"
        )
    rules.append(f"icmpv6 type nd-router-advert counter drop {tag}")
    return rules


def _dispatch_zone_jumps(zones: Sequence[Any], *, flat_mode: bool) -> list[str]:
    ingress: list[str] = []
    egress: list[str] = []
    for zone in zones:
        try:
            chain = zone_chain_name(zone.zone_id)
            rng = _flat_range(zone) if flat_mode else None
            if flat_mode and rng:
                ingress.append(f"ip saddr {rng} counter jump {chain}")
                egress.append(f"ip daddr {rng} counter jump {chain}")
                if getattr(zone, "ipv6_shared", False):
                    macs = zone_macs(zone)
                    if macs:
                        ingress.append(
                            f"meta nfproto ipv6 ether saddr {E.anon_set(macs)} counter jump {chain}"
                        )
                    for host in zone_sources(zone):
                        egress.append(f"ip6 daddr {E.cidr(host)} counter jump {chain}")
                else:
                    for prefix in zone_prefixes(zone):
                        ingress.append(
                            f"ip6 saddr {E.cidr(prefix)} counter jump {chain}"
                        )
                        egress.append(
                            f"ip6 daddr {E.cidr(prefix)} counter jump {chain}"
                        )
            else:
                br = E.ifname(zone.bridge_name)
                if flat_mode:
                    ingress.append(
                        f"meta nfproto ipv4 iifname {br} counter jump {chain}"
                    )
                    egress.append(
                        f"meta nfproto ipv4 oifname {br} counter jump {chain}"
                    )
                else:
                    ingress.append(f"iifname {br} counter jump {chain}")
                    egress.append(f"oifname {br} counter jump {chain}")
        except ValueError as exc:
            _logger.warning(f"nft dispatch: zone {zone.zone_id} not dispatched: {exc}")
    return ingress + egress


def zone_input_dispatch_rules(
    zones: Sequence[Any], *, flat_mode: bool, flat_interface: str | None = None
) -> list[str]:
    rules: list[str] = []
    for zone in zones:
        try:
            chain = zone_input_chain_name(zone.zone_id)
            ingress = E.ifname(
                flat_interface if flat_mode and flat_interface else zone.bridge_name
            )
            if not flat_mode:
                rules.append(
                    f"meta nfproto ipv6 iifname {ingress} " f"counter jump {chain}"
                )
            elif getattr(zone, "ipv6_shared", False):
                macs = zone_macs(zone)
                if macs:
                    rules.append(
                        f"meta nfproto ipv6 iifname {ingress} ether saddr {E.anon_set(macs)} counter jump {chain}"
                    )
            else:
                for prefix in zone_prefixes(zone):
                    rules.append(
                        f"iifname {ingress} ip6 saddr {E.cidr(prefix)} counter jump {chain}"
                    )
        except ValueError as exc:
            _logger.warning(f"nft input dispatch: zone {zone.zone_id} skipped: {exc}")
    return rules


ISOLATED_MAC_HTTP_COMMENT = "gadnet:isolated_mac_captive_redirect"


def isolated_mac_http_redirect(http_port: int) -> str:
    return (
        f"ether saddr @{ISOLATION_MAC_SET} tcp dport 80 counter redirect to "
        f":{E.port(http_port)} {E.comment(ISOLATED_MAC_HTTP_COMMENT)}"
    )


def captive_dnat_rules(
    zones: Sequence[Any],
    *,
    flat_mode: bool,
    router_ip: str,
    http_port: int,
    https_port: int,
    gateways_v6: dict[str, str | None],
) -> list[str]:
    rules: list[str] = [isolated_mac_http_redirect(http_port)]
    for family, addresses in (
        ("ip", WINDOWS_PROBE_SET_V4),
        ("ip6", WINDOWS_PROBE_SET_V6),
    ):
        rules.append(
            f"ether saddr @{BROWSER_ONLY_MAC_SET} {family} daddr @{addresses} "
            f"tcp dport 80 counter redirect to :{E.port(http_port)} "
            + E.comment("gadnet:browser_onboarding")
        )
    resolver = E.ipv4(router_ip)
    for zone in zones:
        if zone.internet_access:
            continue
        zid = zone.zone_id
        try:
            match = _captive_match4(zone, flat_mode=flat_mode)
            gw = captive_gateway(zone, flat_mode=flat_mode, router_ip=router_ip)
        except ValueError as exc:
            _logger.warning(f"nft captive: zone {zid} skipped: {exc}")
            continue
        rules.append(
            f"{match} tcp dport 80 ip daddr != {gw} counter dnat ip to "
            f"{gw}:{E.port(http_port)} {E.comment(f'gadnet:zone_captive_redirect:{zid}')}"
        )
        for proto in ("udp", "tcp"):
            rules.append(
                f"{match} {proto} dport 53 ip daddr != {gw} counter dnat ip to "
                f"{resolver}:53 {E.comment(f'gadnet:zone_dns_redirect:{zid}')}"
            )
        rules.append(
            f"{match} tcp dport 80 ip daddr {gw} counter redirect to :80 "
            + E.comment(f"gadnet:zone_captive_local_redirect:{zid}")
        )
        rules.append(
            f"{match} tcp dport 443 ip daddr {gw} counter redirect to "
            f":{E.port(https_port)} "
            + E.comment(f"gadnet:zone_captive_local_redirect_https:{zid}")
        )

        gw6 = gateways_v6.get(zid)
        if not gw6:
            continue
        try:
            gw6 = E.ipv6(gw6)
            match6 = f"iifname {E.ifname(zone.bridge_name)}"
            if flat_mode:
                if getattr(zone, "ipv6_shared", False):
                    macs = zone_macs(zone)
                    if not macs:
                        continue
                    match6 += f" ether saddr {E.anon_set(macs)}"
                else:
                    nets = zone_prefixes(zone)
                    if not nets:
                        continue
                    match6 += f" ip6 saddr {E.anon_set(nets)}"
        except ValueError as exc:
            _logger.warning(f"nft captive: zone {zid} IPv6 skipped: {exc}")
            continue
        rules.append(
            f"{match6} tcp dport 80 ip6 daddr != {gw6} counter dnat ip6 to "
            f"[{gw6}]:{E.port(http_port)} "
            + E.comment(f"gadnet:zone_captive_redirect_v6:{zid}")
        )
        for proto in ("udp", "tcp"):
            rules.append(
                f"{match6} {proto} dport 53 ip6 daddr != {gw6} counter dnat ip6 to "
                f"[{gw6}]:53 {E.comment(f'gadnet:zone_dns_redirect_v6:{zid}')}"
            )
    return rules


def zone_masq_rules(
    zones: Sequence[Any], *, flat_mode: bool, wan: str, ula_nat: bool
) -> list[str]:
    rules: list[str] = []
    out = E.ifname(wan)
    for zone in zones:
        if not zone.internet_access:
            continue
        try:
            rules.append(
                f"{zone_src4(zone, flat_mode=flat_mode)} oifname {out} counter masquerade"
            )
            if ula_nat and getattr(zone, "subnet_v6", None):
                rules.append(
                    f"ip6 saddr {E.cidr(zone.subnet_v6)} oifname {out} counter masquerade"
                )
        except ValueError as exc:
            _logger.warning(f"nft masquerade: zone {zone.zone_id} skipped: {exc}")
    return rules


def pinning_rules(pins: dict[str, tuple[str, str]], *, input_chain: bool) -> list[str]:
    rules: list[str] = []
    for ip, (mac, zone_id) in sorted(pins.items()):
        try:
            ip_v = E.ipv4(ip)
            mac_v = E.mac(mac)
        except ValueError as exc:
            _logger.warning(f"nft pinning: lease {ip}/{mac} skipped: {exc}")
            continue
        prefix = f"MAC_SPOOF_IN_{zone_id}:" if input_chain else f"MAC_SPOOF_{zone_id}:"
        rules.append(f"ip saddr {ip_v} ether saddr {mac_v} counter return")
        rules.append(f"ip saddr {ip_v} {log_stmt(prefix)}")
        rules.append(f"ip saddr {ip_v} counter drop")
    return rules


def ipv6_prefix_pin_rules(
    owners: Sequence[tuple[str, str, Sequence[str]]],
    *,
    input_ports: Sequence[tuple[str, str]] | None = None,
) -> list[str]:
    rules: list[str] = []
    if not owners:
        return rules
    rules.append("ip6 saddr fe80::/10 counter return")
    for zone_id, prefix, macs in grouped_owners(list(owners)):
        try:
            net = E.cidr(prefix)
            if E.addr_family(net) != "ip6":
                raise ValueError("not IPv6")
        except ValueError as exc:
            _logger.warning(f"nft v6 pinning: zone {zone_id} skipped: {exc}")
            continue
        valid = []
        for mac in macs:
            try:
                valid.append(E.mac(mac))
            except ValueError:
                continue
        if valid:
            rules.append(
                f"ip6 saddr {net} ether saddr {E.anon_set(sorted(set(valid)))} "
                "counter return"
            )
        if input_ports is None:
            rules.append(f"ip6 saddr {net} {log_stmt('IPV6_SPOOF:')}")
            rules.append(f"ip6 saddr {net} counter drop")
            continue
        for proto in ("tcp", "udp"):
            ports = sorted({int(port) for pr, port in input_ports if pr == proto})
            if not ports:
                continue
            match = f"ip6 saddr {net} {proto} dport {E.ports(ports)}"
            rules.append(f"{match} {log_stmt('IPV6_SPOOF:')}")
            rules.append(f"{match} counter drop")
    return rules


def allowlist_tail_rules(
    segments: Sequence[tuple[str | None, str, str]],
    admin_source: str | None,
    mgmt_ports: Sequence[int],
    *,
    dns_ports: Sequence[tuple[str, str]] = (),
) -> tuple[list[str], list[str]]:
    forward: list[str] = []
    for bridge, subnet, gateway in segments:
        try:
            iface = f"iifname {E.ifname(bridge)} " if bridge else ""
            gw = E.ipv4(gateway)
            net = E.cidr(subnet)
        except ValueError as exc:
            _logger.warning(f"nft pinning: segment {bridge}/{subnet} skipped: {exc}")
            continue
        forward.append(f"{iface}ip saddr {gw} counter return")
        forward.append(f"{iface}ip saddr {net} {log_stmt('UNLEASED_SRC:')}")
        forward.append(f"{iface}ip saddr {net} counter drop")
    input_tail: list[str] = []
    if admin_source:
        for port in mgmt_ports:
            match = f"tcp dport {E.port(port)} {admin_source}"
            input_tail.append(f"{match} {log_stmt('UNLEASED_ADMIN_SRC:')}")
            input_tail.append(f"{match} counter drop")
    if dns_ports:
        input_tail.append("iifname lo counter return")
        for bridge, subnet, gateway in segments:
            try:
                iface = f"iifname {E.ifname(bridge)} " if bridge else ""
                gw = E.ipv4(gateway)
                net = E.cidr(subnet)
            except ValueError:
                continue
            input_tail.append(f"{iface}ip saddr {gw} counter return")
            for proto, port in dns_ports:
                if proto not in ("tcp", "udp"):
                    continue
                match = f"{iface}ip saddr {net} {proto} dport {E.port(int(port))}"
                input_tail.append(f"{match} {log_stmt('UNLEASED_DNS_SRC:')}")
                input_tail.append(f"{match} counter drop")
    return forward, input_tail


def admin_bridge_rules(
    bridge: str,
    macs: Sequence[str],
    *,
    input_chain: bool,
    service_ports: Sequence[tuple[str, str]] = (),
) -> list[str]:
    valid = []
    for m in macs:
        try:
            valid.append(E.mac(m))
        except ValueError:
            _logger.warning(f"nft admin bridge: MAC {m!r} skipped")
    if not valid:
        return []
    rules = [f"iifname != {E.ifname(bridge)} return"]
    if input_chain:
        rules.append("meta nfproto != ipv4 return")
    rules.append(f"ether saddr {E.anon_set(sorted(set(valid)))} counter return")
    for proto, port in service_ports:
        rules.append(f"{proto} dport {E.port_spec(port)} counter return")
    rules.append(log_stmt("ADMIN_BRIDGE_DENY:"))
    rules.append("counter drop")
    return rules


def arp_pin_rules(pins: dict[str, tuple[str, str]]) -> list[str]:
    rules: list[str] = []
    for ip, (mac, _zone) in sorted(pins.items()):
        try:
            rules.append(
                f"arp saddr ip {E.ipv4(ip)} arp saddr ether != {E.mac(mac)} counter drop"
            )
        except ValueError as exc:
            _logger.warning(f"nft arp pin: lease {ip}/{mac} skipped: {exc}")
    return rules


def portscan_rules(
    per_min: int,
    private_nets: Sequence[str],
    *,
    router_tcp_ports: Sequence[int] = (),
    router_udp_ports: Sequence[int] = (),
) -> tuple[list[str], list[tuple[str, str]]]:
    rules: list[str] = ["meta pkttype { broadcast, multicast } counter return"]
    for proto, plist in (("tcp", router_tcp_ports), ("udp", router_udp_ports)):
        if plist:
            rules.append(
                f"fib daddr type local {proto} dport {E.ports(plist)} counter return"
            )
    sets: list[tuple[str, str]] = []
    index = 0
    for proto in ("tcp", "udp"):
        for private in private_nets:
            t_set = f"{PORTSCAN_TUPLE_SET}{index}"
            s_set = f"{PORTSCAN_SOURCE_SET}{index}"
            sets.append((t_set, "ipv4_addr . ipv4_addr . inet_service"))
            sets.append((s_set, "ipv4_addr"))
            l4 = (
                "tcp flags & (fin|syn|rst|ack) == syn"
                if proto == "tcp"
                else "meta l4proto udp"
            )
            rules.append(
                f'iifname "br*" {l4} ip daddr {E.cidr(private)} ct state new '
                f"update @{t_set} {{ ip saddr . ip daddr . {proto} dport "
                "limit rate 1/hour burst 1 packets } "
                f"update @{s_set} {{ ip saddr limit rate {int(per_min)}/minute "
                f"burst {int(per_min)} packets }} "
                f"counter {E.log_prefix('GADNET_PSCAN:')} level warn"
            )
            index += 1
    return rules, sets


def isolation_rules(log_limit: str) -> list[str]:
    rate = E.rate(log_limit)
    return [
        f"ether saddr @{ISOLATION_MAC_SET} update @{ISOLATION_LOG_SET} "
        f"{{ ether saddr limit rate {rate} burst 10 packets }} "
        f"counter {E.log_prefix('ISOLATION_DROP:')} level warn",
        f"ether saddr @{ISOLATION_MAC_SET} counter drop",
    ]


def mdns_filter_rules(
    accepts: Sequence[tuple[str, str]],
    bridges: Sequence[str],
    *,
    log_limit: str,
    mcast_v4: str,
    mcast_v6: str,
    port: int,
) -> list[str]:
    rules: list[str] = []
    pairs = []
    for bridge, mac in accepts:
        try:
            pairs.append(f"{E.ifname(bridge)} . {E.mac(mac)}")
        except ValueError:
            _logger.warning(f"nft mDNS filter: {bridge}/{mac} skipped")
    m4 = f"udp dport {E.port(port)} ip daddr {E.ipv4(mcast_v4)}"
    m6 = f"udp dport {E.port(port)} ip6 daddr {E.ipv6(mcast_v6)}"
    if pairs:
        elems = "{ " + ", ".join(dict.fromkeys(pairs)) + " }"
        rules.append(f"iifname . ether saddr {elems} {m4} counter accept")
        rules.append(f"iifname . ether saddr {elems} {m6} counter accept")
    lim = limit_spec(log_limit)
    for match in (m4, m6):
        for bridge in sorted(set(bridges)):
            try:
                br = E.ifname(bridge)
            except ValueError:
                continue
            rules.append(
                f"iifname {br} {match} {lim} counter "
                f"{E.log_prefix(f'MDNS_BLOCK[{bridge}]:')} level warn"
            )
    rules.append(f"{m4} counter drop")
    rules.append(f"{m6} counter drop")
    return rules


def mdns_input_rules(
    accepts: Sequence[tuple[str, str]],
    *,
    mcast_v4: str,
    mcast_v6: str,
    port: int,
) -> list[str]:
    pairs = []
    for bridge, mac in accepts:
        try:
            pairs.append(f"{E.ifname(bridge)} . {E.mac(mac)}")
        except ValueError:
            _logger.warning(f"nft mDNS input: {bridge}/{mac} skipped")
    if not pairs:
        return []
    elems = "{ " + ", ".join(dict.fromkeys(pairs)) + " }"
    return [
        f"iifname . ether saddr {elems} udp dport {E.port(port)} "
        f"ip daddr {E.ipv4(mcast_v4)} counter accept",
        f"iifname . ether saddr {elems} udp dport {E.port(port)} "
        f"ip6 daddr {E.ipv6(mcast_v6)} counter accept",
    ]


OWNED_FILTER_CHAINS: tuple[str, ...] = (
    names.ZONE_DISPATCH,
    names.ZONE_INPUT_DISPATCH,
    names.MAC_IP_PINNING,
    names.MAC_IP_PINNING_INPUT,
    names.ADMIN_BRIDGE_MACS,
    names.ADMIN_BRIDGE_MACS_INPUT,
    names.PORTSCAN,
    names.MDNS_FILTER,
    names.MDNS_INPUT,
    names.ISOLATION,
    names.CAPTIVE_DNAT,
    names.ZONE_MASQ,
)


def owned_snapshot(table_doc: dict[str, Any]) -> dict[str, Any]:

    def _mine(chain: str) -> bool:
        return (
            chain in OWNED_FILTER_CHAINS
            or chain.startswith(ZONE_CHAIN_PREFIX)
            or chain.startswith(ZONE_INPUT_CHAIN_PREFIX)
        )

    items = []
    for item in table_doc.get("nftables", []):
        if not isinstance(item, dict):
            continue
        name = item.get("chain", {}).get("name") or item.get("rule", {}).get("chain")
        if ("chain" in item or "rule" in item) and _mine(str(name or "")):
            items.append(item)
    return {"nftables": items}


__all__ = [
    "ISOLATION_LOG_SET",
    "ISOLATION_LOG_SET_TIMEOUT",
    "ISOLATION_MAC_SET",
    "OWNED_FILTER_CHAINS",
    "admin_bridge_rules",
    "allowlist_tail_rules",
    "ipv6_prefix_pin_rules",
    "arp_pin_rules",
    "captive_dnat_rules",
    "captive_gateway",
    "isolation_rules",
    "limit_spec",
    "log_stmt",
    "mdns_filter_rules",
    "owned_snapshot",
    "pinning_rules",
    "portscan_rules",
    "zone_chain_name",
    "zone_dispatch_rules",
    "zone_forward_rules",
    "zone_input_chain_name",
    "zone_input_dispatch_rules",
    "zone_masq_rules",
]
