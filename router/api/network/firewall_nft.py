from __future__ import annotations

import contextlib
import ipaddress
import time
from collections.abc import AsyncIterator, Iterable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from ..core.config import _get_system_value, get_config
from ..infrastructure.logging.audit_logger import audit_logger
from ..infrastructure.logging.logger_factory import get_module_logger
from .firewall_models import (
    NETMAP_BROWSER_MARK,
    FirewallAction,
    FirewallChain,
    FirewallRule,
)
from .netfilter import expr, names, nft


def _internet_policy_active() -> bool:
    try:
        from .internet_access.service import any_rule_rendered

        return any_rule_rendered()
    except Exception:  # noqa: BLE001
        return False


_logger = get_module_logger(__name__)

FW_INPUT_DDOS = "GADNET_FW_INPUT_DDOS"
FW_INPUT_RULES = "GADNET_FW_INPUT_RULES"
FW_INPUT_UNZONED = "GADNET_FW_INPUT_UNZONED"
FW_INPUT_HOUSEHOLD = "GADNET_FW_INPUT_HOUSEHOLD"
FW_INPUT_DNS = "GADNET_FW_INPUT_DNS"
FW_INPUT_DDOS_TAIL = "GADNET_FW_INPUT_DDOS_TAIL"
FW_FORWARD_DDOS = "GADNET_FW_FORWARD_EARLY_DDOS"
FW_FORWARD_DOH = "GADNET_FW_FORWARD_EARLY_DOH"
FW_FORWARD_DROP_RULES = "GADNET_FW_FORWARD_EARLY_RULES"
FW_FORWARD_RULES = "GADNET_FW_FORWARD_RULES"
FW_FORWARD_ZONE = "GADNET_FW_FORWARD_ZONE"
FW_POST_BASE = "GADNET_FW_FORWARD_POST_BASE"
FW_POST_INTERZONE = "GADNET_FW_FORWARD_POST_INTERZONE"
FW_POST_FLAT = "GADNET_FW_FORWARD_POST_FLAT"
FW_POST_DDOS = "GADNET_FW_FORWARD_POST_DDOS"

DISPATCH: dict[str, tuple[str, ...]] = {
    names.FW_INPUT: (
        FW_INPUT_DDOS,
        FW_INPUT_RULES,
        FW_INPUT_UNZONED,
        FW_INPUT_HOUSEHOLD,
        FW_INPUT_DNS,
        FW_INPUT_DDOS_TAIL,
    ),
    names.FW_FORWARD_EARLY: (FW_FORWARD_DDOS, FW_FORWARD_DOH, FW_FORWARD_DROP_RULES),
    names.FW_FORWARD: (
        FW_FORWARD_RULES,
        FW_FORWARD_ZONE,
    ),
    names.FW_FORWARD_POST: (
        FW_POST_BASE,
        FW_POST_INTERZONE,
        FW_POST_FLAT,
        FW_POST_DDOS,
    ),
}

SUB_CHAINS: tuple[str, ...] = tuple(c for subs in DISPATCH.values() for c in subs)

OWNED_CHAINS: tuple[str, ...] = (
    *DISPATCH,
    *SUB_CHAINS,
    names.DDOS_PROTECT,
    names.UNZONED_SRC,
    names.DNS_FRONT_DNAT,
)

INIT_FLUSHED: tuple[str, ...] = (
    FW_INPUT_RULES,
    FW_FORWARD_RULES,
    FW_FORWARD_DROP_RULES,
    FW_INPUT_UNZONED,
    names.UNZONED_SRC,
    FW_POST_BASE,
    FW_POST_INTERZONE,
    FW_POST_FLAT,
)

DNS_FRONT_COMMENT = "gadnet:dns_policy_front"
FORCE_DNS_COMMENT = "F16.C1 force-router-dns"
FORCE_DNS_V6_COMMENT = "F16.C1 force-router-dns v6"

_SYN = "tcp flags & (fin|syn|rst|ack) == syn"
_ALL_FLAGS = "fin|syn|rst|psh|ack|urg"


@dataclass
class _Batch:
    chains: dict[str, list[str]] = field(default_factory=dict)
    rules: dict[str, dict[str, tuple[float, str]]] = field(default_factory=dict)


_BATCH: ContextVar[_Batch | None] = ContextVar("gadnet_fw_nft_batch", default=None)


def _dispatch_script() -> nft.NftScript:
    s = nft.NftScript()
    for chain in (*SUB_CHAINS, names.DDOS_PROTECT, names.UNZONED_SRC):
        s.add_chain(chain)
    for owner, subs in DISPATCH.items():
        s.add_chain(owner).flush_chain(owner)
        for sub in subs:
            s.add_rule(owner, f"jump {sub}")
    return s


def _chain_lines(s: nft.NftScript, chain: str, rules: Iterable[str]) -> None:
    s.add_chain(chain).flush_chain(chain)
    if chain == FW_INPUT_DNS:
        for suffix in ("udp", "tcp", "v6_udp", "v6_tcp"):
            s.destroy_set(f"fw_dns_front_{suffix}")
    for rule in rules:
        s.add_rule(chain, rule)


async def write_chains(chains: dict[str, list[str]]) -> None:
    current = _BATCH.get()
    if current is not None:
        current.chains.update({c: list(r) for c, r in chains.items()})
        return
    s = _dispatch_script()
    for chain, rules in chains.items():
        _chain_lines(s, chain, rules)
    await nft.apply(s)


@contextlib.asynccontextmanager
async def batch(flush: Iterable[str] = INIT_FLUSHED) -> AsyncIterator[_Batch]:
    b = _Batch(chains={c: [] for c in flush})
    for chain in (FW_INPUT_RULES, FW_FORWARD_RULES, FW_FORWARD_DROP_RULES):
        b.rules.setdefault(chain, {})
    token = _BATCH.set(b)
    try:
        yield b
    finally:
        _BATCH.reset(token)
    s = _dispatch_script()
    for chain, rules in b.chains.items():
        if chain in b.rules:
            continue
        _chain_lines(s, chain, rules)
    for chain, entries in b.rules.items():
        ordered = sorted(entries.values(), key=lambda e: e[0], reverse=True)
        _chain_lines(s, chain, [text for _, text in ordered])
    await nft.apply(s)


def in_batch() -> bool:
    return _BATCH.get() is not None


def rule_tag(rule_id: str) -> str:
    return f"gadnet:{rule_id}"


def _tag_matches(comment: str, tag: str) -> bool:
    return comment == tag or comment.startswith(tag + ":")


def rule_comment(rule_id: str, sanitized: str) -> str:
    tag = rule_tag(rule_id)
    if len(tag) > 120:
        raise ValueError(f"rule id too long for an nft comment: {rule_id!r}")
    if sanitized and len(tag) + 1 + len(sanitized) <= 128:
        return f"{tag}:{sanitized}"
    return tag


def rule_chain(rule: FirewallRule) -> str:
    if rule.chain == FirewallChain.INPUT:
        return FW_INPUT_RULES
    if rule.chain == FirewallChain.FORWARD:
        if rule.action == FirewallAction.ACCEPT and not rule.browser_exception:
            return FW_FORWARD_RULES
        return FW_FORWARD_DROP_RULES
    raise ValueError(f"no nft owner chain for {rule.chain.value} rules")


def _verdict(action: FirewallAction) -> str:
    return {
        FirewallAction.ACCEPT: "accept",
        FirewallAction.DROP: "drop",
        FirewallAction.REJECT: "reject with icmpx type port-unreachable",
        FirewallAction.LOG: "log",
    }[action]


def render_rule(rule: FirewallRule, sanitized_comment: str) -> str:
    addrs = [a for a in (rule.source_ip, rule.dest_ip) if a]
    fam = rule.family
    if fam is None:
        if any(ipaddress.ip_address(a.strip()).version == 6 for a in addrs):
            raise ValueError("IPv6 address on a rule without family=ipv6")
        both = bool(rule.source_mac) and not addrs
        nfproto = None if both else "ipv4"
    else:
        nfproto = fam
    kw = "ip6" if nfproto == "ipv6" else "ip"
    want = 6 if nfproto == "ipv6" else 4
    parts: list[str] = []
    if nfproto:
        parts.append(f"meta nfproto {nfproto}")
    if rule.interface_in:
        parts.append(f"iifname {expr.ifname(rule.interface_in)}")
    if rule.interface_out:
        parts.append(f"oifname {expr.ifname(rule.interface_out)}")
    for direction, value in (("saddr", rule.source_ip), ("daddr", rule.dest_ip)):
        if not value:
            continue
        a = expr.addr(value)
        if ipaddress.ip_address(a).version != want:
            raise ValueError(f"{a} does not match family {nfproto}")
        parts.append(f"{kw} {direction} {a}")
    if rule.source_mac:
        parts.append(f"ether saddr {expr.mac(rule.source_mac)}")
    proto = (rule.protocol or "").strip().lower()
    if rule.source_port or rule.dest_port:
        if proto not in ("tcp", "udp"):
            raise ValueError("ports need protocol tcp or udp")
        if rule.source_port:
            parts.append(f"{proto} sport {expr.port_spec(rule.source_port)}")
        if rule.dest_port:
            parts.append(f"{proto} dport {expr.port_spec(rule.dest_port)}")
    elif proto:
        if proto not in ("tcp", "udp", "icmp", "esp", "ah"):
            raise ValueError(f"invalid protocol {proto!r}")
        parts.append(
            f"meta l4proto {'ipv6-icmp' if proto == 'icmp' and nfproto == 'ipv6' else proto}"
        )
    if rule.browser_exception:
        states = (
            "{ new, established }"
            if rule.browser_exception == "original"
            else "established"
        )
        parts.append(f"ct direction {rule.browser_exception} ct state {states}")
        parts.append(f"counter meta mark set meta mark | {NETMAP_BROWSER_MARK}")
    else:
        parts.append("counter")
        parts.append(_verdict(rule.action))
    parts.append(expr.comment(rule_comment(rule.rule_id, sanitized_comment)))
    return " ".join(parts)


async def upsert_rule(chain: str, tag: str, text: str, created_at: float) -> None:
    current = _BATCH.get()
    if current is not None:
        current.rules.setdefault(chain, {})[tag] = (created_at, text)
        return
    s = _dispatch_script()
    for live in await nft.list_chain(chain):
        if _tag_matches(live.comment, tag):
            s.delete_rule(chain, live.handle)
    s.raw(f"insert rule {names.FAMILY} {names.TABLE} {expr.ident(chain)} {text}")
    await nft.apply(s)


async def delete_rule(chain: str, tag: str) -> int:
    current = _BATCH.get()
    if current is not None:
        return 1 if current.rules.setdefault(chain, {}).pop(tag, None) else 0
    s = nft.NftScript()
    found = 0
    for live in await nft.list_chain(chain):
        if _tag_matches(live.comment, tag):
            s.delete_rule(chain, live.handle)
            found += 1
    if found:
        await nft.apply(s)
    return found


def _v4(rule: str) -> str:
    return f"meta nfproto ipv4 {rule}"


def _v6(rule: str) -> str:
    return f"meta nfproto ipv6 {rule}"


UPLINK_ROLE_KEYS: tuple[str, ...] = (
    "WAN_L3_IFACE",
    "WAN_IFACE",
    "STANDBY_WAN_IFACE",
    "STANDBY_WAN_L3_IFACE",
)


def uplink_devices(
    wan: str | None, roles: Mapping[str, str] | None = None
) -> list[str]:
    if roles is None:
        from ..core.config import read_interface_roles

        try:
            roles = read_interface_roles()
        except Exception:
            roles = {}
    out: list[str] = []
    for name in [wan or "", *(roles.get(k, "") for k in UPLINK_ROLE_KEYS)]:
        name = str(name or "").strip()
        if not name or name in out:
            continue
        try:
            expr.ifname(name)
        except ValueError:
            _logger.warning("NP-10: ignoring invalid uplink name %r", name)
            continue
        out.append(name)
    return out


def render_dns_dnat(
    *,
    router_ip: str,
    client_ifaces: tuple[str, ...],
    front_port: int | None,
    force: bool,
    ipv6: bool,
) -> list[str]:
    if not client_ifaces:
        return []
    ingress = expr.anon_set(expr.ifname(iface) for iface in client_ifaces)
    rip = expr.ipv4(router_ip)
    target = front_port if front_port else 53
    rules: list[str] = []
    if front_port:
        for proto in ("udp", "tcp"):
            rules.append(
                f"iifname {ingress} ip daddr {rip} {proto} dport 53 counter "
                f"dnat ip to {rip}:{int(front_port)} {expr.comment(DNS_FRONT_COMMENT)}"
            )
    if force:
        for proto in ("udp", "tcp"):
            rules.append(
                f"iifname {ingress} ip daddr != {rip} {proto} dport 53 counter "
                f"dnat ip to {rip}:{int(target)} {expr.comment(FORCE_DNS_COMMENT)}"
            )
        if ipv6:
            for proto in ("udp", "tcp"):
                rules.append(
                    f"meta nfproto ipv6 iifname {ingress} {proto} dport 53 counter redirect to "
                    f":{int(target)} {expr.comment(FORCE_DNS_V6_COMMENT)}"
                )
    return rules


def render_dns_front_accept(
    *, client_ifaces: tuple[str, ...], front_port: int | None, ipv6: bool
) -> list[str]:
    if not front_port or not client_ifaces:
        return []
    ingress = expr.anon_set(expr.ifname(iface) for iface in client_ifaces)
    rate = expr.rate(str(_get_system_value("DNS_FRONT_INPUT_RATE", "200/sec")))
    burst = int(_get_system_value("DNS_FRONT_INPUT_BURST", 300, int))
    families = (("ip", ""), ("ip6", "v6_")) if ipv6 else (("ip", ""),)
    return [
        f"iifname {ingress} {proto} dport {int(front_port)} ct status dnat "
        f"meter fw_dns_front_{suffix}{proto} size 65535 "
        f"{{ {family} saddr timeout 30s limit rate {rate} burst {burst} packets }} "
        f"counter accept {expr.comment(DNS_FRONT_COMMENT)}"
        for family, suffix in families
        for proto in ("udp", "tcp")
    ]


def _collapse(entries: Iterable[str]) -> tuple[list[str], list[str]]:
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for entry in entries:
        try:
            net = ipaddress.ip_network(str(entry).strip(), strict=False)
        except ValueError:
            _logger.warning("FW-HIGH-02: skipping invalid blocklist entry %r", entry)
            continue
        if isinstance(net, ipaddress.IPv4Network):
            v4.append(net)
        else:
            v6.append(net)

    def _fmt(nets: Iterable[Any]) -> list[str]:
        out = []
        for n in nets:
            full = n.prefixlen == n.max_prefixlen
            out.append(str(n.network_address) if full else str(n))
        return out

    return _fmt(ipaddress.collapse_addresses(v4)), _fmt(
        ipaddress.collapse_addresses(v6)
    )


def render_doh_block(
    *,
    ipv4_list: Iterable[str],
    ipv6_list: Iterable[str],
    per_zone_ifaces: list[tuple[str, str]],
    ipv6: bool,
    block_doq: bool,
) -> list[str]:
    v4, _ = _collapse(ipv4_list)
    _, v6 = _collapse(ipv6_list)
    specs: list[tuple[str, str, str, str]] = [
        ("tcp", "443", "tcp reset", "doh-block"),
        ("udp", "443", "", "doh3-block"),
        ("tcp", "853", "tcp reset", "dot-block"),
    ]
    if block_doq:
        specs.append(("udp", "853", "", "doq-block"))
    sources: list[tuple[str, str]] = [
        (f"iifname {expr.ifname(iface)} ", f" zone={zone_id}")
        for zone_id, iface in per_zone_ifaces
    ] or [("", "")]
    rules: list[str] = []
    for ingress, zone_tag in sources:
        for proto, port, reject, label in specs:
            if v4:
                how = reject or "icmp type port-unreachable"
                rules.append(
                    f"{ingress}ip daddr {expr.anon_set(v4)} {proto} dport {port} "
                    f"counter reject with {how} "
                    f"{expr.comment(f'FW-HIGH-02 {label}{zone_tag}')}"
                )
            if ipv6 and v6:
                how = reject or "icmpv6 type port-unreachable"
                rules.append(
                    f"{ingress}ip6 daddr {expr.anon_set(v6)} {proto} dport {port} "
                    f"counter reject with {how} "
                    f"{expr.comment(f'FW-HIGH-02 {label} v6{zone_tag}')}"
                )
    return rules


def render_unzoned_chain(vouched: Iterable[tuple[str, str]]) -> list[str]:
    from .firewall import UNZONED_SRC_LOG_PREFIX

    rules = [
        _v4("udp dport 67-68 counter return"),
        _v4("icmp type echo-request counter return"),
    ]
    for ip, mac in vouched:
        exempt = render_unzoned_exempt(ip, mac)
        if exempt:
            rules.append(exempt)
    rules += [
        _v4(
            "limit rate 5/minute burst 10 packets counter "
            f"{expr.log_prefix(UNZONED_SRC_LOG_PREFIX)} level warn"
        ),
        _v4("counter drop"),
    ]
    return rules


def unzoned_exempt_tag(ip: str) -> str:
    from .firewall import UNZONED_SRC_EXEMPT_COMMENT

    return f"{UNZONED_SRC_EXEMPT_COMMENT}:{ip}"


def render_unzoned_exempt(ip: str, mac: str) -> str | None:
    try:
        a, m = expr.ipv4(ip), expr.mac(mac)
    except ValueError:
        return None
    return (
        f"ip saddr {a} ether saddr {m} counter return "
        f"{expr.comment(f'{unzoned_exempt_tag(a)}:{m}')}"
    )


def render_unzoned_dispatch(gaps: Iterable[tuple[str, str]], lan: str) -> list[str]:
    from .firewall import UNZONED_SRC_COMMENT

    return [
        f"iifname {expr.ifname(lan)} ip saddr {expr.ip_range(a, b)} counter "
        f"jump {names.UNZONED_SRC} {expr.comment(UNZONED_SRC_COMMENT)}"
        for a, b in gaps
    ]


def render_household_input(
    ifaces: Iterable[str], tcp_ports: Iterable[str | int], turn_port: str | int
) -> list[str]:
    valid: list[str] = []
    for p in tcp_ports:
        try:
            valid.append(str(expr.port(p)))
        except ValueError:
            _logger.warning(f"nft household: port {p!r} skipped")
    tcp = expr.ports(valid) if valid else None
    try:
        turn: int | None = expr.port(turn_port)
    except ValueError:
        turn = None
    tag = expr.comment("gadnet:fw:household")
    rules: list[str] = []
    for iface in dict.fromkeys(ifaces):
        try:
            name = expr.ifname(iface)
        except ValueError:
            _logger.warning(f"nft household: interface {iface!r} skipped")
            continue
        if tcp:
            rules.append(f"iifname {name} tcp dport {tcp} counter accept {tag}")
        if turn is not None:
            rules.append(f"iifname {name} udp dport {turn} counter accept {tag}")
    return rules


def render_ddos() -> dict[str, list[str]]:
    g = _get_system_value
    expire = max(1, int(g("FW_HASHLIMIT_HTABLE_EXPIRE_MS", 30000, int)) // 1000)
    icmp_max = int(g("DDOS_ICMP_MAX_PAYLOAD", 1472, int))
    dhcp = expr.port_spec(str(g("DHCP_EXEMPT_UDP_PORTS", "67:68")))

    def meter(
        name: str,
        key: str,
        rate_key: str,
        rate: str,
        burst_key: str,
        burst: str,
        *,
        over: bool,
        timeout: bool = True,
    ) -> str:
        r = expr.rate(str(g(rate_key, rate)))
        b = int(str(g(burst_key, burst)))
        t = f"timeout {expire}s " if timeout else ""
        o = "over " if over else ""
        return f"meter fw_{name} {{ {key} {t}limit rate {o}{r} burst {b} packets }}"

    syn = meter(
        "syn_flood",
        "ip saddr",
        "DDOS_SYN_RATE",
        "500/sec",
        "DDOS_SYN_BURST",
        "800",
        over=False,
    )
    protect = [_v4(f"{syn} counter return"), _v4("counter drop")]
    head = [
        "ct state invalid counter drop",
        _v4(f"{_SYN} counter jump {names.DDOS_PROTECT}"),
    ]
    conn = meter(
        "conn_rate",
        "ip saddr",
        "DDOS_CONN_RATE",
        "800/sec",
        "DDOS_CONN_BURST",
        "1500",
        over=True,
    )
    dns_u = meter(
        "dns_query",
        "ip saddr",
        "DDOS_DNS_RATE",
        "200/sec",
        "DDOS_DNS_BURST",
        "300",
        over=False,
    )
    dns_t = meter(
        "dns_tcp",
        "ip saddr",
        "DDOS_DNS_TCP_RATE",
        "200/sec",
        "DDOS_DNS_TCP_BURST",
        "300",
        over=False,
    )
    udp = meter(
        "udp_flood",
        "ip saddr",
        "DDOS_UDP_RATE",
        "500/sec",
        "DDOS_UDP_BURST",
        "1000",
        over=True,
    )
    rst = meter(
        "rst_flood",
        "ip saddr",
        "DDOS_RST_RATE",
        "200/sec",
        "DDOS_RST_BURST",
        "400",
        over=True,
        timeout=False,
    )
    icmp_rate = expr.rate(str(g("DDOS_ICMP_RATE", "50/s")))
    icmp_burst = int(str(g("DDOS_ICMP_BURST", "100")))
    connlimit = int(str(g("DDOS_CONNLIMIT_PER_IP", "3000")))
    tail = [
        f"{_SYN} {conn} counter drop",
        'ip saddr 127.0.0.0/8 iifname != "lo" counter drop',
        "ip frag-off & 0x1fff != 0 counter drop",
        f"icmp type echo-request meta length {icmp_max + 1}-65535 counter drop",
        "icmp type { timestamp-request, timestamp-reply, address-mask-request, "
        "address-mask-reply } counter drop",
        "icmp type { echo-reply, destination-unreachable, time-exceeded } counter accept",
        f"icmp type echo-request limit rate {icmp_rate} burst {icmp_burst} packets "
        "counter accept",
        "meta l4proto icmp counter drop",
        "udp dport 161-162 counter drop",
        "tcp dport 161-162 counter drop",
        f"udp dport 53 {dns_u} counter accept",
        "udp dport 53 counter drop",
        f"tcp dport 53 {dns_t} counter accept",
        "tcp dport 53 counter drop",
        f"udp dport {dhcp} counter accept",
        f"meta l4proto udp {udp} counter drop",
        f"tcp flags & rst == rst {rst} counter drop",
        f"meta l4proto tcp meter fw_connlimit {{ ip saddr ct count over {connlimit} }} "
        "counter reject with icmp type port-unreachable",
        f"tcp flags & ({_ALL_FLAGS}) == {_ALL_FLAGS} counter drop",
        f"tcp flags & ({_ALL_FLAGS}) == 0x0 counter drop",
        "tcp flags & (syn|fin) == syn|fin counter drop",
    ]
    fwd_dns = meter(
        "fwd_dns",
        "ip saddr",
        "DDOS_FWD_DNS_RATE",
        "200/sec",
        "DDOS_FWD_DNS_BURST",
        "300",
        over=True,
    )
    return {
        names.DDOS_PROTECT: protect,
        FW_INPUT_DDOS: head,
        FW_INPUT_DDOS_TAIL: [_v4(r) for r in tail],
        FW_FORWARD_DDOS: ["ct state invalid counter drop"],
        FW_POST_DDOS: [_v4(f"udp dport 53 {fwd_dns} counter drop")],
    }


class FirewallNftMixin:

    async def _nft_initialize_firewall(self) -> None:
        from ..core.exceptions import NetworkError, ValidationError
        from .firewall import resolve_network_mode

        try:
            await resolve_network_mode()
            self.assert_inter_zone_symmetry()
            async with batch():
                await self._apply_base_rules()
                await self._apply_zone_rules()
                await self._apply_inter_zone_rules()
                await self._replay_netmap_rules()
                await self._replay_persisted_rules()
            _logger.info(
                "Firewall initialization completed (nftables, one transaction)"
            )
            total = await self._count_installed_rules("ipv4")
            await audit_logger.log_security_event(
                event_type="firewall_initialized",
                username="system",
                severity="medium",
                details={
                    "ipv4_rules": total,
                    "ipv6_rules": total,
                    "rolled_back": False,
                    "backend": "nftables",
                },
            )
        except (ValidationError, NetworkError):
            raise
        except Exception as e:
            _logger.error(
                f"Firewall initialization failed (nftables, nothing applied): "
                f"{type(e).__name__}: {e}"
            )
            raise NetworkError(f"Failed to initialize firewall: {e!s}") from e

    async def _nft_count_rules(self) -> int:
        try:
            return len(await nft.table_rules())
        except Exception:
            return -1

    @staticmethod
    def _nft_rule_is_owned(rule: nft.NftRule) -> bool:
        return (
            rule.family == names.FAMILY
            and rule.table == names.TABLE
            and rule.chain in OWNED_CHAINS
        )

    async def _nft_apply_rule(self, rule: FirewallRule) -> bool:
        if not self._validate_rule_inputs(rule):
            _logger.error(f"Rule validation failed for rule {rule.rule_id}")
            return False
        if not self._check_rate_limit():
            _logger.error(
                f"Firewall operation rate limit exceeded for rule {rule.rule_id}"
            )
            return False
        try:
            chain = rule_chain(rule)
            sanitized = self._sanitize_comment(rule.comment) if rule.comment else ""
            text = render_rule(rule, sanitized)
        except ValueError as e:
            _logger.error(f"nft: cannot render rule {rule.rule_id}: {e}")
            return False
        created = rule.created_at.timestamp() if rule.created_at else time.time()
        try:
            await upsert_rule(chain, rule_tag(rule.rule_id), text, created)
        except nft.NftError as e:
            _logger.error(f"nft refused rule {rule.rule_id}: {e}")
            return False
        _logger.debug(f"Applied firewall rule (nftables): {rule.rule_id}")
        return True

    async def _nft_remove_rule(self, rule: FirewallRule) -> bool:
        if not self._validate_rule_inputs(rule):
            _logger.error(f"Rule validation failed for removal of rule {rule.rule_id}")
            return False
        try:
            chain = rule_chain(rule)
        except ValueError as e:
            _logger.error(f"nft: {e} ({rule.rule_id})")
            return False
        try:
            await delete_rule(chain, rule_tag(rule.rule_id))
        except nft.NftError as e:
            _logger.error(f"nft refused to remove rule {rule.rule_id}: {e}")
            return False
        return True

    async def _nft_apply_base_rules(self) -> None:
        from ..core.admin_state import pre_admin_access_confirmed
        from .firewall import resolve_network_mode

        try:
            await resolve_network_mode()
            router_ip = str(_get_system_value("ROUTER_IP", "192.168.1.1"))
            admin_iface = (
                self.zones["admin"].interface if "admin" in self.zones else "br-admin"
            )
            wan = self._validate_interface(get_config().network.WAN_INTERFACE)
            flat = self._is_flat_mode()
            try:
                admin_exists = not await pre_admin_access_confirmed()
            except Exception as exc:
                _logger.warning(
                    "Admin state unavailable during base firewall apply; "
                    "keeping post-setup restrictions: %s",
                    exc,
                )
                admin_exists = True
            if flat and admin_exists:
                await self._apply_unzoned_source_guard(get_config().network)
            else:
                await write_chains({FW_INPUT_UNZONED: [], names.UNZONED_SRC: []})
            await self._nft_apply_household_inputs(admin_exists=admin_exists, flat=flat)

            rip = expr.ipv4(router_ip)
            await write_chains(
                {
                    FW_POST_BASE: [
                        "ct state established,related counter accept "
                        + expr.comment("gadnet:fw:base"),
                        f"ip daddr {rip} counter accept {expr.comment('gadnet:fw:base')}",
                        f"ip saddr {rip} counter accept {expr.comment('gadnet:fw:base')}",
                        _v6(
                            "ip6 daddr fe80::/10 icmpv6 type nd-neighbor-solicit "
                            f"counter accept {expr.comment('gadnet:fw6:base')}"
                        ),
                        _v6(
                            "ip6 daddr fe80::/10 icmpv6 type nd-neighbor-advert "
                            f"counter accept {expr.comment('gadnet:fw6:base')}"
                        ),
                    ]
                }
            )

            front_port = 53
            try:
                front_port = await self._apply_dns_policy_front_rules(router_ip, wan)
            except Exception as e:
                _logger.error(f"DNS policy front redirect not applied: {e}")
                raise
            try:
                await self._apply_dns_force_routing_rules(
                    admin_iface, router_ip, wan, front_port
                )
            except Exception as e:
                _logger.error(f"F16.C1: failed to apply DNS force-routing rules: {e}")
                raise
            _logger.debug("Applied base firewall rules (nftables)")
        except Exception as e:
            _logger.error(f"Error applying base rules (nftables): {e}")
            raise

    async def _nft_apply_household_inputs(
        self, *, admin_exists: bool, flat: bool
    ) -> int:
        rules: list[str] = []
        if admin_exists and not flat:
            admin_iface = (
                self.zones["admin"].interface if "admin" in self.zones else "br-admin"
            )
            trusted_iface = (
                self.zones["trusted"].interface
                if "trusted" in self.zones
                else "br-trusted"
            )
            wan = self._validate_interface(get_config().network.WAN_INTERFACE)
            rules = render_household_input(
                self._household_ifaces(flat, trusted_iface, admin_iface, wan),
                (
                    _get_system_value("BROWSER_API_PORT", "8445"),
                    _get_system_value("BROWSER_GATEWAY_PORT", "8446"),
                    _get_system_value("CAPTIVE_PORTAL_HTTP_PORT", "80"),
                ),
                _get_system_value("BROWSER_TURN_PORT", "3478"),
            )
        await write_chains({FW_INPUT_HOUSEHOLD: rules})
        return len(rules)

    @staticmethod
    def _nft_force_dns() -> bool:
        try:
            return bool(getattr(get_config().dns, "ZT_FORCE_ROUTER_DNS", False))
        except Exception:
            return False

    @staticmethod
    def _nft_ipv6_enabled() -> bool:
        try:
            return bool(getattr(get_config().network, "IPV6_ENABLED", False))
        except Exception:
            return False

    def _dns_client_interfaces(
        self, lan_iface: str, wan: str | None
    ) -> tuple[str, ...]:
        uplinks = set(uplink_devices(wan))
        candidates = dict.fromkeys(
            [lan_iface, *(zone.interface for zone in self.zones.values())]
        )
        clients = []
        for iface in candidates:
            if iface in uplinks or iface != iface.strip() or iface.endswith("*"):
                continue
            try:
                expr.ifname(iface)
            except ValueError:
                continue
            clients.append(iface)
        return tuple(clients)

    async def _nft_write_dns(
        self, router_ip: str, wan: str | None, front_port: int | None
    ) -> None:
        network = get_config().network
        lan_iface = getattr(network, "ROUTER_INTERFACE", None) or _get_system_value(
            "BRIDGE_LAN", "br-lan"
        )
        client_ifaces = self._dns_client_interfaces(
            lan_iface, wan or getattr(network, "WAN_INTERFACE", None)
        )
        ipv6 = self._nft_ipv6_enabled()
        await write_chains(
            {
                names.DNS_FRONT_DNAT: render_dns_dnat(
                    router_ip=router_ip,
                    client_ifaces=client_ifaces,
                    front_port=front_port,
                    force=self._nft_force_dns(),
                    ipv6=ipv6,
                ),
                FW_INPUT_DNS: render_dns_front_accept(
                    client_ifaces=client_ifaces, front_port=front_port, ipv6=ipv6
                ),
            }
        )

    async def _nft_apply_dns_policy_front_rules(
        self,
        router_ip: str,
        wan_iface: str | None,
        live: bool,
        reason: str,
    ) -> int:
        port = self._dns_front_port()
        await self._nft_write_dns(router_ip, wan_iface, port if live else None)
        if live:
            _logger.info(
                "DNS policy front: client DNS to %s:53 redirected to %s:%d (nftables)",
                router_ip,
                router_ip,
                port,
            )
            return port
        _logger.warning(
            "DNS policy front off (%s): clients use dnsmasq directly and no "
            "DNS block list or policy applies",
            reason,
        )
        return 53

    async def _nft_apply_dns_force_routing_rules(
        self,
        router_ip: str,
        wan: str | None,
        front_port: int,
        force_dns: bool,
    ) -> None:
        live = front_port != 53
        await self._nft_write_dns(router_ip, wan, front_port if live else None)
        if force_dns:
            _logger.info(
                "F16.C1: DNS forced routing enabled - port 53 traffic redirected "
                "to local Unbound (nftables)"
            )
        try:
            await self._apply_doh_block_rules(wan)
        except Exception as e:
            _logger.warning(f"FW-HIGH-02: DoH egress block install failed: {e}")

    async def _nft_apply_doh_block_rules(self) -> None:
        try:
            cfg = get_config()
            block_doh = bool(getattr(cfg.dns, "ZT_BLOCK_PUBLIC_DOH", True))
            block_doq = bool(getattr(cfg.dns, "ZT_BLOCK_PUBLIC_DOQ", True))
        except Exception:
            block_doh = True
            block_doq = True
        if not block_doh:
            await write_chains({FW_FORWARD_DOH: []})
            return
        from .doh_blocklist import DOH_IPV4_BLOCKLIST, DOH_IPV6_BLOCKLIST

        ipv6 = self._nft_ipv6_enabled()
        zones, ifaces = await self._resolve_doh_block_zones()
        rules = render_doh_block(
            ipv4_list=DOH_IPV4_BLOCKLIST,
            ipv6_list=DOH_IPV6_BLOCKLIST,
            per_zone_ifaces=ifaces,
            ipv6=ipv6,
            block_doq=block_doq,
        )
        await write_chains({FW_FORWARD_DOH: rules})
        n4 = len(DOH_IPV4_BLOCKLIST)
        n6 = len(DOH_IPV6_BLOCKLIST) if ipv6 else 0
        if ifaces:
            mode = "per_zone"
            protos = 4 if block_doq else 3
            per_zone = {
                z: {"ipv4": n4 * protos, "ipv6": n6 * protos} for z, _ in ifaces
            }
            v4, v6 = n4 * protos * len(ifaces), n6 * protos * len(ifaces)
        else:
            mode = "global"
            per_zone = {}
            protos = 4 if block_doq else 3
            v4, v6 = n4 * protos, n6 * protos
        _logger.info(
            "FW-HIGH-02: DoH/DoT/DoQ egress block enabled (nftables, mode=%s, "
            "IPv4=%d, IPv6=%d destinations x ports, doq=%s)",
            mode,
            v4,
            v6,
            block_doq,
        )
        try:
            await audit_logger.log_security_event(
                event_type="dns_doh_bypass_blocked",
                username="system",
                details={
                    "ipv4_rules_installed": v4,
                    "ipv6_rules_installed": v6,
                    "scope": mode,
                    "mode": mode,
                    "zones": zones,
                    "per_zone_rules": per_zone,
                    "backend": "nftables",
                },
                severity="medium",
            )
        except Exception as audit_err:
            _logger.debug(f"FW-HIGH-02 audit emit failed: {audit_err}")

    async def _nft_apply_unzoned_guard(self, gaps: list[tuple[str, str]]) -> None:
        vouched = await self._vouched_transitional_admins()
        await write_chains(
            {
                names.UNZONED_SRC: render_unzoned_chain(vouched),
                FW_INPUT_UNZONED: render_unzoned_dispatch(gaps, "br-lan"),
            }
        )

    async def _nft_exempt_unzoned_source(self, ip: str, mac: str) -> bool:
        rule = render_unzoned_exempt(ip, mac)
        if rule is None:
            return False
        live = await nft.list_chain(names.UNZONED_SRC)
        if not live:
            return False
        want = rule.rsplit("comment ", 1)[1].strip('"')
        if any(r.comment == want for r in live):
            return True
        await nft.apply(
            nft.NftScript().raw(
                f"insert rule {names.FAMILY} {names.TABLE} {names.UNZONED_SRC} {rule}"
            )
        )
        return True

    async def _nft_unexempt_unzoned_source(self, ip: str) -> int:
        try:
            prefix = unzoned_exempt_tag(expr.ipv4(ip)) + ":"
        except ValueError:
            return 0
        s = nft.NftScript()
        removed = 0
        for r in await nft.list_chain(names.UNZONED_SRC):
            if r.comment.startswith(prefix):
                s.delete_rule(names.UNZONED_SRC, r.handle)
                removed += 1
        if removed:
            await nft.apply(s)
        return removed

    async def _nft_apply_zone_rules(self) -> None:
        rules: list[str] = []
        if not self._is_flat_mode():
            wan = get_config().network.WAN_INTERFACE
            for zone_name, zone_config in self.zones.items():
                iface = self._validate_interface(zone_config.interface)
                if not iface or not getattr(zone_config, "internet_access", True):
                    continue
                if _internet_policy_active():
                    continue
                try:
                    rules.append(
                        _v4(
                            f"iifname {expr.ifname(iface)} oifname {expr.ifname(wan)} "
                            f"counter accept {expr.comment(f'gadnet:fw:zone:{zone_name}')}"
                        )
                    )
                except ValueError as e:
                    _logger.error(f"zone {zone_name}: {e}")
        await write_chains({FW_FORWARD_ZONE: rules})

    def _nft_interzone_rules(self) -> list[str]:
        rules: list[str] = []
        declared: set[tuple[str, str]] = set()

        def _fam(a: Any, b: Any) -> str:
            both = getattr(a, "ipv6_enabled", False) and getattr(
                b, "ipv6_enabled", False
            )
            return "" if both else "meta nfproto ipv4 "

        for zone_name, zone_config in self.zones.items():
            for target_zone, allowed in zone_config.inter_zone_access.items():
                target = self.zones.get(target_zone)
                if target is None:
                    continue
                src = self._validate_interface(zone_config.interface)
                dst = self._validate_interface(target.interface)
                if not src or not dst:
                    _logger.error(
                        f"Invalid interface in inter-zone rule: {zone_name} -> {target_zone}"
                    )
                    continue
                verdict = "accept" if allowed else "drop"
                rules.append(
                    f"{_fam(zone_config, target)}iifname {expr.ifname(src)} "
                    f"oifname {expr.ifname(dst)} counter {verdict} "
                    f"{expr.comment('gadnet:fw:interzone')}"
                )
                declared.add((src, dst))
        for src_name, src_cfg in self.zones.items():
            for dst_name, dst_cfg in self.zones.items():
                if src_name == dst_name:
                    continue
                src = self._validate_interface(src_cfg.interface)
                dst = self._validate_interface(dst_cfg.interface)
                if not src or not dst or (src, dst) in declared:
                    continue
                rules.append(
                    f"{_fam(src_cfg, dst_cfg)}iifname {expr.ifname(src)} "
                    f"oifname {expr.ifname(dst)} counter drop "
                    f"{expr.comment('gadnet:fw:interzone-implicit-drop')}"
                )
        return rules

    def _nft_flat_rules(self) -> list[str]:
        rules: list[str] = []
        for src_name, src_cfg in self.zones.items():
            s_start = getattr(src_cfg, "flat_mode_ip_start", None)
            s_end = getattr(src_cfg, "flat_mode_ip_end", None)
            if not s_start or not s_end:
                continue
            for dst_name, allowed in src_cfg.inter_zone_access.items():
                if allowed or src_name == dst_name:
                    continue
                dst_cfg = self.zones.get(dst_name)
                d_start = getattr(dst_cfg, "flat_mode_ip_start", None)
                d_end = getattr(dst_cfg, "flat_mode_ip_end", None)
                if dst_cfg is None or not d_start or not d_end:
                    continue
                try:
                    rules.append(
                        f"ip saddr {expr.ip_range(s_start, s_end)} "
                        f"ip daddr {expr.ip_range(d_start, d_end)} counter drop "
                        f"{expr.comment('gadnet:fw:flat-implicit-drop')}"
                    )
                except ValueError as e:
                    _logger.error(f"F-03 flat-mode drop {src_name} -> {dst_name}: {e}")
        if self._nft_ipv6_enabled():
            rules.append(
                _v6(
                    'iifname "br-lan" oifname "br-lan" counter drop '
                    + expr.comment("gadnet:fw:flat-implicit-drop-v6")
                )
            )
        return rules

    async def _nft_apply_inter_zone_rules(self) -> None:
        if self._is_flat_mode():
            await self._apply_flat_mode_implicit_drops()
            return
        await write_chains(
            {FW_POST_INTERZONE: self._nft_interzone_rules(), FW_POST_FLAT: []}
        )

    async def _nft_apply_flat_mode_implicit_drops(self) -> None:
        rules = self._nft_flat_rules()
        await write_chains({FW_POST_FLAT: rules, FW_POST_INTERZONE: []})
        if any("flat-implicit-drop-v6" in r for r in rules):
            _logger.warning(
                "FW-IPV6-01: flat mode + IPV6_ENABLED - fail-CLOSED inter-device "
                "IPv6 FORWARD DROP installed on br-lan (nftables)."
            )
            try:
                await audit_logger.log_event(
                    event_type="firewall_flat_mode_ipv6_failclosed",
                    severity="medium",
                    details={"mode": "flat", "bridge": "br-lan", "backend": "nftables"},
                )
            except Exception:  # pragma: no cover
                pass

    async def _nft_add_ddos_protection(self) -> bool:
        try:
            await write_chains(render_ddos())
            _logger.info("DDoS protection rules added (nftables)")
            return True
        except Exception as e:
            _logger.error(f"Failed to add DDoS protection (nftables): {e}")
            return False

    async def _nft_get_statistics(self) -> dict[str, Any]:
        stats: dict[str, Any] = {
            "rules": {"total": 0, "by_chain": {}, "by_action": {}},
            "packets": {"accepted": 0, "dropped": 0, "rejected": 0},
            "connections": {"active": 0, "established": 0, "new": 0},
            "backend": "nftables",
        }
        try:
            rules = await nft.table_rules()
        except Exception as e:
            _logger.error(f"Failed to get statistics (nftables): {e}")
            return {}
        for r in rules:
            stats["rules"]["total"] += 1
            stats["rules"]["by_chain"][r.chain] = (
                stats["rules"]["by_chain"].get(r.chain, 0) + 1
            )
            verdict = r.verdict.split(" ", 1)[0] or "none"
            stats["rules"]["by_action"][verdict] = (
                stats["rules"]["by_action"].get(verdict, 0) + 1
            )
            key = {"accept": "accepted", "drop": "dropped", "reject": "rejected"}.get(
                verdict
            )
            if key:
                stats["packets"][key] += r.packets
        try:
            with open("/proc/sys/net/netfilter/nf_conntrack_count") as f:
                stats["connections"]["active"] = int(f.read().strip())
        except (OSError, ValueError):
            pass
        return stats

    async def _nft_restore_rules(self, filepath: str) -> bool:
        import os

        if not os.path.exists(filepath):
            _logger.warning(f"Rules file not found: {filepath}")
            return False
        with open(filepath, encoding="utf-8") as f:
            content = f.read()
        if content.lstrip().startswith("*") or "\nCOMMIT" in content:
            _logger.error(
                f"{filepath} is an iptables-restore file; FIREWALL_BACKEND=nftables "
                "cannot load it"
            )
            return False
        try:
            await nft.apply(content)
        except nft.NftError as e:
            _logger.error(f"Failed to restore rules: {e}")
            return False
        _logger.info("Rules restored successfully (nftables)")
        return True


async def nft_rules_for_record_ids(
    rule_ids: Iterable[str],
) -> dict[str, list[nft.NftRule]]:
    wanted = {rid: rule_tag(rid) for rid in rule_ids}
    out: dict[str, list[nft.NftRule]] = {rid: [] for rid in wanted}
    for chain in (FW_INPUT_RULES, FW_FORWARD_RULES, FW_FORWARD_DROP_RULES):
        for live in await nft.list_chain(chain):
            for rid, tag in wanted.items():
                if _tag_matches(live.comment, tag):
                    out[rid].append(live)
    return out


__all__ = [
    "DISPATCH",
    "DNS_FRONT_COMMENT",
    "FORCE_DNS_COMMENT",
    "FORCE_DNS_V6_COMMENT",
    "FirewallNftMixin",
    "INIT_FLUSHED",
    "OWNED_CHAINS",
    "SUB_CHAINS",
    "batch",
    "delete_rule",
    "in_batch",
    "nft_rules_for_record_ids",
    "render_ddos",
    "render_dns_dnat",
    "render_dns_front_accept",
    "render_doh_block",
    "render_rule",
    "render_unzoned_chain",
    "rule_tag",
    "uplink_devices",
    "upsert_rule",
    "write_chains",
]
