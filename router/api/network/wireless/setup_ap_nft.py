from __future__ import annotations

from collections.abc import Iterable, Mapping

from ...infrastructure.logging.logger_factory import get_module_logger
from ..netfilter import names, nft
from ..netfilter.expr import cidr, comment, ifname, ipv4, port, port_spec

logger = get_module_logger(__name__)

PART_LAN = "lan"
PART_IFACE = "iface"
PART_LAN_PERMIT = "lanpermit"
PART_POSTREG = "postreg"
PART_ROUTED = "routed"
PARTS: tuple[str, ...] = (
    PART_LAN,
    PART_LAN_PERMIT,
    PART_IFACE,
    PART_POSTREG,
    PART_ROUTED,
)

HOOK_INPUT = "input"
HOOK_FORWARD = "forward"
HOOK_PREROUTING = "prerouting"
HOOK_POSTROUTING = "postrouting"
HOOK_FORWARD_LATE = "forward_late"

_DISPATCH: dict[str, tuple[str, tuple[str, ...]]] = {
    HOOK_INPUT: (names.SETUP_AP_INPUT, (PART_LAN, PART_IFACE)),
    HOOK_FORWARD: (
        names.SETUP_AP_FORWARD,
        (PART_POSTREG, PART_LAN, PART_IFACE, PART_ROUTED),
    ),
    HOOK_PREROUTING: (names.SETUP_AP_PREROUTING, (PART_LAN, PART_IFACE)),
    HOOK_POSTROUTING: (names.SETUP_AP_POSTROUTING, (PART_POSTREG,)),
    HOOK_FORWARD_LATE: (names.SETUP_AP_FORWARD_LATE, (PART_LAN_PERMIT,)),
}

_HOOK_ABBR = {
    HOOK_INPUT: "IN",
    HOOK_FORWARD: "FWD",
    HOOK_PREROUTING: "PRE",
    HOOK_POSTROUTING: "POST",
    HOOK_FORWARD_LATE: "LATE",
}

TAG = "gadnet:setup_ap:"

_FWD_REJECTS: tuple[tuple[str, str], ...] = (
    ("tcp", "443"),
    ("tcp", "853"),
    ("udp", "443"),
    ("udp", "853"),
)


def sub_chain(hook: str, part: str) -> str:
    return f"GADNET_SETUP_AP_{_HOOK_ABBR[hook]}_{part.upper()}"


def part_hooks(part: str) -> tuple[str, ...]:
    return tuple(h for h, (_c, parts) in _DISPATCH.items() if part in parts)


def all_sub_chains() -> tuple[str, ...]:
    return tuple(sub_chain(h, p) for h, (_c, parts) in _DISPATCH.items() for p in parts)


def _tag(name: str) -> str:
    return comment(f"{TAG}{name}")


def lan_rules(
    lan_iface: str,
    router_ip: str,
    input_ports: Iterable[tuple[str, str]],
) -> dict[str, list[str]]:
    lan = ifname(lan_iface)
    rip = ipv4(router_ip)
    pin = f"@{names.SETUP_PIN_SET}"

    inp: list[str] = [
        f"iifname {lan} tcp dport 853 counter reject with tcp reset "
        f"{_tag('lan_reject_853')}",
    ]
    for p, proto in input_ports:
        if proto not in ("tcp", "udp"):
            raise ValueError(f"invalid protocol {proto!r}")
        spec = port_spec(p)
        family = "meta nfproto ipv4 " if p == "67:68" else ""
        inp.append(
            f"iifname {lan} {family}{proto} dport {spec} counter accept "
            f"{_tag('lan_' + p)}"
        )
    inp.append(
        f"iifname {lan} meta nfproto ipv6 udp dport 546-547 counter accept "
        f"{_tag('lan_dhcpv6')}"
    )

    pre: list[str] = [
        f"iifname {lan} ip daddr != {rip} ip saddr != {pin} tcp dport 80 counter "
        f"dnat ip to {rip}:80 {_tag('lan_http_dnat')}",
        f"iifname {lan} meta nfproto ipv4 tcp dport 53 counter "
        f"dnat ip to {rip}:53 {_tag('lan_dns_dnat_tcp')}",
        f"iifname {lan} meta nfproto ipv4 udp dport 53 counter "
        f"dnat ip to {rip}:53 {_tag('lan_dns_dnat_udp')}",
        f"iifname {lan} ip daddr {rip} tcp dport 443 counter "
        f"redirect to :8443 {_tag('lan_redirect_443')}",
    ]

    fwd: list[str] = [
        f"ip daddr {rip} counter accept {_tag('lan_gw_accept')}",
        f"ip saddr {rip} counter accept {_tag('lan_gw_accept')}",
    ]
    for proto, p in _FWD_REJECTS:
        tag = _tag(f"lan_fwd_reject_{p}")
        exempt = f"ip saddr != {pin} " if p == "443" else ""
        v4_reject = "tcp reset" if proto == "tcp" else "icmp type port-unreachable"
        v6_reject = "tcp reset" if proto == "tcp" else "icmpv6 type port-unreachable"
        fwd.append(
            f"iifname {lan} ip daddr != {rip} {exempt}{proto} dport {p} counter "
            f"reject with {v4_reject} {tag}"
        )
        fwd.append(
            f"iifname {lan} meta nfproto ipv6 {proto} dport {p} counter "
            f"reject with {v6_reject} {tag}"
        )
    return {HOOK_INPUT: inp, HOOK_FORWARD: fwd, HOOK_PREROUTING: pre}


def lan_permit_rules(lan_iface: str) -> dict[str, list[str]]:
    lan = ifname(lan_iface)
    return {
        HOOK_FORWARD_LATE: [
            f"iifname {lan} meta nfproto ipv4 counter accept "
            f"{_tag('lan_permissive')}"
        ]
    }


def iface_rules(
    setup_iface: str, setup_ip: str, cert_probe_port: int | str
) -> dict[str, list[str]]:
    wl = ifname(setup_iface)
    sip = ipv4(setup_ip)
    probe = port(cert_probe_port)

    inp = [
        f"iifname {wl} tcp dport 80 counter accept {_tag('http')}",
        f"iifname {wl} tcp dport 443 counter reject with tcp reset "
        f"{_tag('reject_443')}",
        f"iifname {wl} tcp dport 853 counter reject with tcp reset "
        f"{_tag('reject_853')}",
        f"iifname {wl} tcp dport 8443 counter accept {_tag('https')}",
        f"iifname {wl} tcp dport {probe} counter accept {_tag('cert_probe')}",
    ]
    pre = [
        f"iifname {wl} meta nfproto ipv4 {proto} dport 53 counter "
        f"dnat ip to {sip}:53 {_tag('dns_dnat_' + proto)}"
        for proto in ("udp", "tcp")
    ]
    fwd = [
        f"iifname {wl} meta nfproto ipv6 udp dport 53 counter "
        f"reject with icmpv6 type port-unreachable {_tag('v6_dns_reject_udp')}",
        f"iifname {wl} meta nfproto ipv6 tcp dport 53 counter "
        f"reject with tcp reset {_tag('v6_dns_reject_tcp')}",
    ]
    for proto, p in _FWD_REJECTS:
        verdict = "tcp reset" if proto == "tcp" else "icmpx type port-unreachable"
        fwd.append(
            f"iifname {wl} {proto} dport {p} counter reject with {verdict} "
            f"{_tag('fwd_reject_' + p)}"
        )
    return {HOOK_INPUT: inp, HOOK_FORWARD: fwd, HOOK_PREROUTING: pre}


def routed_rules(
    setup_iface: str, setup_network: str, lan_setup_iface: str | None
) -> dict[str, list[str]]:
    wl = ifname(setup_iface)
    net = cidr(setup_network)
    fwd = [
        f"meta nfproto ipv4 ct state established,related counter accept "
        f"{_tag('routed_established')}",
        f"iifname {wl} ip daddr {net} counter accept {_tag('routed_ap_in')}",
        f"oifname {wl} ip saddr {net} counter accept {_tag('routed_ap_out')}",
    ]
    if lan_setup_iface:
        lan = ifname(lan_setup_iface)
        fwd += [
            f"iifname {lan} ip daddr {net} counter accept {_tag('routed_lan_in')}",
            f"oifname {lan} ip saddr {net} counter accept {_tag('routed_lan_out')}",
        ]
    return {HOOK_FORWARD: fwd}


def postreg_rules(
    setup_network: str,
    setup_iface: str,
    wan_iface: str,
    *,
    with_forward: bool,
) -> dict[str, list[str]]:
    net = cidr(setup_network)
    wan = ifname(wan_iface)
    out: dict[str, list[str]] = {
        HOOK_POSTROUTING: [
            f"ip saddr {net} oifname {wan} counter masquerade "
            f"{_tag('post_reg_masq')}"
        ],
        HOOK_FORWARD: [],
    }
    if with_forward:
        out[HOOK_FORWARD].append(
            f"iifname {ifname(setup_iface)} oifname {wan} ip saddr {net} "
            f"counter accept {_tag('post_reg_fwd')}"
        )
    return out


def _part_script(part: str, rules: Mapping[str, list[str]]) -> nft.NftScript:
    if part not in PARTS:
        raise ValueError(f"unknown Setup AP part {part!r}")
    s = nft.NftScript()
    if part == PART_LAN and rules:
        type_, flags = names.STATIC_SETS[names.SETUP_PIN_SET]
        s.add_set(names.SETUP_PIN_SET, type_, flags=flags)
    for hook in part_hooks(part):
        owner, parts = _DISPATCH[hook]
        for p in parts:
            s.add_chain(sub_chain(hook, p))
        s.add_chain(owner)
        s.flush_chain(owner)
        for p in parts:
            s.add_rule(owner, f"jump {sub_chain(hook, p)}")
        target = sub_chain(hook, part)
        s.flush_chain(target)
        for rule in rules.get(hook, ()):
            s.add_rule(target, rule)
    return s


async def apply_parts(parts: Mapping[str, Mapping[str, list[str]]]) -> None:
    s = nft.NftScript()
    for part, rules in parts.items():
        for line in _part_script(part, rules).render().splitlines():
            s.raw(line)
    await nft.apply(s)


async def apply_part(part: str, rules: Mapping[str, list[str]]) -> None:
    await nft.apply(_part_script(part, rules))


async def clear_part(part: str) -> None:
    await apply_part(part, {})


async def clear_parts(parts: Iterable[str]) -> None:
    s = nft.NftScript()
    for part in dict.fromkeys(parts):
        for line in _part_script(part, {}).render().splitlines():
            s.raw(line)
    await nft.apply(s)


async def part_has_rules(part: str, hook: str = HOOK_INPUT) -> bool:
    return bool(await nft.list_chain(sub_chain(hook, part)))


SHELL_STAGE1_CHAINS: tuple[str, ...] = (
    names.BASE_RULES_INPUT,
    names.BASE_RULES_FORWARD_PRE,
    names.BASE_RULES_FORWARD,
    names.ZONES_INPUT,
    names.ZONES_FORWARD,
    names.ZONES_FORWARD_LATE,
    names.ZONES_PREROUTING,
)

FINALIZE_SHELL_TAGS: tuple[str, ...] = ("gadnet:first_boot:", "gadnet:setup_mode:")

STOP_SHELL_TAGS: tuple[str, ...] = (
    "gadnet:setup_mode:gw_accept",
    "gadnet:setup_mode:fwd_reject",
    "gadnet:setup_mode:dns_dnat",
    "gadnet:setup_mode:lan_permissive",
    "gadnet:first_boot:lan_permissive",
    "gadnet:first_boot:gw_accept",
    "gadnet:first_boot:conntrack",
    "gadnet:iptables_zones:deferred_permissive",
)


def _tag_matches(comment_text: str, tags: Iterable[str]) -> bool:
    for tag in tags:
        if tag.endswith(":"):
            if comment_text.startswith(tag):
                return True
        elif comment_text == tag:
            return True
    return False


async def _shell_stage1_script(tags: tuple[str, ...]) -> tuple[nft.NftScript, int]:
    s = nft.NftScript()
    n = 0
    for chain in SHELL_STAGE1_CHAINS:
        for rule in await nft.list_chain(chain):
            if rule.handle and _tag_matches(rule.comment, tags):
                s.delete_rule(chain, rule.handle)
                n += 1
    return s, n


async def delete_shell_stage1_rules(tags: tuple[str, ...]) -> int:
    for attempt in (1, 2):
        script, count = await _shell_stage1_script(tags)
        if not script:
            return 0
        try:
            await nft.apply(script)
            return count
        except nft.NftError as exc:
            if attempt == 2:
                raise
            logger.info(f"Shell Stage 1 rule delete raced a re-render, retrying: {exc}")
    return 0


async def setup_mode_rules_present() -> bool:
    for chain in (names.ZONES_FORWARD, names.ZONES_INPUT):
        for rule in await nft.list_chain(chain):
            if rule.comment.startswith("gadnet:setup_mode:"):
                return True
    return False


__all__ = [
    "PARTS",
    "PART_IFACE",
    "PART_LAN",
    "PART_POSTREG",
    "TAG",
    "all_sub_chains",
    "FINALIZE_SHELL_TAGS",
    "PART_LAN_PERMIT",
    "PART_ROUTED",
    "routed_rules",
    "SHELL_STAGE1_CHAINS",
    "STOP_SHELL_TAGS",
    "apply_part",
    "apply_parts",
    "delete_shell_stage1_rules",
    "lan_permit_rules",
    "clear_part",
    "clear_parts",
    "iface_rules",
    "lan_rules",
    "part_has_rules",
    "postreg_rules",
    "setup_mode_rules_present",
    "sub_chain",
]
