from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from ...infrastructure.logging.logger_factory import get_module_logger
from ..netfilter import expr as E
from ..netfilter import nft
from .sets import set_names

if TYPE_CHECKING:
    from .models import InternetProfile
    from .planner import ActiveRule, Plan

_logger = get_module_logger(__name__)

DEVICE_CHAIN = "GADNET_INET_DEV"
DEVICE_LOG_PREFIX = "INET_DENY_DEV:"
_LOG_LIMIT = "limit rate 10/minute burst 20 packets"


def zone_chain_name(zone_id: str) -> str:
    name = zone_id.upper().replace("-", "_")
    if re.fullmatch(r"[A-Z0-9_]{1,14}", name):
        return f"GADNET_INET_Z_{name}"
    digest = hashlib.sha256(zone_id.encode()).hexdigest()[:8]
    return f"GADNET_INET_Z_H{digest.upper()}"


def zone_log_prefix(zone_id: str) -> str:
    return f"INET_DENY_{zone_id}:"[:29]


def _profiles(plan: Plan, rule: ActiveRule) -> list[InternetProfile]:
    return [plan.profiles[p] for p in rule.profiles if p in plan.profiles]


def _nft_verdicts(
    plan: Plan, rule: ActiveRule, match: str, prefix: str, tag: str
) -> list[str]:
    m = f"{match} " if match else ""
    comment = E.comment(tag)
    if rule.mode == "allow_all":
        return [f"{m}counter accept {comment}"]
    rules: list[str] = []
    if rule.mode == "allowlist":
        for profile in _profiles(plan, rule):
            ports = (
                f" meta l4proto {{ tcp, udp }} th dport {E.ports(profile.ports)}"
                if profile.ports
                else ""
            )
            v4, _v6 = set_names(profile.profile_id)
            rules.append(f"{m}ip daddr @{E.ident(v4)}{ports} counter accept {comment}")
            nets = []
            for value in profile.cidrs:
                try:
                    nets.append(E.cidr(value) if "/" in value else E.ipv4(value))
                except ValueError:
                    _logger.warning(
                        f"internet profile {profile.name}: {value!r} skipped"
                    )
            if nets:
                rules.append(
                    f"{m}ip daddr {E.anon_set(nets)}{ports} counter accept {comment}"
                )
    rules.append(f"{m}{_LOG_LIMIT} counter {E.log_prefix(prefix)} level warn")
    rules.append(f"{m}meta l4proto tcp counter reject with tcp reset {comment}")
    rules.append(f"{m}counter reject with icmpx type admin-prohibited {comment}")
    return rules


def nft_device_rules(plan: Plan) -> list[str]:
    rules: list[str] = []
    for mac, rule in sorted(plan.devices.items()):
        rules.extend(
            _nft_verdicts(
                plan,
                rule,
                f"ether saddr {E.mac(mac)}",
                DEVICE_LOG_PREFIX,
                f"gadnet:inet:dev:{rule.rule_id}",
            )
        )
    return rules


def nft_zone_rules(plan: Plan, zone_id: str) -> list[str]:
    rules = [f"counter jump {DEVICE_CHAIN}"]
    rule = plan.zones.get(zone_id)
    if rule is not None:
        rules.extend(
            _nft_verdicts(
                plan,
                rule,
                "",
                zone_log_prefix(zone_id),
                f"gadnet:inet:zone:{rule.rule_id}",
            )
        )
    return rules


def nft_declare(script: nft.NftScript, zone_id: str) -> None:
    script.add_chain(DEVICE_CHAIN)
    script.add_chain(zone_chain_name(zone_id))


def nft_jump_rule(zone_id: str) -> str:
    return f"counter jump {zone_chain_name(zone_id)}"


async def nft_apply(
    plan: Plan, zone_ids: list[str], stale_zone_ids: Iterable[str] = ()
) -> None:
    from ..dns_filter.dnsmasq_ipset_generator import nft_declare_set

    script = nft.NftScript()
    for pid in sorted(plan.profiles):
        v4, v6 = set_names(pid)
        nft_declare_set(script, v4, False)
        nft_declare_set(script, v6, True)
    chains = {DEVICE_CHAIN: nft_device_rules(plan)}
    for zone_id in zone_ids:
        chains[zone_chain_name(zone_id)] = nft_zone_rules(plan, zone_id)
    live = set(chains)
    stale = [
        c
        for c in dict.fromkeys(zone_chain_name(z) for z in stale_zone_ids)
        if c not in live
    ]
    for chain in stale:
        chains[chain] = []
    for chain, rules in chains.items():
        script.add_chain(chain)
        script.flush_chain(chain)
        for rule in rules:
            script.add_rule(chain, rule)
    await nft.apply(script)
    for chain in stale:
        try:
            await nft.apply(nft.NftScript().destroy_chain(chain))
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"internet access: {chain} kept empty: {exc}")


async def apply(
    plan: Plan,
    zone_ids: list[str],
    firewall_svc: Any,
    stale_zone_ids: Iterable[str] = (),
) -> None:
    await nft_apply(plan, zone_ids, stale_zone_ids)


__all__ = [
    "DEVICE_CHAIN",
    "DEVICE_LOG_PREFIX",
    "apply",
    "nft_declare",
    "nft_device_rules",
    "nft_jump_rule",
    "nft_zone_rules",
    "zone_chain_name",
    "zone_log_prefix",
]
