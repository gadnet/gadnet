from __future__ import annotations

import re
from typing import TYPE_CHECKING

from ...core.config import get_config
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ..dns_filter.dnsmasq_ipset_generator import (
    OS_ALLOW_IPSET_V4,
    OS_ALLOW_IPSET_V6,
    PUSH_IPSET_V4,
    PUSH_IPSET_V6,
    nft_declare_set,
)
from ..firewall_models import NETMAP_BROWSER_MARK
from ..netfilter import nft
from ..netfilter.expr import anon_set, comment, ports
from ..netfilter.expr import mac as nft_mac
from .onboarding import BROWSER_ONLY_MAC_SET

if TYPE_CHECKING:
    from ..zones.services.firewall_service import FirewallService

_logger = get_module_logger(__name__)

BROWSER_ONLY_CHAIN = "GADNET_BROWSER_ONLY"
_ONBOARDING_CHAIN = "GADNET_BROWSER_ONBOARD"
_NETMAP_BROWSER_CLEAR = hex(0xFFFFFFFF ^ int(NETMAP_BROWSER_MARK, 16))

_PUSH_BASE_PORTS = ("443", "5223")


_MAC_RE = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")


def flagged_macs(devices: list) -> list[str]:
    macs: list[str] = []
    for d in devices:
        if not getattr(d, "browser_only", False):
            continue
        mac = getattr(d, "device_mac", None)
        if not mac:
            _logger.warning(
                "browser-only: assignment %s has no MAC (certificate-based); "
                "the chain cannot key it and it is not enforced",
                getattr(d, "assignment_id", "?"),
            )
            continue
        mac = str(mac).lower()
        if not _MAC_RE.fullmatch(mac):
            _logger.warning(
                "browser-only: assignment %s has a malformed MAC %r; skipped",
                getattr(d, "assignment_id", "?"),
                mac[:32],
            )
            continue
        if mac not in macs:
            macs.append(mac)
    return macs


def _valid_ports(values: list[str]) -> list[str]:
    out: list[str] = []
    for v in values:
        if not v:
            continue
        try:
            ports([v])
        except ValueError:
            _logger.warning(f"browser-only: skipped malformed port {str(v)[:32]!r}")
            continue
        out.append(v)
    return out


def _emit_browser_only_nft(
    *,
    macs: list[str],
    os_allow_ports: list[str],
    fcm_ports: list[str],
) -> list[str]:
    good: list[str] = []
    for m in macs:
        try:
            good.append(nft_mac(m))
        except ValueError:
            _logger.warning(f"browser-only: skipped malformed MAC {str(m)[:32]!r}")
    if not good:
        return []
    src = f"ether saddr {anon_set(good)}"
    tag = comment("gadnet:browser_only")
    rules = [
        f"meta mark & {NETMAP_BROWSER_MARK} != 0 counter meta mark set meta mark & {_NETMAP_BROWSER_CLEAR} return {tag}"
    ]
    os_ports = _valid_ports(os_allow_ports)
    if os_ports:
        spec = ports(os_ports)
        for fam, os_set in (("ip", OS_ALLOW_IPSET_V4), ("ip6", OS_ALLOW_IPSET_V6)):
            rules.append(
                f"{src} {fam} daddr @{os_set} meta l4proto {{ tcp, udp }} "
                f"th dport {spec} counter accept {tag}"
            )
    push_spec = ports([*_PUSH_BASE_PORTS, *_valid_ports(fcm_ports)])
    for fam, push_set in (("ip", PUSH_IPSET_V4), ("ip6", PUSH_IPSET_V6)):
        rules.append(
            f"{src} {fam} daddr @{push_set} tcp dport {push_spec} counter accept {tag}"
        )
    rules.append(f"{src} counter drop {tag}")
    return rules


async def _apply_browser_only_nft(
    *,
    enabled: bool,
    macs: list[str],
    os_allow_ports: list[str],
    fcm_ports: list[str],
) -> None:
    if not enabled:
        await nft.replace_chain(BROWSER_ONLY_CHAIN, [])
        return
    before = nft.NftScript()
    for name, v6 in (
        (OS_ALLOW_IPSET_V4, False),
        (OS_ALLOW_IPSET_V6, True),
        (PUSH_IPSET_V4, False),
        (PUSH_IPSET_V6, True),
    ):
        nft_declare_set(before, name, v6)
    await nft.replace_chain(
        BROWSER_ONLY_CHAIN,
        _emit_browser_only_nft(
            macs=macs, os_allow_ports=os_allow_ports, fcm_ports=fcm_ports
        ),
        before=before,
    )


async def block_browser_only_devices(
    *, firewall_service: FirewallService, macs: list[str]
) -> None:
    validated = list(dict.fromkeys(nft_mac(mac) for mac in macs))
    rules = [f"ether saddr {anon_set(validated)} counter drop"] if validated else []
    await nft.replace_chain(BROWSER_ONLY_CHAIN, rules)


async def apply_browser_onboarding(
    firewall_service: FirewallService, macs: list[str]
) -> None:
    script = nft.NftScript().add_set(BROWSER_ONLY_MAC_SET, "ether_addr")
    script.flush_set(BROWSER_ONLY_MAC_SET)
    script.add_elements(BROWSER_ONLY_MAC_SET, (nft_mac(mac) for mac in macs))
    await nft.apply(script)


async def apply_browser_only_rules(
    *,
    firewall_service: FirewallService,
    enabled: bool,
    macs: list[str],
) -> tuple[bool, str]:
    network = get_config().network
    os_allow_ports = network.browser_os_allow_ports_list
    fcm_ports = network.push_egress_fcm_ports_list
    try:
        await _apply_browser_only_nft(
            enabled=enabled,
            macs=macs,
            os_allow_ports=os_allow_ports,
            fcm_ports=fcm_ports,
        )
    except Exception as exc:  # noqa: BLE001
        return (False, f"browser-only firewall apply failed: {exc!r}")

    try:
        await audit_logger.log_event(
            event_type=(
                "browser_only:chain_applied"
                if enabled
                else "browser_only:chain_removed"
            ),
            severity="INFO",
            details={
                "enabled": enabled,
                "devices": len(macs),
                "os_allow_ports": os_allow_ports,
                "fcm_ports": fcm_ports,
            },
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"audit emit failed for browser-only chain: {exc}")

    return (True, f"enabled={enabled} devices={len(macs)} os_ports={os_allow_ports}")


__all__ = [
    "BROWSER_ONLY_CHAIN",
    "apply_browser_only_rules",
    "flagged_macs",
]
