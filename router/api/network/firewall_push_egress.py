from __future__ import annotations

from typing import TYPE_CHECKING

from ..infrastructure.logging.audit_logger import audit_logger
from ..infrastructure.logging.logger_factory import get_module_logger
from .dns_filter.dnsmasq_ipset_generator import (
    PUSH_IPSET_V4,
    PUSH_IPSET_V6,
    nft_declare_set,
)
from .netfilter import nft
from .netfilter.expr import comment, filter_valid_ports, ifname, ports

if TYPE_CHECKING:
    from .zones.services.firewall_service import FirewallService

_logger = get_module_logger(__name__)

PUSH_EGRESS_CHAIN = "PUSH_EGRESS"


def _emit_push_egress_nft(*, wan_interface: str, fcm_ports: list[str]) -> list[str]:
    oif = ifname(wan_interface)
    port_set = ports(
        ["443", *filter_valid_ports(fcm_ports, logger=_logger, context="push egress")]
    )
    return [
        f"oifname {oif} {fam} daddr @{push_set} tcp dport {port_set} counter accept "
        f"{comment('gadnet:push_egress')}"
        for fam, push_set in (("ip", PUSH_IPSET_V4), ("ip6", PUSH_IPSET_V6))
    ]


async def _apply_push_egress_nft(
    *, wan_interface: str, enabled: bool, fcm_ports: list[str]
) -> None:
    if not enabled:
        await nft.replace_chain(PUSH_EGRESS_CHAIN, [])
        return
    before = nft.NftScript()
    nft_declare_set(before, PUSH_IPSET_V4, False)
    nft_declare_set(before, PUSH_IPSET_V6, True)
    await nft.replace_chain(
        PUSH_EGRESS_CHAIN,
        _emit_push_egress_nft(wan_interface=wan_interface, fcm_ports=fcm_ports),
        before=before,
    )


async def apply_push_egress_rules(
    *,
    firewall_service: FirewallService,
    enabled: bool,
    fcm_ports: list[str],
) -> tuple[bool, str]:
    try:
        await _apply_push_egress_nft(
            wan_interface=firewall_service.wan_interface,
            enabled=enabled,
            fcm_ports=fcm_ports,
        )
    except Exception as exc:  # noqa: BLE001
        return (False, f"push egress firewall apply failed: {exc!r}")

    try:
        await audit_logger.log_event(
            event_type=(
                "webpush_egress_applied" if enabled else "webpush_egress_removed"
            ),
            severity="INFO",
            details={
                "enabled": enabled,
                "wan_interface": firewall_service.wan_interface,
                "fcm_ports": fcm_ports,
            },
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"audit emit failed for webpush egress: {exc}")

    return (
        True,
        f"enabled={enabled} wan={firewall_service.wan_interface} fcm_ports={fcm_ports}",
    )


__all__ = ["PUSH_EGRESS_CHAIN", "apply_push_egress_rules"]
