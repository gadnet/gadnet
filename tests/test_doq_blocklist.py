from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from tests.nft_rules import chain, verdict

from api.network.firewall import FirewallManager
from api.network.firewall_nft import FW_FORWARD_DOH
from api.network.netfilter import nft

RESOLVER = "1.1.1.1"
RESOLVER_V6 = "2606:4700:4700::1111"
ALL = {("tcp", "443"), ("udp", "443"), ("tcp", "853"), ("udp", "853")}


async def _rules(*, doh=True, doq=True, zones=([], [])) -> list[str]:
    cfg = SimpleNamespace(
        dns=SimpleNamespace(ZT_BLOCK_PUBLIC_DOH=doh, ZT_BLOCK_PUBLIC_DOQ=doq),
        network=SimpleNamespace(IPV6_ENABLED=True),
    )
    manager = FirewallManager()
    with (
        patch("api.network.firewall_nft.get_config", return_value=cfg),
        patch.object(
            manager, "_resolve_doh_block_zones", AsyncMock(return_value=zones)
        ),
        patch("api.network.firewall_nft.audit_logger.log_security_event", AsyncMock()),
        nft.capture() as rec,
    ):
        await manager._apply_doh_block_rules(wan_iface_for_dns="eth0")
    return chain(rec, FW_FORWARD_DOH)


def _blocked(rules, daddr=RESOLVER, iif="br-lan") -> set[tuple[str, str]]:
    saddr = "2001:db8::5" if ":" in daddr else "192.168.1.5"
    return {
        (proto, port)
        for proto, port in ALL
        if verdict(rules, iif=iif, saddr=saddr, daddr=daddr, proto=proto, dport=port)
        == "reject"
    }


@pytest.mark.asyncio
async def test_block_doh_false_empties_the_chain():
    assert _blocked(await _rules(doh=False)) == set()


@pytest.mark.asyncio
@pytest.mark.parametrize("resolver", [RESOLVER, RESOLVER_V6])
async def test_global_mode_blocks_every_protocol_from_every_bridge(resolver):
    rules = await _rules()
    assert _blocked(rules, resolver) == ALL
    assert _blocked(rules, resolver, iif="br-guest") == ALL
    assert all("reject with tcp reset" in r for r in rules if "tcp dport" in r)


@pytest.mark.asyncio
async def test_other_addresses_and_ports_pass():
    rules = await _rules()
    assert _blocked(rules, "93.184.216.34") == set()
    assert (
        verdict(rules, saddr="192.168.1.5", daddr=RESOLVER, proto="tcp", dport="80")
        is None
    )


@pytest.mark.asyncio
async def test_block_doq_false_drops_only_udp_853():
    assert _blocked(await _rules(doq=False)) == ALL - {("udp", "853")}


@pytest.mark.asyncio
async def test_per_zone_mode_scopes_every_protocol_to_the_bridge():
    rules = await _rules(zones=(["guest"], [("guest", "br-guest")]))
    assert _blocked(rules, iif="br-guest") == ALL
    assert _blocked(rules, iif="br-lan") == set()
