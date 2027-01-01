from ipaddress import IPv4Address
from unittest.mock import AsyncMock

import pytest

from api.network.dns_filter import conditional_destination as destination
from api.network.dns_filter import conditional_forwarding as forwarding
from api.network.netfilter import names, nft


@pytest.mark.parametrize("attached", [True, False])
async def test_nft_uses_only_tagged_drops_behind_live_forward_dispatch(
    monkeypatch, attached
):
    def rule(chain, expressions, comment=""):
        return {"rule": {"chain": chain, "expr": expressions, "comment": comment}}

    snapshot = [
        {"chain": {"name": names.BASE_FORWARD, "hook": "forward", "type": "filter"}},
        rule(
            names.COND_DISPATCH,
            [{"jump": {"target": "one"}}],
        ),
        rule(
            names.COND_DISPATCH,
            [{"jump": {"target": "two"}}],
        ),
        rule(
            names.COND_DISPATCH,
            [{"jump": {"target": "untagged"}}],
        ),
    ]
    if attached:
        snapshot.append(
            rule(names.BASE_FORWARD, [{"jump": {"target": names.COND_DISPATCH}}])
        )
    for chain, packets, comment in (
        ("one", 0, "gadnet:cond:one"),
        ("two", 7, "gadnet:rd:two"),
        ("two", 8, "gadnet:rd:two"),
        ("orphan", 99, "gadnet:cond:orphan"),
        ("untagged", 42, ""),
    ):
        snapshot.append(
            rule(
                chain,
                [{"counter": {"packets": packets}}, {"drop": None}],
                comment,
            )
        )
    monkeypatch.setattr(forwarding.backend, "recorded_backend", lambda: "nftables")
    read = AsyncMock(return_value={"nftables": snapshot})
    monkeypatch.setattr(forwarding.nft, "list_table", read)
    counters = await forwarding.observe_conditional_forwarding()
    assert counters == ({"one": 0, "two": 15} if attached else {})
    read.assert_awaited_once_with(terse=True)


async def test_conditional_pair_reads_live_address_sets_and_device_ports(monkeypatch):
    addr_chain, port_chain = "GADNET_COND_BLOCK_a", "GADNET_RD_BLOCK_b"

    def rule(chain, *expressions, comment=""):
        return {"rule": {"chain": chain, "expr": list(expressions), "comment": comment}}

    def jump(chain):
        return {"jump": {"target": chain}}

    def match(protocol, field, value, op="=="):
        return {
            "match": {
                "left": {"payload": {"protocol": protocol, "field": field}},
                "op": op,
                "right": value,
            }
        }

    nft_table = {
        "nftables": [
            {
                "chain": {
                    "name": names.BASE_FORWARD,
                    "hook": "forward",
                    "type": "filter",
                }
            },
            rule(names.BASE_FORWARD, jump(names.COND_DISPATCH)),
            rule(names.COND_DISPATCH, jump(addr_chain)),
            rule(names.COND_DISPATCH, jump(port_chain)),
            rule(
                addr_chain,
                match("ip", "saddr", {"prefix": {"addr": "192.0.2.0", "len": 24}}),
                match("ip", "daddr", "@targets", "in"),
                {"counter": {"packets": 7}},
                {"drop": None},
                comment=f"gadnet:cond:{addr_chain}",
            ),
            rule(
                port_chain,
                match("ip", "saddr", "192.0.2.5"),
                match("tcp", "dport", {"set": [80, {"range": [440, 445]}]}),
                {"counter": {"packets": 5}},
                {"drop": None},
                comment=f"gadnet:rd:{port_chain}",
            ),
            rule(
                "orphan",
                match("ip", "saddr", "192.0.2.5"),
                match("udp", "dport", 443),
                {"counter": {"packets": 10}},
                {"drop": None},
                comment="gadnet:rd:orphan",
            ),
        ]
    }
    target_set = AsyncMock(
        return_value=nft.NftSetInfo(
            "targets", "ipv4_addr", [{"range": ["198.51.100.8", "198.51.100.9"]}]
        )
    )
    monkeypatch.setattr(destination.backend, "recorded_backend", lambda: "nftables")
    monkeypatch.setattr(
        destination.nft, "list_table", AsyncMock(return_value=nft_table)
    )
    monkeypatch.setattr(destination.nft, "list_set", target_set)

    source = IPv4Address("192.0.2.5")
    target = IPv4Address("198.51.100.9")
    assert await destination.observe_destination_drops(
        source, target, 443
    ) == destination.DestinationDrops(True, ("tcp",))
    assert await destination.observe_destination_drops(
        source, IPv4Address("198.51.100.7"), 444
    ) == destination.DestinationDrops(False, ("tcp",))
    assert await destination.observe_destination_drops(
        IPv4Address("192.0.2.6"), target, 443
    ) == destination.DestinationDrops(True, ())
    assert await destination.observe_destination_drops(
        IPv4Address("192.0.3.5"), target, 443
    ) == destination.DestinationDrops(False, ())
    target_set.return_value = None
    assert await destination.observe_destination_drops(source, target, 443) is None
