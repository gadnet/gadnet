from __future__ import annotations

import pytest

from api.core import config as cfg
from api.network.netfilter import backend, expr, names, nft


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("nftables", "nftables"),
        ("NFT", "nftables"),
        ("iptables", "nftables"),
        ("", "nftables"),
        ("x", "nftables"),
    ],
)
def test_backend_reads_system_conf(monkeypatch, raw, expected) -> None:
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", raw)
    assert backend.firewall_backend() == expected


def test_expr_rejects_injection() -> None:
    with pytest.raises(ValueError):
        expr.mac("aa:bb:cc:dd:ee:ff; flush ruleset")
    with pytest.raises(ValueError):
        expr.ifname('br-lan" accept')
    with pytest.raises(ValueError):
        expr.ident("X Y")
    with pytest.raises(ValueError):
        expr.addr("10.0.0.1 accept")
    assert ";" not in expr.comment("a; b")
    assert '"' not in expr.comment('x"y')[9:-1]


def test_expr_ports_and_ranges() -> None:
    assert expr.ports(["443"]) == "443"
    assert expr.ports(["80,443", "443", "1000:2000"]) == "{ 80, 443, 1000-2000 }"
    assert expr.ip_range("192.168.1.10", "192.168.1.50") == "192.168.1.10-192.168.1.50"
    with pytest.raises(ValueError):
        expr.ip_range("192.168.1.50", "192.168.1.10")
    assert expr.rate("10/sec") == "10/second"
    assert expr.addr_family("fd00::/64") == "ip6"


def test_script_refuses_base_chains_and_foreign_tables() -> None:
    s = nft.NftScript()
    with pytest.raises(ValueError):
        s.flush_chain(names.BASE_FORWARD)
    with pytest.raises(ValueError):
        s.add_rule("X", "accept", family="ip", table="filter")
    with pytest.raises(ValueError):
        s.add_rule("X", "accept; flush ruleset")


@pytest.mark.asyncio
async def test_replace_chain_is_one_transaction() -> None:
    with nft.capture() as rec:
        await nft.replace_chain("PUSH_EGRESS", ["counter accept", "counter drop"])
    assert len(rec.scripts) == 1
    assert rec.scripts[0].splitlines() == [
        "add chain inet gadnet PUSH_EGRESS",
        "flush chain inet gadnet PUSH_EGRESS",
        "add rule inet gadnet PUSH_EGRESS counter accept",
        "add rule inet gadnet PUSH_EGRESS counter drop",
    ]


@pytest.mark.asyncio
async def test_list_chain_parses_handles_comments_counters() -> None:
    doc = {
        "nftables": [
            {"metainfo": {}},
            {
                "rule": {
                    "family": "inet",
                    "table": "gadnet",
                    "chain": "PUSH_EGRESS",
                    "handle": 7,
                    "comment": "gadnet:x",
                    "expr": [
                        {"match": {}},
                        {"counter": {"packets": 3, "bytes": 180}},
                        {"accept": None},
                    ],
                }
            },
        ]
    }
    with nft.capture({"chain inet gadnet PUSH_EGRESS": doc}) as rec:
        rules = await nft.list_chain("PUSH_EGRESS")
    assert rec.lists == [["chain", "inet", "gadnet", "PUSH_EGRESS"]]
    assert len(rules) == 1
    r = rules[0]
    assert (r.handle, r.comment, r.packets, r.bytes, r.verdict) == (
        7,
        "gadnet:x",
        3,
        180,
        "accept",
    )


def test_element_values_flatten() -> None:
    info = nft.NftSetInfo(
        name="S",
        type="ipv4_addr",
        elements=[
            "1.2.3.4",
            {"prefix": {"addr": "10.0.0.0", "len": 8}},
            {"range": ["1.1.1.1", "1.1.1.9"]},
            {"elem": {"val": "5.6.7.8", "timeout": 60}},
        ],
    )
    assert nft.element_values(info) == [
        "1.2.3.4",
        "10.0.0.0/8",
        "1.1.1.1-1.1.1.9",
        "5.6.7.8",
    ]
