from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.panel_guide import answer
from api.admin.voice.status_reads import read_status
from api.core import config
from api.network.netfilter import backend, names, nft

_ACTION = "get_p2p_block_status"


@pytest.fixture
def settings(monkeypatch):
    settings = SimpleNamespace(
        P2P_BLOCK_ENABLED=True,
        P2P_BLOCK_TCP_PORTS="6881:6889",
        P2P_BLOCK_UDP_PORTS="6881,6969",
        P2P_BLOCK_CHAIN=names.P2P_BLOCK,
    )
    monkeypatch.setattr(config, "get_config", lambda: SimpleNamespace(network=settings))
    return settings


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy działa blokada P2P?",
        "Czy router blokuje BitTorrent?",
        "Is P2P port blocking active?",
        "Does the router block BitTorrent?",
    ],
)
def test_p2p_short_requests(prompt):
    assert quick_plan_request(prompt, "admin").operation == _ACTION


@pytest.mark.parametrize(
    ("prompt", "language"),
    [
        ("Gdzie włączę blokadę P2P?", "pl"),
        ("Where can I enable P2P port blocking?", "en"),
    ],
)
def test_p2p_settings_navigation(prompt, language):
    assert (
        answer(prompt, language)["details"]["navigation"]["path"]
        == "/admin/dns-filter#connections"
    )


def _nft_rule(chain, expressions, tag=""):
    return nft.NftRule("inet", "gadnet", chain, 1, tag, 0, 0, expressions)


@pytest.mark.parametrize("linked", [True, False])
async def test_nft_p2p_rules_are_live_and_require_a_forward_jump(
    monkeypatch, settings, linked
):
    monkeypatch.setattr(backend, "recorded_backend", lambda: "nftables")
    rule = _nft_rule(
        names.P2P_BLOCK,
        [
            {
                "match": {
                    "op": "in",
                    "left": {"payload": {"protocol": "udp", "field": "dport"}},
                    "right": {"set": [6881, {"range": [6969, 6971]}]},
                }
            },
            {"counter": {"packets": 0, "bytes": 0}},
            {"drop": None},
        ],
        "gadnet:p2p:udp",
    )
    jump = {"jump": {"target": names.P2P_BLOCK}}
    if not linked:
        jump_rule = [
            {
                "match": {
                    "op": "==",
                    "left": {"meta": {"key": "nfproto"}},
                    "right": "ipv4",
                }
            },
            jump,
        ]
    else:
        jump_rule = [jump]
    wrong_chain = _nft_rule("other", rule.expr, rule.comment)
    rules = AsyncMock(return_value=[_nft_rule("forward", jump_rule), rule, wrong_chain])
    monkeypatch.setattr(nft, "table_rules", rules)

    reply = await read_status(_ACTION, "pl")
    expected = {"udp": ["6881", "6969-6971"]} if linked else {}
    assert reply.details["configured"]["ports"]["tcp"] == ["6881:6889"]
    assert reply.details["firewall"] == {
        "backend": "nftables",
        "ipv4": expected,
        "ipv6": expected,
    }
    rules.return_value = []
    assert (await read_status(_ACTION, "pl")).details["firewall"]["ipv4"] == {}
    assert rules.await_count == 2
