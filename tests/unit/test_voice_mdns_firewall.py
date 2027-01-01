from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin.voice.assistant_session import direct_request
from api.admin.voice.status_reads import read_status
from api.network.smart_home import firewall_observation as observation


@pytest.mark.parametrize(
    "prompt",
    [
        "Pokaż wgrane reguły zapory mDNS",
        "Czy zapora przepuszcza mDNS między strefami?",
        "Show installed mDNS firewall rules",
        "Does the firewall allow mDNS between zones?",
    ],
)
def test_mdns_firewall_has_a_direct_read_intent(prompt):
    conversation = uuid4()
    for question, operation in (
        ("Jaki mam adres IP?", "get_device"),
        ("Jaki jest adres WAN?", "get_wan_address"),
        (prompt, "get_mdns_firewall_status"),
    ):
        command = direct_request(question, "admin", conversation)
        assert command is not None
        assert command.operation == operation


@pytest.mark.parametrize("conditional_jump", [False, True])
async def test_nft_reports_loaded_chains_and_verifies_standard_attachment(
    monkeypatch, conditional_jump
):
    table = {"family": "inet", "table": "gadnet"}
    chains = [
        {"chain": {**table, "name": parent, "type": "filter", "hook": parent}}
        for parent in ("input", "forward")
    ] + [{"chain": {**table, "name": name}} for name in ("MDNS_INPUT", "MDNS_FILTER")]
    jump = [{"jump": {"target": "MDNS_FILTER"}}]
    if conditional_jump:
        jump.insert(
            0,
            {
                "match": {
                    "op": "==",
                    "left": {"meta": {"key": "iifname"}},
                    "right": "br-lan",
                }
            },
        )
    rules = [
        {
            "rule": {
                **table,
                "chain": "input",
                "expr": [{"jump": {"target": "MDNS_INPUT"}}],
            }
        },
        {"rule": {**table, "chain": "forward", "expr": jump}},
        {"rule": {**table, "chain": "MDNS_FILTER", "expr": [{"drop": None}]}},
    ]
    read = AsyncMock(return_value={"nftables": chains + rules})
    monkeypatch.setattr(observation.nft, "list_table", read)
    monkeypatch.setattr(observation.backend, "recorded_backend", lambda: "nftables")
    result = await read_status("get_mdns_firewall_status", "en")
    assert result.success
    assert result.details["firewall"] == [
        {
            "scope": "IPv4 + IPv6",
            "input": {"state": "attached", "rules": 0},
            "forward": {
                "state": "unverified" if conditional_jump else "attached",
                "rules": 1,
            },
        }
    ]
    assert "Device discovery requires a separate check." in result.message
    read.assert_awaited_once_with(terse=True)


async def test_no_live_firewall_evidence_gives_an_unavailable_response(monkeypatch):
    monkeypatch.setattr(observation.backend, "recorded_backend", lambda: "nftables")
    monkeypatch.setattr(
        observation.nft,
        "list_table",
        AsyncMock(side_effect=observation.nft.NftError("read failed")),
    )
    result = await read_status("get_mdns_firewall_status", "en")
    assert not result.success
    assert not result.details
    assert "could not be read" in result.message


@pytest.mark.parametrize("nonstandard", [False, True])
async def test_nftables_reads_per_family_input_membership(monkeypatch, nonstandard):
    a = ("br-trusted", "02:00:00:00:00:0A")
    b = ("br-media", "02:00:00:00:00:0B")
    table = {"family": "inet", "table": "gadnet"}

    def rule(chain, *expr):
        return {"rule": {**table, "chain": chain, "expr": list(expr)}}

    def accept(family, group, bridge, mac):
        return rule(
            "MDNS_INPUT",
            {
                "match": {
                    "op": "==",
                    "left": {
                        "concat": [
                            {"meta": {"key": "iifname"}},
                            {"payload": {"protocol": "ether", "field": "saddr"}},
                        ]
                    },
                    "right": {"set": [{"concat": [bridge, mac.lower()]}]},
                }
            },
            {
                "match": {
                    "op": "==",
                    "left": {"payload": {"protocol": "udp", "field": "dport"}},
                    "right": 5353,
                }
            },
            {
                "match": {
                    "op": "==",
                    "left": {"payload": {"protocol": family, "field": "daddr"}},
                    "right": group,
                }
            },
            {"counter": {"packets": 0, "bytes": 0}},
            {"accept": None},
        )

    rows = [
        {"chain": {**table, "name": "input", "hook": "input", "type": "filter"}},
        {"chain": {**table, "name": "MDNS_INPUT"}},
        rule("input", {"jump": {"target": "MDNS_INPUT"}}),
        accept("ip", "224.0.0.251", *a),
        accept("ip6", "ff02::fb", *b),
    ]
    if nonstandard:
        rows.append(rule("MDNS_INPUT", {"jump": {"target": "custom"}}))
    monkeypatch.setattr(
        observation.nft, "list_table", AsyncMock(return_value={"nftables": rows})
    )
    entry = await observation._observe_nft((a, b, ("br-media", a[1])))
    absent = None if nonstandard else False
    assert entry.input_membership == {
        "IPv4": (True, absent, absent),
        "IPv6": (absent, True, absent),
    }
