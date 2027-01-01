import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from api.network.netfilter import names, nft
from api.network.remote_access import kernel
from api.network.remote_access.firewall import NFT_DISPATCH
from api.network.remote_access.forwarding_observation import (
    nft_forwarding,
)
from api.network.remote_access.models import ServerPlan

_FIXTURE = Path("tests/fixtures/nft/inet_gadnet_with_rules.json")


@pytest.mark.asyncio
@pytest.mark.parametrize("conditional_jump", [False, True])
async def test_server_firewall_respects_installed_dispatch(
    monkeypatch, conditional_jump
):
    table = json.loads(_FIXTURE.read_text())
    if conditional_jump:
        next(
            rule["expr"]
            for item in table["nftables"]
            if (rule := item.get("rule"))
            and rule["chain"] == names.BASE_FORWARD
            and rule["expr"] == [{"jump": {"target": "G_WGS_FORWARD"}}]
        ).insert(
            0,
            {
                "match": {
                    "left": {"meta": {"key": "iifname"}},
                    "op": "==",
                    "right": "elsewhere",
                }
            },
        )
    listings = {
        f"chain inet gadnet {parent}": {
            "nftables": [
                item
                for item in table["nftables"]
                if item.get("rule", {}).get("chain") == parent
            ]
        }
        for parent, _, _ in NFT_DISPATCH
    }

    monkeypatch.setattr(kernel, "resolve_wan_interface", lambda **_: "eth0")
    monkeypatch.setattr(kernel, "_get_system_value", lambda *args: 30)
    monkeypatch.setattr(kernel.K, "run", Mock(return_value="[]"))

    with nft.capture(listings) as captured:
        if conditional_jump:
            with pytest.raises(RuntimeError, match="direct VPN hooks"):
                await kernel.firewall(ServerPlan(), [])
            assert captured.scripts == []
        else:
            await kernel.firewall(ServerPlan(), [])
            assert len(captured.scripts) == 1
            assert 'G_WGS_FORWARD iifname "gdnwgs0" counter drop' in captured.text
    observation = nft_forwarding(table)
    assert observation.dispatch is not conditional_jump
    assert observation.services == set()


def _nft_match(left, right, op="=="):
    return {"match": {"left": left, "op": op, "right": right}}


@pytest.mark.parametrize("different_deadline", [False, True])
def test_nft_matches_exact_inbound_and_established_return_rules(different_deadline):
    table = json.loads(_FIXTURE.read_text())
    for ingress in (True, False):
        interface = _nft_match(
            {"meta": {"key": "iifname" if ingress else "oifname"}}, "gdnwgs0"
        )
        expr = [
            interface,
            _nft_match(
                {
                    "payload": {
                        "protocol": "ip",
                        "field": "saddr" if ingress else "daddr",
                    }
                },
                "10.1.1.2",
            ),
            _nft_match(
                {
                    "payload": {
                        "protocol": "ip",
                        "field": "daddr" if ingress else "saddr",
                    }
                },
                "192.0.2.3",
            ),
            _nft_match(
                {
                    "payload": {
                        "protocol": "tcp",
                        "field": "dport" if ingress else "sport",
                    }
                },
                443,
            ),
        ]
        if not ingress:
            expr.append(_nft_match({"ct": {"key": "state"}}, "established", "in"))
        ends = (
            "2030-03-17 18:46:41"
            if different_deadline and not ingress
            else "2030-03-17 18:46:40"
        )
        expr.extend(
            [
                _nft_match({"meta": {"key": "time"}}, ends, "<"),
                {"counter": {"packets": 2}},
                {"accept": None},
            ]
        )
        table["nftables"].append(
            {
                "rule": {
                    "family": "inet",
                    "table": "gadnet",
                    "chain": "G_WGS_FORWARD",
                    "expr": expr,
                }
            }
        )
    assert nft_forwarding(table).services == (
        set() if different_deadline else {("10.1.1.2", "192.0.2.3", "tcp", 443)}
    )
