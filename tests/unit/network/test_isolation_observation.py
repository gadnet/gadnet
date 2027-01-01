from unittest.mock import AsyncMock

import pytest

from api.network import isolation_observation as isolation
from api.network.netfilter import names, nft

_MAC = "02:00:00:00:00:09"
_SET = "GADNET_ISOLATION_MACS"


@pytest.mark.parametrize(
    ("scenario", "expected"),
    [
        ("loaded", "loaded"),
        ("absent", "not_listed"),
        ("no_dispatch", "incomplete"),
        ("wrong_hook", "incomplete"),
        ("conditional_drop", "incomplete"),
        ("missing_set", "incomplete"),
    ],
)
async def test_nft_isolation_requires_exact_drop_and_forward_dispatch(
    monkeypatch, scenario, expected
):
    match = {
        "match": {
            "op": "==",
            "left": {"payload": {"protocol": "ether", "field": "saddr"}},
            "right": f"@{_SET}",
        }
    }
    if scenario == "conditional_drop":
        match["match"]["op"] = "!="
    dispatch = (
        [] if scenario == "no_dispatch" else [{"jump": {"target": names.ISOLATION}}]
    )
    rules = {
        "nftables": [
            {
                "chain": {
                    "name": "forward",
                    "hook": "input" if scenario == "wrong_hook" else "forward",
                    "type": "filter",
                }
            },
            {"rule": {"chain": "forward", "expr": dispatch}},
            {
                "rule": {
                    "chain": names.ISOLATION,
                    "expr": [match, {"counter": {"packets": 0}}, {"drop": None}],
                }
            },
        ]
    }
    members = nft.NftSetInfo(
        name=_SET, type="ether_addr", elements=[] if scenario == "absent" else [_MAC]
    )
    monkeypatch.setattr(isolation.backend, "recorded_backend", lambda: "nftables")
    table = AsyncMock(return_value=rules)
    member_read = AsyncMock(return_value=None if scenario == "missing_set" else members)
    monkeypatch.setattr(nft, "list_table", table)
    monkeypatch.setattr(nft, "list_set", member_read)

    read = await isolation.observe_forward_isolation(_MAC)

    assert read == {"backend": "nftables", "ipv4": expected, "ipv6": expected}
    table.assert_awaited_once_with(terse=True)
    member_read.assert_awaited_once_with(_SET)
