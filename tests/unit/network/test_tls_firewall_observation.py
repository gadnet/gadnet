from unittest.mock import AsyncMock

import pytest

from api.network.netfilter import names, nft
from api.network.tls_fingerprint import observation as subject


def _nft_table(*, attached=True, configured=True, field="saddr"):
    rows = [
        {"chain": {"name": names.BASE_FORWARD, "hook": "forward", "type": "filter"}},
        {"chain": {"name": names.TLS_FP}},
    ]
    if attached:
        rows.append(
            {
                "rule": {
                    "chain": names.BASE_FORWARD,
                    "expr": [{"jump": {"target": names.TLS_FP}}],
                }
            }
        )
    if configured:
        for protocol, set_name, _, _ in subject._NFT_FAMILIES:
            rows.append(
                {
                    "rule": {
                        "chain": names.TLS_FP,
                        "expr": [
                            {
                                "match": {
                                    "left": {
                                        "payload": {
                                            "protocol": protocol,
                                            "field": field,
                                        }
                                    },
                                    "op": "==",
                                    "right": f"@{set_name}",
                                }
                            },
                            {"counter": {"packets": 0, "bytes": 0}},
                            {"drop": None},
                        ],
                    },
                }
            )
    return {"nftables": rows}


async def test_nft_counts_loaded_both_families_independently(monkeypatch):
    async def read_set(name):
        if name == subject.NFT_SET_V4:
            return nft.NftSetInfo(
                name, "ipv4_addr", ["192.0.2.9", {"elem": {"val": "192.0.2.9"}}]
            )
        assert name == subject.NFT_SET_V6
        return nft.NftSetInfo(
            name, "ipv6_addr", [{"elem": {"val": "2001:db8::1"}}, "2001:db8::2"]
        )

    table = AsyncMock(return_value=_nft_table())
    sets = AsyncMock(side_effect=read_set)
    monkeypatch.setattr(subject.backend, "recorded_backend", lambda: "nftables")
    monkeypatch.setattr(subject.nft, "list_table", table)
    monkeypatch.setattr(subject.nft, "list_set", sets)
    expected = {
        "backend": "nftables",
        "path": "attached",
        "ipv4_sources": 1,
        "ipv6_sources": 2,
    }
    result = await subject.observe_tls_firewall()
    assert result == expected
    table.assert_awaited_once_with(terse=True)
    assert "192.0.2" not in repr(result)

    async def partial(name):
        if name == subject.NFT_SET_V6:
            raise RuntimeError("private error")
        return await read_set(name)

    sets.side_effect = partial
    assert await subject.observe_tls_firewall() == {**expected, "ipv6_sources": None}


@pytest.mark.parametrize(
    ("attached", "configured", "field", "path", "count"),
    [
        (False, True, "saddr", "detached", None),
        (True, False, "saddr", "attached", 0),
        (True, True, "daddr", "attached", None),
    ],
)
async def test_nft_requires_forward_link_and_supported_drop_shape(
    monkeypatch, attached, configured, field, path, count
):
    monkeypatch.setattr(subject.backend, "recorded_backend", lambda: "nftables")
    monkeypatch.setattr(
        subject.nft,
        "list_table",
        AsyncMock(
            return_value=_nft_table(
                attached=attached, configured=configured, field=field
            )
        ),
    )
    sets = AsyncMock()
    monkeypatch.setattr(subject.nft, "list_set", sets)
    answer = await subject.observe_tls_firewall()
    assert answer["path"] == path and answer["ipv4_sources"] == count
    sets.assert_not_awaited()
