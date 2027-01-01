from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice.intent import quick_read_request
from api.admin.voice.status_reads import read_status
from api.core import config, database
from api.network import nat_observation


def _nft_rule(chain, expr, comment=None):
    return {
        "rule": {
            "chain": chain,
            "expr": expr,
            "comment": comment,
            "family": "inet",
            "table": "gadnet",
        }
    }


def _match(left, right):
    return {"match": {"left": left, "op": "==", "right": right}}


def test_nft_matches_the_native_port_and_input_interface_expressions():
    rows = [
        {"chain": {"name": "prerouting", "type": "nat", "hook": "prerouting"}},
        _nft_rule("prerouting", [{"jump": {"target": "GADNET_PREROUTING"}}]),
        _nft_rule(
            "GADNET_PREROUTING",
            [{"counter": None}, {"jump": {"target": "GADNET_DNAT"}}],
        ),
        _nft_rule(
            "GADNET_DNAT",
            [
                _match({"meta": {"key": "l4proto"}}, 6),
                _match(
                    {"payload": {"base": "transport header", "offset": 16, "len": 16}},
                    443,
                ),
                _match({"meta": {"key": "iifname"}}, "wan0"),
                _match(
                    {"payload": {"protocol": "ip", "field": "saddr"}},
                    {"prefix": {"addr": "198.51.100.0", "len": 24}},
                ),
                {"counter": None},
                {"dnat": {"family": "ip", "addr": "192.0.2.3", "port": 8443}},
            ],
            "gadnet:app",
        ),
        _nft_rule(
            "GADNET_DNAT", [{"dnat": {"addr": "192.0.2.3"}}], "gadnet:hairpin_dnat_app"
        ),
    ]
    assert nat_observation._nft_dnat({"nftables": rows}) == (
        [nat_observation.PortMapping("tcp", 443, "192.0.2.3", 8443, "wan0", True)],
        0,
    )
    assert nat_observation._nft_dnat({"nftables": rows[1:]}) is None


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Czy TCP 443 jest przekierowany na WAN?", "tcp/443"),
        ("Dokąd jest przekierowany port 443/UDP?", "udp/443"),
        ("Where is port 443 forwarded to?", "443"),
        ("Is port 65535/SCTP forwarded on WAN?", "sctp/65535"),
        ("Is port 65536 forwarded?", None),
        ("Is port 0 forwarded?", None),
        ("Is port 443 open?", None),
    ],
)
def test_targeted_forwarding_intent(prompt, target):
    command = quick_read_request(prompt, "admin")
    if target is None:
        assert command is None or command.operation != "get_port_forwarding_status"
    else:
        assert command.operation == "get_port_forwarding_status"
        assert command.target == target


@pytest.mark.asyncio
async def test_lookup_filters_before_display_limit_and_preserves_ingress_scope(
    monkeypatch,
):
    mapping = nat_observation.PortMapping
    installed = [
        mapping("tcp", port, "192.0.2.3", port, "wan0", False)
        for port in range(1000, 1009)
    ] + [
        mapping("tcp", 443, "192.0.2.4", 8443, "wan0", True),
        mapping("tcp", 443, "192.0.2.5", 443, None, False),
        mapping("tcp", 443, "192.0.2.6", 443, "lan0", False),
        mapping("udp", 443, "192.0.2.7", 443, "wan0", False),
    ]
    monkeypatch.setattr(
        nat_observation,
        "installed_port_mappings",
        AsyncMock(return_value=("nftables", installed, 1)),
    )
    saved = AsyncMock(return_value=(2, 1))
    monkeypatch.setattr(nat_observation, "saved_port_mapping_counts", saved)
    monkeypatch.setattr(config, "resolve_wan_interface_optional", lambda: "wan0")
    result = await read_status("get_port_forwarding_status", "en", target="tcp/443")

    assert result.success
    assert result.details["query"] == {"port": 443, "protocol": "tcp"}
    assert result.details["installed_mappings"] == 3
    assert result.details["wan_mappings"] == 1
    assert result.details["ports"][0]["target_address"] == "192.0.2.4"
    assert result.details["ports_without_ingress"][0]["target_address"] == "192.0.2.5"
    assert "These rules may also match the requested port." in result.message
    saved.assert_awaited_once_with((443, "tcp"))

    monkeypatch.setattr(config, "resolve_wan_interface_optional", lambda: None)
    unknown = await read_status("get_port_forwarding_status", "en", target="443")
    assert unknown.success
    assert unknown.details["installed_mappings"] == 4
    assert "wan_mappings" not in unknown.details
    assert "The current WAN interface is unavailable" in unknown.message
    assert unknown.details["ports_without_ingress"][0]["protocol"] == "tcp"


@pytest.mark.asyncio
async def test_saved_lookup_filters_protocol_and_public_port(monkeypatch):
    async def batches(pattern, count):
        yield ["nat_rules:first", "nat_rules:second", "nat_rules:third"]

    row = {
        "nat_type": "DNAT",
        "protocol": "tcp",
        "destination_port": 443,
        "translated_address": "192.0.2.9",
        "translated_port": 8443,
    }
    read = AsyncMock(
        return_value=[
            row,
            {**row, "protocol": "udp", "enabled": False},
            {**row, "destination_port": 8443},
        ]
    )
    monkeypatch.setattr(
        database,
        "get_db",
        lambda: SimpleNamespace(
            iter_confirmed_key_batches=batches, mget_confirmed_records=read
        ),
    )
    assert await nat_observation.saved_port_mapping_counts((443, "tcp")) == (1, 0)
    assert await nat_observation.saved_port_mapping_counts((443, None)) == (1, 1)
