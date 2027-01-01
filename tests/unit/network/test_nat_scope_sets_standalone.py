import asyncio
import importlib.util
import ipaddress
import json
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "nat_scope_bench", ROOT / "scripts/tools/benchmark_nat_scan.py"
)
benchmark = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(benchmark)
nat = benchmark.load_nat(ROOT / "router/api/network/dynamic_hairpin.py")
benchmark.definitions(
    ROOT / "router/api/network/dynamic_hairpin.py", {"nft_rules_for"}, nat.__dict__
)
CONTRACT = json.loads(
    (ROOT / "tests/fixtures/performance/nat-rule-contract.json").read_text()
)
SCOPE = re.compile(r"ip (saddr|daddr) (\{[^}]+\}|[0-9.]+/\d+) ")


def applicable(rules, address):
    result = []
    for rule in rules:
        match = SCOPE.search(rule)
        assert match, rule
        scopes = match[2].strip("{} ").split(", ")
        if any(address in ipaddress.IPv4Network(scope) for scope in scopes):
            result.append(SCOPE.sub(r"ip \1 @LAN ", rule))
    return list(dict.fromkeys(result))


@pytest.mark.parametrize("case", CONTRACT)
def test_native_set_has_the_same_ordered_actions_at_scope_boundaries(case):
    mappings = [nat.Mapping(*row) for row in case["mappings"]]
    old = nat.rules_for(mappings, case["scopes"])[2:]
    new = nat.nft_rules_for(mappings, case["scopes"])
    if not mappings:
        assert new == ([], [])
        return
    addresses = {
        ipaddress.IPv4Address("0.0.0.0"),
        ipaddress.IPv4Address("255.255.255.255"),
    }
    for scope in case["scopes"]:
        net = ipaddress.IPv4Network(scope, strict=False)
        for edge in (int(net.network_address), int(net.broadcast_address)):
            for delta in (-1, 0, 1):
                if 0 <= edge + delta <= 2**32 - 1:
                    addresses.add(ipaddress.IPv4Address(edge + delta))
    for before, after in zip(old, new):
        for address in addresses:
            assert applicable(before, address) == applicable(after, address)
        assert not any("accept" in rule for rule in after)


def test_overlaps_duplicates_and_host_bits_collapse_without_widening():
    mappings = [nat.Mapping("tcp", "192.0.2.10", 1234, "203.0.113.1", 45000)]
    scopes = ["192.0.2.7/25", "192.0.2.128/25", "192.0.2.0/24", "198.51.100.5/32"]
    before = nat.rules_for(mappings, scopes)[2:]
    after = nat.nft_rules_for(mappings, scopes)
    for pair in zip(before, after):
        for number in range(
            int(ipaddress.IPv4Address("192.0.1.255")),
            int(ipaddress.IPv4Address("192.0.3.1")),
        ):
            assert applicable(pair[0], ipaddress.IPv4Address(number)) == applicable(
                pair[1], ipaddress.IPv4Address(number)
            )
    assert "{ 192.0.2.0/24, 198.51.100.5/32 }" in after[0][0]


@pytest.mark.parametrize(
    "scope", ["invalid", "192.0.2.0/24; flush ruleset", "2001:db8::/64"]
)
def test_invalid_or_non_ipv4_scope_cannot_render(scope):
    with pytest.raises(ValueError):
        nat.nft_rules_for(
            [nat.Mapping("tcp", "192.0.2.10", 1234, "203.0.113.1", 45000)], [scope]
        )


def test_36_scopes_need_one_native_copy_per_mapping():
    scopes = [f"10.{i}.0.0/24" for i in range(36)]
    mappings = [
        nat.Mapping("tcp", "10.0.0.10", 1000 + i, "203.0.113.1", 40000 + i)
        for i in range(100)
    ]
    before = nat.rules_for(mappings, scopes)[2:]
    after = nat.nft_rules_for(mappings, scopes)
    assert len(before[0]) == 3600 and len(after[0]) == 100
    assert len(before[1]) == 3636 and len(after[1]) == 101
    assert nat.nft_rules_for([], scopes) == ([], [])
    assert nat.nft_rules_for(mappings, []) == ([], [])


def test_reconciliation_uses_compact_rules_keeps_refresh_and_retries_failures():
    class Script:
        def __init__(self):
            self.rules = []

        def add_chain(self, _):
            return self

        def flush_chain(self, _):
            return self

        def add_rule(self, chain, rule):
            self.rules.append((chain, rule))
            return self

    async def scenario():
        clock = [100.0]
        apply = AsyncMock()
        nat.__dict__.update(
            asyncio=asyncio,
            time=SimpleNamespace(monotonic=lambda: clock[0]),
            is_nftables=lambda: True,
            _get_system_value=lambda _, default, __: default,
            nft=SimpleNamespace(NftScript=Script, apply=apply),
            names=SimpleNamespace(HAIRPIN_DNAT="pre", HAIRPIN_SNAT="post"),
        )
        benchmark.definitions(
            ROOT / "router/api/network/dynamic_hairpin.py",
            {"DynamicHairpin"},
            nat.__dict__,
        )
        reconciler = nat.DynamicHairpin()
        mappings = [nat.Mapping("tcp", "192.0.2.10", 1234, "203.0.113.1", 45000)]
        scopes = ["192.0.2.0/24", "198.51.100.0/24"]
        apply.side_effect = RuntimeError("rejected")
        with pytest.raises(RuntimeError):
            await reconciler.replace(mappings, scopes)
        assert reconciler._last is None
        apply.side_effect = None
        await reconciler.replace(mappings, scopes)
        assert len(apply.call_args.args[0].rules) == 3
        await reconciler.replace(mappings, scopes)
        assert apply.await_count == 2
        clock[0] += 30
        await reconciler.replace(mappings, scopes)
        assert apply.await_count == 3
        await reconciler.replace([], [])
        assert apply.call_args.args[0].rules == []

    asyncio.run(scenario())
