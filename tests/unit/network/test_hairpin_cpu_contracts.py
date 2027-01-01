import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "hairpin_benchmark", ROOT / "scripts/tools/benchmark_nat_scan.py"
)
assert SPEC and SPEC.loader
benchmark = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(benchmark)
nat = benchmark.load_nat(ROOT / "router/api/network/dynamic_hairpin.py")
benchmark.definitions(
    ROOT / "router/api/network/dynamic_hairpin.py", {"nft_rules_for"}, nat.__dict__
)
CONTRACT = json.loads(
    (ROOT / "tests/fixtures/performance/nft-hairpin-contract.json").read_text()
)


@pytest.mark.parametrize("case", CONTRACT)
def test_native_nft_text_and_order_match_deployed_contract(case):
    pre, post = nat.nft_rules_for(
        [nat.Mapping(*row) for row in case["mappings"]], case["scopes"]
    )
    assert [pre, post] == case["rules"]
    assert all("ct status dnat" in rule for rule in post)
    assert not any("accept" in rule for rule in pre + post)


@pytest.mark.parametrize(
    "field,value",
    [(1, "192.0.2.1; flush ruleset"), (3, "invalid"), (2, 0), (4, 65536)],
)
def test_native_renderer_retains_address_and_port_validation(field, value):
    row = ["tcp", "192.0.2.10", 1234, "203.0.113.1", 45000]
    row[field] = value
    with pytest.raises(ValueError):
        nat.nft_rules_for([nat.Mapping(*row)], ["192.0.2.0/24"])


def flow(src="192.0.2.10", translated="203.0.113.1", mapped=45000):
    return (
        f"ipv4 2 udp 17 90 src={src} dst=198.51.100.1 sport=1234 dport=443 "
        f"packets=2 bytes=128 src=198.51.100.1 dst={translated} sport=443 "
        f"dport={mapped} packets=2 bytes=128 [ASSURED] mark=0 use=1"
    )


def parse(raw, limit=20):
    return nat.mappings_from_dump(raw, ["192.0.2.0/24"], {"203.0.113.1"}, limit)


def test_metadata_does_not_change_wan_identity_or_ambiguity():
    expected = [nat.Mapping("udp", "192.0.2.10", 1234, "203.0.113.1", 45000)]
    assert parse(flow()) == expected
    assert parse(flow() + "\n" + flow()) == expected
    assert parse(flow() + "\n" + flow(src="192.0.2.11")) == []
    assert parse(flow(translated="203.0.113.2")) == []
    assert parse(flow(src="198.51.100.3")) == []


@pytest.mark.parametrize("key", ["src", "dst", "sport", "dport"])
def test_duplicate_identity_fields_remain_rejected(key):
    assert parse(flow() + f" {key}=1") == []


@pytest.mark.parametrize(
    "raw",
    [
        flow(mapped=0),
        flow(mapped=65536),
        flow(src="invalid"),
        flow().replace("sport=1234", "sport=bad"),
        flow().replace("src=198.51.100.1", "src=192.0.2.11"),
        flow().replace("ipv4", "ipv6"),
        flow().replace("udp", "icmp"),
    ],
)
def test_malformed_or_non_snat_flows_are_never_reflected(raw):
    assert parse(raw) == []


def test_limit_counts_whole_snapshot_including_irrelevant_rows():
    with pytest.raises(ValueError, match="snapshot exceeds"):
        parse(flow() + "\nipv6 irrelevant", limit=1)


def test_native_renderer_rejects_scope_injection():
    with pytest.raises(ValueError):
        nat.nft_rules_for(parse(flow()), ["192.0.2.0/24; flush ruleset"])
