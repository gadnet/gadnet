from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "conntrack_benchmark", ROOT / "scripts/tools/benchmark_conntrack.py"
)
assert SPEC and SPEC.loader
benchmark = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(benchmark)
accounting, hairpin = benchmark.load_parsers()


def reflect(raw: str, limit: int = 8192):
    return hairpin(raw, ["192.0.2.0/24"], {"203.0.113.1"}, limit)


@pytest.mark.parametrize("count", [1, 8191, 8192])
def test_exact_limit_keeps_all_mappings(count):
    raw = benchmark.synthetic_dump(count)
    assert len(accounting(raw)) == count
    assert len(reflect(raw)) == count


@pytest.mark.parametrize("count", [8193, 20000])
def test_overflow_refuses_partial_reflection(count):
    raw = benchmark.synthetic_dump(count)
    assert len(accounting(raw)) == count
    with pytest.raises(ValueError, match="exceeds"):
        reflect(raw)


def test_mixed_ipv4_ipv6_udp_and_malformed_input():
    tcp4 = benchmark.synthetic_dump(1)
    udp4 = tcp4.replace("tcp 6 431999 ESTABLISHED", "udp 17 90")
    tcp6 = (
        "ipv6 10 tcp 6 300 ESTABLISHED src=2001:db8::10 dst=2001:db8:1::20 "
        "sport=20000 dport=443 bytes=100 src=2001:db8:1::20 dst=2001:db8::10 "
        "sport=443 dport=20000 bytes=200"
    )
    raw = f"{tcp4}\n{udp4}\n{tcp6}\n\nmalformed\nipv4 2 tcp 6"
    parsed = accounting(raw)
    assert len(parsed) == 3
    assert {(item.family, item.protocol) for item in parsed} == {
        ("ipv4", "tcp"),
        ("ipv4", "udp"),
        ("ipv6", "tcp"),
    }
    assert len(reflect(raw)) == 2


@pytest.mark.parametrize(
    "before,after",
    [
        ("src=192.0.2.1", "src=not-an-ip"),
        ("dst=198.51.100.10", "dst=not-an-ip"),
    ],
)
def test_invalid_original_ip_is_not_attributed_or_reflected(before, after):
    raw = benchmark.synthetic_dump(1).replace(before, after)
    assert accounting(raw) == []
    assert reflect(raw) == []


@pytest.mark.parametrize("port", ["0", "65536", "-1", "bad"])
def test_invalid_translated_port_is_not_reflected(port):
    raw = benchmark.synthetic_dump(1).replace("dport=10000", f"dport={port}")
    assert reflect(raw) == []


def test_ambiguous_external_endpoint_withdraws_only_its_mapping():
    first, unaffected = benchmark.synthetic_dump(2).splitlines()
    collision = first.replace("src=192.0.2.1", "src=192.0.2.99")
    result = reflect(f"{first}\n{collision}\n{unaffected}")
    assert len(result) == 1
    assert result[0].mapped_port == 10001


def test_different_remote_connections_share_one_unambiguous_mapping():
    first = benchmark.synthetic_dump(1)
    other_remote = first.replace("198.51.100.10", "198.51.100.11")
    assert reflect(first + "\n" + other_remote) == reflect(first)


def test_standby_wan_and_non_lan_sources_are_excluded():
    first = benchmark.synthetic_dump(1)
    assert reflect(first.replace("203.0.113.1", "203.0.113.2")) == []
    assert reflect(first.replace("src=192.0.2.1", "src=198.51.100.20")) == []


def test_missing_byte_counters_do_not_drop_valid_mapping():
    raw = (
        benchmark.synthetic_dump(1).replace("bytes=3456", "").replace("bytes=18000", "")
    )
    parsed = accounting(raw)
    assert len(parsed) == 1
    assert parsed[0].orig_bytes == parsed[0].reply_bytes == 0
    assert len(reflect(raw)) == 1
