from __future__ import annotations

from api.network.traffic_accounting.parser import (
    ConntrackFlow,
    parse_conntrack_extended,
    parse_line,
)

_TCP_LINE = (
    "ipv4     2 tcp      6 431999 ESTABLISHED "
    "src=192.168.1.76 dst=140.82.121.4 sport=51000 dport=443 packets=12 bytes=3456 "
    "src=140.82.121.4 dst=192.168.1.100 sport=443 dport=51000 packets=10 bytes=18000 "
    "[ASSURED] mark=0 use=1"
)

_UDP_LINE = (
    "ipv4     2 udp      17 28 "
    "src=192.168.1.50 dst=1.1.1.1 sport=40000 dport=53 packets=1 bytes=60 "
    "src=1.1.1.1 dst=192.168.1.50 sport=53 dport=40000 packets=1 bytes=120"
)

_IPV6_LINE = (
    "ipv6     10 tcp      6 300 ESTABLISHED "
    "src=fd00::1 dst=2606:4700::1111 sport=49152 dport=443 packets=4 bytes=500 "
    "src=2606:4700::1111 dst=fd00::1 sport=443 dport=49152 packets=4 bytes=900"
)

_NO_ACCT_LINE = (
    "ipv4     2 tcp      6 120 ESTABLISHED "
    "src=192.168.1.9 dst=8.8.8.8 sport=33000 dport=443 "
    "src=8.8.8.8 dst=192.168.1.9 sport=443 dport=33000 [ASSURED]"
)


def test_tcp_flow_nat_attribution():
    flow = parse_line(_TCP_LINE)
    assert flow is not None
    assert flow.family == "ipv4"
    assert flow.protocol == "tcp"
    assert flow.orig_src == "192.168.1.76"
    assert flow.orig_dst == "140.82.121.4"
    assert flow.orig_dport == 443
    assert flow.orig_bytes == 3456
    assert flow.reply_bytes == 18000


def test_non_ip_tuple_is_dropped():
    bad_dst = (
        "ipv4     2 tcp      6 120 ESTABLISHED "
        "src=192.168.1.9 dst=not-an-ip sport=33000 dport=443 bytes=10 "
        "src=8.8.8.8 dst=192.168.1.9 sport=443 dport=33000 bytes=20"
    )
    bad_src = (
        "ipv4     2 tcp      6 120 ESTABLISHED "
        "src=garbage dst=8.8.8.8 sport=33000 dport=443 bytes=10 "
        "src=8.8.8.8 dst=192.168.1.9 sport=443 dport=33000 bytes=20"
    )
    assert parse_line(bad_dst) is None
    assert parse_line(bad_src) is None
    assert len(parse_conntrack_extended(bad_dst + "\n" + _TCP_LINE)) == 1


def test_udp_flow_without_state_token():
    flow = parse_line(_UDP_LINE)
    assert flow is not None
    assert flow.protocol == "udp"
    assert flow.orig_src == "192.168.1.50"
    assert flow.orig_dst == "1.1.1.1"
    assert flow.orig_bytes == 60
    assert flow.reply_bytes == 120


def test_ipv6_flow():
    flow = parse_line(_IPV6_LINE)
    assert flow is not None
    assert flow.family == "ipv6"
    assert flow.orig_src == "fd00::1"
    assert flow.orig_dst == "2606:4700::1111"
    assert flow.orig_bytes == 500
    assert flow.reply_bytes == 900


def test_missing_bytes_defaults_to_zero():
    flow = parse_line(_NO_ACCT_LINE)
    assert flow is not None
    assert flow.orig_bytes == 0
    assert flow.reply_bytes == 0
    assert flow.orig_src == "192.168.1.9"


def test_malformed_and_blank_lines_skipped():
    assert parse_line("") is None
    assert parse_line("   ") is None
    assert parse_line("garbage with no tuple") is None
    assert parse_line("ipv4 2 tcp 6 unknown") is None


def test_flow_id_is_stable_5_tuple():
    f1 = parse_line(_TCP_LINE)
    f2 = parse_line(_TCP_LINE)
    assert f1.flow_id == f2.flow_id
    assert "192.168.1.76" in f1.flow_id
    assert "140.82.121.4" in f1.flow_id
    other = ConntrackFlow(
        family="ipv4",
        protocol="tcp",
        orig_src="192.168.1.76",
        orig_dst="140.82.121.4",
        orig_sport=51001,
        orig_dport=443,
        orig_bytes=0,
        reply_bytes=0,
    )
    assert other.flow_id != f1.flow_id


def test_parse_full_dump_skips_bad_keeps_good():
    lines = [_TCP_LINE, "", "junk line", _UDP_LINE, _IPV6_LINE]
    raw = "\n".join(lines)
    flows = parse_conntrack_extended(raw)
    assert len(flows) == 3
    assert {f.protocol for f in flows} == {"tcp", "udp"}
