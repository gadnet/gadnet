from __future__ import annotations

import struct

import pytest

from api.network.dns_filter.encrypted_dns_discovery import (
    DHCPV4_DNR_OPTION_CODE,
    ZoneDiscovery,
    build_ddr_local_data,
    build_dhcp_option_162_value,
    build_dnr_instance_v4,
    build_svcb_local_data,
    render_dnsmasq_encrypted_dns_snippet,
    write_dnsmasq_encrypted_dns_snippet,
)


def _parse_instances(raw: bytes) -> list[dict]:
    out = []
    while raw:
        (inst_len,) = struct.unpack("!H", raw[:2])
        body, raw = raw[2 : 2 + inst_len], raw[2 + inst_len :]
        assert len(body) == inst_len
        (priority,) = struct.unpack("!H", body[:2])
        adn_len = body[2]
        adn = body[3 : 3 + adn_len]
        cur = 3 + adn_len
        addr_len = body[cur]
        addrs = body[cur + 1 : cur + 1 + addr_len]
        cur += 1 + addr_len
        params = {}
        sp = body[cur:]
        keys = []
        while sp:
            key, length = struct.unpack("!HH", sp[:4])
            params[key] = sp[4 : 4 + length]
            keys.append(key)
            sp = sp[4 + length :]
        assert keys == sorted(keys), "SvcParamKeys must ascend (RFC 9460 §2.2)"
        out.append({"priority": priority, "adn": adn, "addrs": addrs, "params": params})
    return out


def test_option_code_is_rfc9463_v4_dnr():
    assert DHCPV4_DNR_OPTION_CODE == 162


def test_dnr_instance_layout_doh():
    raw = build_dnr_instance_v4(
        "dns.gadnet",
        priority=1,
        ipv4_addrs=["192.168.20.1"],
        alpn="h2",
        port=443,
        dohpath="/dns-query",
    )
    (inst,) = _parse_instances(raw)
    assert inst["priority"] == 1
    assert inst["adn"] == b"\x03dns\x06gadnet\x00"
    assert inst["addrs"] == bytes([192, 168, 20, 1])
    assert inst["params"][1] == b"\x02h2"
    assert struct.unpack("!H", inst["params"][3])[0] == 443
    assert inst["params"][7] == b"/dns-query{?dns}"


def test_dnr_instance_rejects_bad_input():
    with pytest.raises(ValueError):
        build_dnr_instance_v4(
            "dns.gadnet", priority=1, ipv4_addrs=["192.168.1.1"], alpn="h2", port=0
        )
    with pytest.raises(ValueError):
        build_dnr_instance_v4(
            "dns.gadnet", priority=1, ipv4_addrs=[], alpn="h2", port=443
        )
    with pytest.raises(ValueError):
        build_dnr_instance_v4(
            "dns.gadnet",
            priority=1,
            ipv4_addrs=["192.168.1.1"],
            alpn="h2",
            port=443,
            dohpath="q",
        )


def test_option_162_carries_doh_and_doq_instances_for_the_zone():
    zone = ZoneDiscovery("trusted", "192.168.20.1", doh=True, doq=True)
    raw = build_dhcp_option_162_value(
        zone, adn="gadnet", doh_port=443, dohpath="/dns-query", doq_port=853
    )
    doh, doq = _parse_instances(raw)
    assert doh["params"][1] == b"\x02h2"
    assert doq["params"][1] == b"\x03doq"
    assert struct.unpack("!H", doq["params"][3])[0] == 853
    assert 7 not in doq["params"]
    assert doh["priority"] < doq["priority"]
    assert doh["addrs"] == doq["addrs"] == bytes([192, 168, 20, 1])


def test_snippet_advertises_only_enabled_zone_tags():
    body = render_dnsmasq_encrypted_dns_snippet(
        [
            ZoneDiscovery("trusted", "192.168.1.1", doh=True),
            ZoneDiscovery("iot", "192.168.1.1", doq=True),
            ZoneDiscovery("guest", "192.168.1.1"),
        ],
        adn="gadnet",
        doh_port=443,
        dohpath="/dns-query",
        doq_port=853,
    )
    lines = [ln for ln in body.splitlines() if ln.startswith("dhcp-option-force=")]
    assert len(lines) == 2
    assert lines[0].startswith("dhcp-option-force=tag:zone_trusted,162,")
    assert lines[1].startswith("dhcp-option-force=tag:zone_iot,162,")
    assert "zone_guest" not in body
    assert "145," not in body
    hex_value = lines[0].split(",", 2)[2]
    (inst,) = _parse_instances(bytes.fromhex(hex_value.replace(":", "")))
    assert inst["params"][1] == b"\x02h2"


def test_snippet_with_nothing_enabled_keeps_header_only():
    body = render_dnsmasq_encrypted_dns_snippet(
        [], adn="gadnet", doh_port=443, dohpath="/dns-query", doq_port=853
    )
    assert "dhcp-option" not in body
    assert "discovery disabled" in body


def test_write_snippet_is_idempotent(tmp_path):
    path = tmp_path / "encrypted-dns.conf"
    content = render_dnsmasq_encrypted_dns_snippet(
        [ZoneDiscovery("trusted", "192.168.20.1", doh=True)],
        adn="gadnet",
        doh_port=443,
        dohpath="/dns-query",
        doq_port=853,
    )
    assert write_dnsmasq_encrypted_dns_snippet(path, content) is True
    assert write_dnsmasq_encrypted_dns_snippet(path, content) is False
    assert write_dnsmasq_encrypted_dns_snippet(path, content + "# x\n") is True
    assert b"\r" not in path.read_bytes()


def test_svcb_local_data_emits_zone_and_record():
    directives = build_svcb_local_data("gadnet.local", 443, "/dns-query")
    assert directives[0] == 'local-zone: "_dns.resolver.arpa." transparent'
    assert directives[1] == (
        'local-data: "_dns.resolver.arpa. 3600 IN SVCB 1 gadnet.local. '
        'alpn=h2 port=443 dohpath=/dns-query{?dns}"'
    )


def test_ddr_local_data_doq_only_and_none():
    doq_only = build_ddr_local_data(
        "gadnet", doh_port=None, dohpath="/dns-query", doq_port=853
    )
    assert doq_only == [
        'local-zone: "_dns.resolver.arpa." transparent',
        'local-data: "_dns.resolver.arpa. 3600 IN SVCB 2 gadnet. alpn=doq port=853"',
    ]
    assert (
        build_ddr_local_data("gadnet", doh_port=None, dohpath="/q", doq_port=None) == []
    )
