from __future__ import annotations

from types import SimpleNamespace

from api.network.printing.firewall_extension import (
    _emit_pinhole_nft,
    _emit_pinhole_rules_v4,
)


def _printer(mac: str, ip: str | None = "192.168.30.7"):
    return SimpleNamespace(device_mac=mac, current_ip=ip, device_name=f"p-{mac}")


def _consumer(mac: str):
    return SimpleNamespace(device_mac=mac, current_ip=None, device_name=f"c-{mac}")


def _mac_source(rule: list[str]) -> str | None:
    if "--mac-source" in rule:
        return rule[rule.index("--mac-source") + 1]
    return None


def test_privacy_forward_accept_keyed_on_consumer_mac():
    printer_mac = "aa:bb:cc:dd:ee:01"
    consumer_mac = "11:22:33:44:55:66"
    rules = _emit_pinhole_rules_v4(
        mode="privacy",
        targets=[_printer(printer_mac)],
        consumers=[_consumer(consumer_mac)],
        pinhole_ports=["631", "9100", "443"],
    )
    forward = [r for r in rules if "ACCEPT" in r and "--dport" in r]
    assert len(forward) == 3
    for r in forward:
        assert _mac_source(r) == consumer_mac
        assert r[r.index("-d") + 1] == "192.168.30.7"
    ret = [r for r in rules if "ESTABLISHED,RELATED" in r]
    assert len(ret) == 1
    assert _mac_source(ret[0]) == printer_mac
    assert rules[-1] == ["-j", "RETURN"]


def test_privacy_two_consumers_two_ports_emits_cartesian():
    rules = _emit_pinhole_rules_v4(
        mode="privacy",
        targets=[_printer("aa:bb:cc:dd:ee:01")],
        consumers=[_consumer("11:11:11:11:11:11"), _consumer("22:22:22:22:22:22")],
        pinhole_ports=["631", "9100"],
    )
    forward = [r for r in rules if "ACCEPT" in r and "--dport" in r]
    assert len(forward) == 4


def test_privacy_no_consumers_opens_no_forward():
    rules = _emit_pinhole_rules_v4(
        mode="privacy",
        targets=[_printer("aa:bb:cc:dd:ee:01")],
        consumers=[],
        pinhole_ports=["631"],
    )
    forward = [r for r in rules if "ACCEPT" in r and "--dport" in r]
    assert forward == []


def test_privacy_skips_targets_without_ip():
    rules = _emit_pinhole_rules_v4(
        mode="privacy",
        targets=[_printer("aa:bb:cc:dd:ee:01", ip=None)],
        consumers=[_consumer("11:22:33:44:55:66")],
        pinhole_ports=["631"],
    )
    assert rules == [["-j", "RETURN"]]


def test_audit_emits_only_terminator():
    rules = _emit_pinhole_rules_v4(
        mode="audit",
        targets=[_printer("aa:bb:cc:dd:ee:01")],
        consumers=[_consumer("11:22:33:44:55:66")],
        pinhole_ports=["631"],
    )
    assert rules == [["-j", "RETURN"]]


def test_disabled_emits_only_terminator():
    rules = _emit_pinhole_rules_v4(
        mode="disabled",
        targets=[_printer("aa:bb:cc:dd:ee:01")],
        consumers=[_consumer("11:22:33:44:55:66")],
        pinhole_ports=["631"],
    )
    assert rules == [["-j", "RETURN"]]


def _nft(ip: str) -> dict[str, list[str]]:
    return _emit_pinhole_nft(
        mode="privacy",
        targets=[_printer("aa:bb:cc:dd:ee:01", ip=ip)],
        consumers=[_consumer("11:22:33:44:55:66")],
        pinhole_ports=["631"],
    )


def test_nft_rules_follow_the_family_of_the_printer():
    v4, v6 = _nft("192.168.30.7"), _nft("fd12::7")
    assert v4["ipv6"] == [] and v6["ipv4"] == []
    for rules, daddr in (
        (v4["ipv4"], "ip daddr 192.168.30.7"),
        (v6["ipv6"], "ip6 daddr fd12::7"),
    ):
        forward = [r for r in rules if r.startswith(daddr)]
        assert len(forward) == 1
        assert "11:22:33:44:55:66" in forward[0]
        assert "aa:bb:cc:dd:ee:01" not in forward[0]
