from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

import api.core.config as config_module
from api.network.browser import firewall_extension as browser_fw
from api.network.cameras import firewall_extension as cam_fw
from api.network.firewall_push_egress import apply_push_egress_rules
from api.network.netfilter import nft
from api.network.printing import firewall_extension as printer_fw

pytestmark = pytest.mark.asyncio


class _FakeService:
    wan_interface = "eth0"


@pytest.fixture(autouse=True)
def nft_backend(monkeypatch):
    monkeypatch.setitem(config_module.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")


def _rules(text: str, chain: str) -> list[str]:
    prefix = f"add rule inet gadnet {chain} "
    return [ln[len(prefix) :] for ln in text.splitlines() if ln.startswith(prefix)]


def _dev(mac, ip=None):
    return SimpleNamespace(device_mac=mac, current_ip=ip, assignment_id=mac)


async def test_push_egress_is_one_inet_chain_bound_to_the_push_sets():
    with nft.capture() as rec:
        ok, _ = await apply_push_egress_rules(
            firewall_service=_FakeService(), enabled=True, fcm_ports=["5228", "5229"]
        )
    assert ok
    assert len(rec.scripts) == 1
    text = rec.text
    assert "add set inet gadnet G_PUSH_V4 { type ipv4_addr; flags interval;" in text
    assert "flush chain inet gadnet PUSH_EGRESS" in text
    rules = _rules(text, "PUSH_EGRESS")
    assert rules == [
        'oifname "eth0" ip daddr @G_PUSH_V4 tcp dport { 443, 5228, 5229 } '
        'counter accept comment "gadnet:push_egress"',
        'oifname "eth0" ip6 daddr @G_PUSH_V6 tcp dport { 443, 5228, 5229 } '
        'counter accept comment "gadnet:push_egress"',
    ]
    assert "jump" not in text and "return" not in text


async def test_push_egress_without_fcm_ports_still_opens_443_to_the_set():
    with nft.capture() as rec:
        await apply_push_egress_rules(
            firewall_service=_FakeService(), enabled=True, fcm_ports=["nope"]
        )
    rules = _rules(rec.text, "PUSH_EGRESS")
    assert all("tcp dport 443 counter accept" in r for r in rules)


async def test_push_egress_disabled_is_an_empty_chain():
    with nft.capture() as rec:
        ok, _ = await apply_push_egress_rules(
            firewall_service=_FakeService(), enabled=False, fcm_ports=[]
        )
    assert ok
    assert rec.text.splitlines() == [
        "add chain inet gadnet PUSH_EGRESS",
        "flush chain inet gadnet PUSH_EGRESS",
    ]


async def test_nft_failure_is_reported_not_raised():
    async def fail(op, args, stdin):
        raise nft.NftError("boom")

    nft.set_runner(fail)
    try:
        ok, msg = await apply_push_egress_rules(
            firewall_service=_FakeService(), enabled=True, fcm_ports=[]
        )
    finally:
        nft.set_runner(None)
    assert not ok and "boom" in msg


async def test_browser_only_accepts_precede_the_drop_for_the_same_macs():
    with nft.capture() as rec:
        ok, _ = await browser_fw.apply_browser_only_rules(
            firewall_service=_FakeService(),
            enabled=True,
            macs=["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"],
        )
    assert ok
    rules = _rules(rec.text, "GADNET_BROWSER_ONLY")
    assert "meta mark & 0x40000000 != 0" in rules[0] and " return " in rules[0]
    rules = rules[1:]
    src = "ether saddr { aa:bb:cc:dd:ee:01, aa:bb:cc:dd:ee:02 }"
    assert all(r.startswith(src) for r in rules)
    verdicts = [r.split(" counter ")[1].split()[0] for r in rules]
    assert verdicts[-1] == "drop" and set(verdicts[:-1]) == {"accept"}
    assert "@G_OSALLOW_V4" in rules[0] and "meta l4proto { tcp, udp }" in rules[0]
    assert "@G_OSALLOW_V6" in rules[1] and rules[1].split()[6] == "ip6"
    assert any("@G_PUSH_V4" in r and "5223" in r for r in rules)
    assert any("@G_PUSH_V6" in r for r in rules)
    assert rules[-1] == f'{src} counter drop comment "gadnet:browser_only"'


async def test_browser_only_skips_a_malformed_mac_and_empties_without_devices():
    out = browser_fw._emit_browser_only_nft(
        macs=["zz:zz", "aa:bb:cc:dd:ee:03"], os_allow_ports=["80"], fcm_ports=[]
    )
    assert "meta mark & 0x40000000 != 0" in out[0]
    assert all("ether saddr aa:bb:cc:dd:ee:03 " in r for r in out[1:])
    assert (
        browser_fw._emit_browser_only_nft(macs=[], os_allow_ports=["80"], fcm_ports=[])
        == []
    )


async def test_browser_only_disabled_flushes_and_declares_no_jump():
    with nft.capture() as rec:
        ok, _ = await browser_fw.apply_browser_only_rules(
            firewall_service=_FakeService(), enabled=False, macs=["aa:bb:cc:dd:ee:01"]
        )
    assert ok
    assert _rules(rec.text, "GADNET_BROWSER_ONLY") == []
    assert "flush chain inet gadnet GADNET_BROWSER_ONLY" in rec.text


def _zones():
    z = SimpleNamespace(
        zone_type=SimpleNamespace(value="trusted"), bridge_name="br-lan"
    )
    return {"trusted": z}


async def test_printer_privacy_keys_the_forward_rule_on_the_consumer():
    with nft.capture() as rec:
        ok, _ = await printer_fw.apply_printer_firewall_rules(
            firewall_service=_FakeService(),
            mode="privacy",
            targets=[
                _dev("aa:00:00:00:00:01", "192.168.1.40"),
                _dev("aa:00:00:00:00:02", "fd00::40"),
                _dev("aa:00:00:00:00:03", "not-an-ip"),
            ],
            consumers=[_dev("bb:00:00:00:00:01")],
            zones=_zones(),
        )
    assert ok
    assert len(rec.scripts) == 1
    rules = _rules(rec.text, "PRINTER_PINHOLE")
    assert len(rules) == 4
    fwd_v4, ret_v4, fwd_v6, ret_v6 = rules
    assert fwd_v4.startswith("ip daddr 192.168.1.40 tcp dport ")
    assert "ether saddr bb:00:00:00:00:01 counter accept" in fwd_v4
    assert "aa:00:00:00:00:01" not in fwd_v4
    assert ret_v4.startswith("ip saddr 192.168.1.40 ether saddr aa:00:00:00:00:01 ")
    assert "ct state established,related" in ret_v4
    assert fwd_v6.startswith("ip6 daddr fd00::40 ")
    assert ret_v6.startswith("ip6 saddr fd00::40 ether saddr aa:00:00:00:00:02 ")
    assert _rules(rec.text, "PRINTER_LISTEN") == []
    assert "flush chain inet gadnet PRINTER_LISTEN" in rec.text


async def test_printer_audit_listener_only_on_trusted_bridges():
    with nft.capture() as rec:
        await printer_fw.apply_printer_firewall_rules(
            firewall_service=_FakeService(),
            mode="audit",
            targets=[],
            consumers=[],
            zones=_zones(),
        )
    (rule,) = _rules(rec.text, "PRINTER_LISTEN")
    assert rule.startswith('iifname "br-lan" tcp dport ')
    assert "ct state new,established counter accept" in rule
    assert _rules(rec.text, "PRINTER_PINHOLE") == []


async def test_camera_forward_rule_is_keyed_on_the_recorder():
    with (
        nft.capture() as rec,
        patch.object(cam_fw, "recorder_discovery_from_config", return_value=True),
    ):
        ok, _ = await cam_fw.apply_camera_firewall_rules(
            firewall_service=_FakeService(),
            mode="discover",
            cameras=[_dev("cc:00:00:00:00:01", "192.168.1.60")],
            recorders=[_dev("dd:00:00:00:00:01")],
        )
    assert ok
    rules = _rules(rec.text, "CAMERA_PINHOLE")
    fwd = [r for r in rules if r.startswith("ip daddr 192.168.1.60")]
    assert len(fwd) == 1 and "ether saddr dd:00:00:00:00:01 counter accept" in fwd[0]
    assert "cc:00:00:00:00:01" not in fwd[0]
    ret = [r for r in rules if r.startswith("ip saddr 192.168.1.60")]
    assert (
        ret and "ether saddr cc:00:00:00:00:01 ct state established,related" in ret[0]
    )
    assert any("ip daddr 239.255.255.250 udp dport 3702" in r for r in rules)
    assert any("ip6 daddr ff02::c udp dport 3702" in r for r in rules)
    assert not any("oifname" in r for r in rules)


async def test_camera_disabled_is_an_empty_chain():
    with nft.capture() as rec:
        ok, _ = await cam_fw.apply_camera_firewall_rules(
            firewall_service=_FakeService(), mode="disabled", cameras=[], recorders=[]
        )
    assert ok
    assert _rules(rec.text, "CAMERA_PINHOLE") == []


async def test_legacy_iptables_config_still_uses_nft(monkeypatch):
    monkeypatch.setitem(config_module.SYSTEM_CONFIG, "FIREWALL_BACKEND", "iptables")
    calls = []

    class _Fw:
        wan_interface = "eth0"

        async def _apply_chain_rules_via_restore(self, *a, **k):
            calls.append(a)

    with nft.capture() as rec:
        ok, _ = await apply_push_egress_rules(
            firewall_service=_Fw(), enabled=True, fcm_ports=["5228"]
        )
    assert ok and rec.scripts and not calls
