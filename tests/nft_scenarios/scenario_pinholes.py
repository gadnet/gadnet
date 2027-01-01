from __future__ import annotations

import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from api.network.browser.firewall_extension import apply_browser_only_rules
from api.network.cameras import firewall_extension as cam_fw
from api.network.captive_portal import setup_https_grant
from api.network.dns_filter import dnsmasq_ipset_generator as gen
from api.network.dns_filter.models import ConditionalRule, ConditionalRuleMode
from api.network.firewall_push_egress import apply_push_egress_rules
from api.network.printing.firewall_extension import apply_printer_firewall_rules

_FW = SimpleNamespace(wan_interface="eth0")


def _dev(mac: str, ip: str | None = None) -> SimpleNamespace:
    return SimpleNamespace(device_mac=mac, current_ip=ip, assignment_id=mac)


def _zone(zone_type: str, bridge: str) -> SimpleNamespace:
    return SimpleNamespace(
        zone_type=SimpleNamespace(value=zone_type), bridge_name=bridge
    )


async def _ok(coro) -> None:
    ok, msg = await coro
    if not ok:
        raise RuntimeError(msg)


async def push_egress_enabled() -> None:
    await _ok(
        apply_push_egress_rules(
            firewall_service=_FW, enabled=True, fcm_ports=["5228", "5229", "5230"]
        )
    )


async def push_egress_disabled() -> None:
    await _ok(
        apply_push_egress_rules(firewall_service=_FW, enabled=False, fcm_ports=[])
    )


async def browser_only_two_devices() -> None:
    await _ok(
        apply_browser_only_rules(
            firewall_service=_FW,
            enabled=True,
            macs=["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"],
        )
    )


async def browser_only_disabled() -> None:
    await _ok(apply_browser_only_rules(firewall_service=_FW, enabled=False, macs=[]))


async def printer_privacy() -> None:
    await _ok(
        apply_printer_firewall_rules(
            firewall_service=_FW,
            mode="privacy",
            targets=[
                _dev("aa:bb:cc:00:00:01", "192.168.1.40"),
                _dev("aa:bb:cc:00:00:02", "fd00::40"),
                _dev("aa:bb:cc:00:00:03", None),
            ],
            consumers=[_dev("aa:bb:cc:00:00:10"), _dev("aa:bb:cc:00:00:11")],
            zones={
                "t": _zone("trusted", "br-trusted"),
                "a": _zone("admin", "br-admin"),
            },
        )
    )


async def printer_audit() -> None:
    await _ok(
        apply_printer_firewall_rules(
            firewall_service=_FW,
            mode="audit",
            targets=[],
            consumers=[],
            zones={
                "t": _zone("trusted", "br-trusted"),
                "a": _zone("admin", "br-admin"),
            },
        )
    )


async def printer_disabled() -> None:
    await _ok(
        apply_printer_firewall_rules(
            firewall_service=_FW, mode="disabled", targets=[], consumers=[], zones={}
        )
    )


async def camera_preview_with_discovery() -> None:
    with patch.object(cam_fw, "recorder_discovery_from_config", return_value=True):
        await _ok(
            cam_fw.apply_camera_firewall_rules(
                firewall_service=_FW,
                mode="preview",
                cameras=[
                    _dev("aa:bb:cc:00:01:01", "192.168.1.60"),
                    _dev("aa:bb:cc:00:01:02", "fd00::60"),
                ],
                recorders=[_dev("aa:bb:cc:00:01:10")],
            )
        )


async def camera_disabled() -> None:
    await _ok(
        cam_fw.apply_camera_firewall_rules(
            firewall_service=_FW, mode="disabled", cameras=[], recorders=[]
        )
    )


async def setup_grant_and_flush() -> None:
    with (
        patch.object(setup_https_grant, "IS_WINDOWS", False),
        patch.object(setup_https_grant, "_setup_complete", return_value=False),
    ):
        if not await setup_https_grant.ensure_grant_set():
            raise RuntimeError("ensure_grant_set refused")
        if not await setup_https_grant.grant_setup_https("192.168.1.195"):
            raise RuntimeError("grant refused")
        await setup_https_grant.flush_grant_set()


async def generator_conditional_sets() -> None:
    rule = ConditionalRule(
        rule_id="deadbeef-0000-4000-8000-000000000001",
        name="banking",
        mode=ConditionalRuleMode.TRIGGERED,
        trigger_domains=["bank.example"],
        blocked_domains=["anydesk.com", "teamviewer.com"],
    )
    with tempfile.TemporaryDirectory() as tmp:
        with patch.object(gen, "DNSMASQ_IPSET_CONF", str(Path(tmp) / "c.conf")):
            await gen.sync_dnsmasq_ipsets([rule])
    v4 = gen._build_ipset_name(rule.rule_id, is_v6=False)
    if not await gen.add_ipset_member(v4, "203.0.113.9"):
        raise RuntimeError("add_ipset_member refused")


async def generator_os_allow_seed() -> None:
    await gen.warm_seed_os_allowlist_ipsets(
        [], ["17.0.0.0/8", "2620:149::/32", "192.0.2.7"]
    )


SCENARIOS = [
    ("push_egress_enabled", push_egress_enabled),
    ("push_egress_disabled", push_egress_disabled),
    ("browser_only_two_devices", browser_only_two_devices),
    ("browser_only_disabled", browser_only_disabled),
    ("printer_privacy", printer_privacy),
    ("printer_audit", printer_audit),
    ("printer_disabled", printer_disabled),
    ("camera_preview_with_discovery", camera_preview_with_discovery),
    ("camera_disabled", camera_disabled),
    ("setup_grant_and_flush", setup_grant_and_flush),
    ("generator_conditional_sets", generator_conditional_sets),
    ("generator_os_allow_seed", generator_os_allow_seed),
]
