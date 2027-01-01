from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from tests.nft_rules import chain
from tests.test_arp_pinning_reconcile import _FakeDb, _pinned_macs, _run, _service

from api.detection import spoof_tail as st
from api.network.zones.services import firewall_service as fs_mod
from api.network.zones.services.firewall_service import FirewallService

SWITCH_MAC = "50:c7:bf:11:22:33"
PIN_MAC = "50:c7:bf:11:22:34"
SWITCH_IP = "192.168.1.250"


def _zone(zone_id, bridge, subnet, gateway=None):
    return SimpleNamespace(
        zone_id=zone_id, bridge_name=bridge, subnet=subnet, default_gateway=gateway
    )


def _net():
    values = {}
    for zone, octet in (("ADMIN", 5), ("TRUSTED", 20)):
        values[f"{zone}_BRIDGE"] = f"br-{zone.lower()}"
        values[f"{zone}_SUBNET"] = f"192.168.{octet}.0/24"
        values[f"{zone}_GATEWAY"] = f"192.168.{octet}.1"
    return SimpleNamespace(**values)


def test_vlan_segments_follow_the_live_zones_including_custom_ones():
    svc = FirewallService(
        {
            "admin": _zone("admin", "br-admin", "192.168.5.0/24", "192.168.5.1"),
            "trusted": _zone("trusted", "br-trusted", "10.77.0.0/24"),
            "lab": _zone("lab", "br-lab", "10.99.0.0/24", "10.99.0.1"),
            "broken": _zone("broken", "br-bad name", "10.1.0.0/24"),
        }
    )
    segments = svc._vlan_segments(_net())
    assert ("br-lab", "10.99.0.0/24", "10.99.0.1") in segments
    assert ("br-trusted", "10.77.0.0/24", "10.77.0.1") in segments
    assert ("br-admin", "192.168.5.0/24", "192.168.5.1") in segments
    assert not any(seg[0] == "br-bad name" for seg in segments)
    assert not any(seg[1] == "192.168.20.0/24" for seg in segments)


def test_vlan_segments_fall_back_to_system_conf_without_zones():
    segments = FirewallService({})._vlan_segments(_net())
    assert segments == [
        ("br-admin", "192.168.5.0/24", "192.168.5.1"),
        ("br-trusted", "192.168.20.0/24", "192.168.20.1"),
    ]


class _SwitchDb(_FakeDb):
    def __init__(self, leases, registry):
        super().__init__(leases)
        self._registry = registry

    async def get(self, key):
        if key == "system:switch_registered":
            return self._registry
        return await super().get(key)


async def test_registered_switch_addresses_skip_damaged_records():
    db = _SwitchDb(
        {},
        {
            SWITCH_MAC: {
                "mac": SWITCH_MAC.upper(),
                "ip": SWITCH_IP,
                "pin_mac": PIN_MAC.upper(),
            },
            "aa:aa:aa:aa:aa:aa": {"mac": "aa:aa:aa:aa:aa:aa", "ip": "not-an-ip"},
            "bb:bb:bb:bb:bb:bb": {"mac": "bb:bb:bb:bb:bb:bb", "ip": "192.168.1.251"},
            "junk": "not a record",
        },
    )
    assert await fs_mod.registered_switch_addresses(db) == [(PIN_MAC, SWITCH_IP)]
    assert await fs_mod.registered_switches(db) == [
        (SWITCH_MAC, PIN_MAC, SWITCH_IP),
        ("bb:bb:bb:bb:bb:bb", None, "192.168.1.251"),
    ]
    assert await fs_mod.registered_switch_addresses(_FakeDb({})) == []


@pytest.mark.asyncio
async def test_a_registered_static_ip_switch_is_pinned_not_unleased():
    db = _SwitchDb(
        {}, {SWITCH_MAC: {"mac": SWITCH_MAC, "ip": SWITCH_IP, "pin_mac": PIN_MAC}}
    )
    svc = _service()
    go, rec = _run(svc, db=db)
    ok, msg = await go()
    assert ok, msg
    rules = chain(rec, "MAC_IP_PINNING")
    assert _pinned_macs(rules) == {(SWITCH_IP, PIN_MAC)}
    assert any(f"MAC_SPOOF_{fs_mod.SWITCH_PIN_ZONE}:" in r for r in rules)


@pytest.mark.asyncio
async def test_a_lease_for_the_switch_ip_still_wins():
    other = "aa:bb:cc:00:00:01"
    db = _SwitchDb(
        {other: SWITCH_IP},
        {SWITCH_MAC: {"mac": SWITCH_MAC, "ip": SWITCH_IP, "pin_mac": PIN_MAC}},
    )
    svc = _service()
    go, rec = _run(svc, db=db)
    await go()
    pins = chain(rec, "MAC_IP_PINNING")
    assert _pinned_macs(pins) == {(SWITCH_IP, other)}


async def test_refresh_infrastructure_pins_reaches_the_web_process_service():
    svc = SimpleNamespace(reconcile_mac_ip_pinning=AsyncMock(return_value=(True, "ok")))
    with patch(
        "api.network.zones.manager.zone_manager", SimpleNamespace(_firewall_svc=svc)
    ):
        assert await fs_mod.refresh_infrastructure_pins() == (True, "ok")
    with patch("api.network.zones.manager.zone_manager", None):
        ok, _msg = await fs_mod.refresh_infrastructure_pins()
    assert ok is False


def _cand(mac, src=SWITCH_IP, kind=st.KIND_UNLEASED):
    return st.SpoofCandidate(src, mac, kind, None, 0.0, 30.0, 12)


@pytest.mark.parametrize(
    ("mac", "src", "alerted"),
    [
        (SWITCH_MAC, SWITCH_IP, False),
        (PIN_MAC, SWITCH_IP, False),
        (SWITCH_MAC, "fd00::5", True),
        (None, SWITCH_IP, True),
        ("de:ad:be:ef:00:01", SWITCH_IP, True),
    ],
)
async def test_spoof_alert_skips_a_registered_switch(mac, src, alerted):
    prod = st.SpoofAlertProducer()
    svc = SimpleNamespace(_collect_lease_pins=AsyncMock(return_value={}))
    alert = AsyncMock()
    with (
        patch.object(prod, "_firewall_service", return_value=svc),
        patch.object(prod, "_alert", alert),
        patch(
            "api.network.zones.services.firewall_service.registered_switches",
            AsyncMock(return_value=[(SWITCH_MAC, PIN_MAC, SWITCH_IP)]),
        ),
    ):
        assert await prod.handle(_cand(mac, src)) is True
    assert alert.await_count == (1 if alerted else 0)
