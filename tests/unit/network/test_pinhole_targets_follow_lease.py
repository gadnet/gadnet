from __future__ import annotations

import re
from datetime import UTC, datetime

import pytest

from api.network.cameras import firewall_extension as cam_fw
from api.network.cameras import mode_manager as cam_mm
from api.network.cameras.firewall_extension import _emit_pinhole_rules
from api.network.cameras.mode_manager import CameraModeManager
from api.network.netfilter import nft
from api.network.pinhole_targets import PinholeTargetTracker, with_lease_ips
from api.network.printing.firewall_extension import _emit_pinhole_rules_v4
from api.network.zones.models import DeviceZoneAssignment

CAMERA_MAC = "aa:bb:cc:dd:ee:01"
RECORDER_MAC = "11:22:33:44:55:66"
PRINTER_MAC = "aa:bb:cc:dd:ee:02"
CONSUMER_MAC = "11:22:33:44:55:77"


def _mac_assignment(mac: str, zone_id: str, **flags) -> DeviceZoneAssignment:
    return DeviceZoneAssignment(
        assignment_id=f"{mac.replace(':', '')}_{zone_id}",
        device_mac=mac,
        device_name=f"dev-{mac}",
        zone_id=zone_id,
        assigned_by="admin",
        assigned_at=datetime.now(UTC),
        **flags,
    )


class _LeaseFirewall:

    def __init__(self, leases: dict[str, str]) -> None:
        self.leases = leases

    async def lease_ips_by_mac(self, extra_pins=None) -> dict[str, str]:
        out = {mac: ip for mac, ip, _zone in extra_pins or []}
        for mac, ip in self.leases.items():
            out.setdefault(mac, ip)
        return out


def _camera_rules(cameras, recorders):
    return _emit_pinhole_rules(
        family="ipv4",
        mode="discover",
        cameras=cameras,
        recorders=recorders,
        pinhole_ports=["554"],
        allow_recorder_discovery=False,
    )


def _accept_destinations(rules: list[list[str]]) -> list[str]:
    return [r[r.index("-d") + 1] for r in rules if "-d" in r and "ACCEPT" in r]


def test_mac_assigned_camera_alone_opens_nothing():
    cam = _mac_assignment(CAMERA_MAC, "isolation", camera_target=True)
    rec = _mac_assignment(RECORDER_MAC, "trusted", camera_recorder=True)
    assert cam.current_ip is None
    assert _accept_destinations(_camera_rules([cam], [rec])) == []


async def test_lease_address_reaches_the_camera_chain():
    cam = _mac_assignment(CAMERA_MAC, "isolation", camera_target=True)
    rec = _mac_assignment(RECORDER_MAC, "trusted", camera_recorder=True)
    fw = _LeaseFirewall({CAMERA_MAC: "192.168.30.41"})

    cams = await with_lease_ips([cam], fw)

    assert _accept_destinations(_camera_rules(cams, [rec])) == ["192.168.30.41"]
    assert cam.current_ip is None, "the stored record must not be mutated"


@pytest.mark.asyncio
async def test_supplied_live_lease_snapshot_does_not_read_it_a_second_time():
    from unittest.mock import AsyncMock

    cam = _mac_assignment(CAMERA_MAC, "isolation", camera_target=True)
    firewall = _LeaseFirewall({})
    firewall.lease_ips_by_mac = AsyncMock(side_effect=AssertionError("duplicate read"))
    targets = await with_lease_ips(
        [cam], firewall, lease_ips={CAMERA_MAC: "192.168.30.41"}
    )
    assert targets[0].current_ip == "192.168.30.41"
    assert cam.current_ip is None
    firewall.lease_ips_by_mac.assert_not_awaited()


async def test_lease_address_reaches_the_printer_chain():
    printer = _mac_assignment(PRINTER_MAC, "iot", printer_target=True)
    consumer = _mac_assignment(CONSUMER_MAC, "trusted", printer_consumer=True)
    fw = _LeaseFirewall({PRINTER_MAC: "192.168.40.9"})

    targets = await with_lease_ips([printer], fw)
    rules = _emit_pinhole_rules_v4(
        mode="privacy", targets=targets, consumers=[consumer], pinhole_ports=["631"]
    )

    assert "192.168.40.9" in _accept_destinations(rules)


async def test_lease_wins_over_a_stale_stored_address():
    cam = _mac_assignment(CAMERA_MAC, "isolation", camera_target=True)
    cam = cam.model_copy(update={"current_ip": "192.168.30.10"})
    fw = _LeaseFirewall({CAMERA_MAC: "192.168.30.41"})

    (moved,) = await with_lease_ips([cam], fw)

    assert moved.current_ip == "192.168.30.41"


async def test_uppercase_assignment_mac_still_matches_the_lease():
    cam = _mac_assignment(CAMERA_MAC.upper(), "isolation", camera_target=True)
    fw = _LeaseFirewall({CAMERA_MAC: "192.168.30.41"})

    (resolved,) = await with_lease_ips([cam], fw)

    assert resolved.current_ip == "192.168.30.41"


def test_tracker_only_asks_for_a_rebuild_when_a_target_moved():
    tracker = PinholeTargetTracker()
    cam = _mac_assignment(CAMERA_MAC, "isolation", camera_target=True)
    tracker.record([cam.model_copy(update={"current_ip": "192.168.30.41"})])

    assert not tracker.needs_rebuild(CAMERA_MAC, "192.168.30.41")
    assert tracker.needs_rebuild(CAMERA_MAC.upper(), "192.168.30.42")
    assert not tracker.needs_rebuild(RECORDER_MAC, "192.168.20.5")


def test_tracker_rebuilds_a_target_that_had_no_lease_when_last_built():
    tracker = PinholeTargetTracker()
    tracker.record([_mac_assignment(CAMERA_MAC, "isolation", camera_target=True)])

    assert tracker.needs_rebuild(CAMERA_MAC, "192.168.30.41")


class _Devices:
    def __init__(self, by_zone: dict[str, list]) -> None:
        self.by_zone = by_zone

    async def get_zone_devices(self, zone_id: str) -> list:
        return self.by_zone.get(zone_id, [])


@pytest.fixture
def camera_manager(monkeypatch):
    async def _admin() -> bool:
        return True

    async def _no_audit(*_a, **_k) -> None:
        return None

    monkeypatch.setattr(cam_mm, "is_admin_configured", _admin)
    monkeypatch.setattr(cam_mm, "_resolve_camera_mode", lambda: "discover")
    monkeypatch.setattr(cam_mm.audit_logger, "log_event", _no_audit)
    monkeypatch.setattr(cam_fw.audit_logger, "log_event", _no_audit)

    cam = _mac_assignment(CAMERA_MAC, "isolation", camera_target=True)
    rec = _mac_assignment(RECORDER_MAC, "trusted", camera_recorder=True)
    fw = _LeaseFirewall({CAMERA_MAC: "192.168.30.41"})
    manager = CameraModeManager(
        device_service=_Devices({"isolation": [cam], "trusted": [rec]}),
        firewall_service=fw,
        zones_dict={"isolation": object(), "trusted": object()},
    )
    with nft.capture() as rec:
        yield manager, rec


def _last_v4_destinations(rec: nft.Captured) -> set[str]:
    script = [s for s in rec.scripts if "CAMERA_PINHOLE" in s][-1]
    accepts = [
        line for line in script.splitlines() if " accept" in line and " daddr " in line
    ]
    assert accepts
    return set(re.findall(r"192\.168\.\d+\.\d+", "\n".join(accepts)))


async def test_camera_chain_follows_the_camera_to_its_new_lease(camera_manager):
    manager, rec = camera_manager

    ok, _ = await manager.reapply(reason="boot reconcile")
    assert ok
    assert _last_v4_destinations(rec) == {"192.168.30.41"}

    await manager.on_lease(CAMERA_MAC, "192.168.30.42")

    assert _last_v4_destinations(rec) == {"192.168.30.42"}


async def test_renewal_and_foreign_leases_do_not_rewrite_the_chain(camera_manager):
    manager, rec = camera_manager
    await manager.reapply(reason="boot reconcile")
    before = len(rec.scripts)

    await manager.on_lease(CAMERA_MAC, "192.168.30.41")
    await manager.on_lease(RECORDER_MAC, "192.168.20.99")
    await manager.on_lease("de:ad:be:ef:00:01", "192.168.1.50")

    assert len(rec.scripts) == before
