from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call

import pytest
from _cov_zones_helpers import ScanDb, make_assignment, make_zone

from api.network.zones.services import static_ip as sip

MAC = "aa:bb:cc:dd:ee:01"
OTHER = "aa:bb:cc:dd:ee:02"


@pytest.fixture
def env(monkeypatch):
    db = ScanDb()
    monkeypatch.setattr(sip, "db", db)
    monkeypatch.setattr(sip, "audit_logger", MagicMock(log_security_event=AsyncMock()))
    monkeypatch.setattr(sip, "_get_system_value", lambda k, d=None: "192.168.1.1")
    guest = make_zone(
        "guest",
        subnet="192.168.1.0/24",
        flat_mode_ip_start="192.168.1.51",
        flat_mode_ip_end="192.168.1.55",
    )
    assignment = make_assignment(MAC, zone_id="guest")
    devices = {"guest": [assignment], "trusted": []}

    def find_device(mac):
        return next(
            (
                (zone_id, device)
                for zone_id, members in devices.items()
                for device in members
                if device.device_mac == mac.lower()
            ),
            (None, None),
        )

    device_service = MagicMock(
        find_active_device_by_mac=AsyncMock(side_effect=find_device),
        save_zone_device=AsyncMock(),
    )
    manager = SimpleNamespace(
        zones={"trusted": make_zone("trusted"), "guest": guest},
        device_service=device_service,
    )
    monkeypatch.setattr("api.network.zones.manager.zone_manager", manager)
    dhcp = MagicMock(
        lease_file_holders=AsyncMock(return_value={"192.168.1.53": OTHER}),
        current_lease_ip=AsyncMock(return_value="192.168.1.54"),
        generate_flat_mode_hosts=AsyncMock(),
        reload_dnsmasq_debounced=AsyncMock(),
        release_and_remove_lease=AsyncMock(return_value=True),
        nudge_client_redhcp=AsyncMock(return_value="arp"),
    )
    monkeypatch.setattr(
        "api.network.zones.services.dhcp_service.DHCPService", lambda: dhcp
    )
    db.store["system:network_topology"] = {"mode": "flat"}
    return SimpleNamespace(
        db=db, manager=manager, dhcp=dhcp, assignment=assignment, devices=devices
    )


async def test_describe_flat_zone(env):
    env.db.store["zone_assignment:x"] = {
        "static_ip": "192.168.1.52",
        "device_mac": OTHER,
    }
    env.db.store["zone_assignment:y"] = {
        "static_ip": "192.168.1.55",
        "is_active": False,
    }
    env.db.store["zone_assignment:z"] = {"static_ip": "192.168.1.51", "device_mac": MAC}
    env.db.sets["index:zone_assignment"] = {
        b"zone_assignment:x",
        "zone_assignment:y",
        "zone_assignment:z",
        "zone_assignment:cert:S",
    }
    env.db.store["static_ip_cert:192.168.1.60"] = {}
    env.db.store["snapshot:arp_neigh"] = {
        "entries": {
            "192.168.1.55": {"mac": OTHER, "state": "REACHABLE"},
            "192.168.1.51": {"mac": OTHER, "state": "FAILED"},
            "192.168.1.70": "junk",
            "192.168.1.71": {"mac": MAC},
        }
    }
    env.assignment.static_ip = "192.168.1.52"
    state = await sip.describe(MAC)
    assert state.supported is True
    assert state.free_addresses == ["192.168.1.51", "192.168.1.54"]
    assert state.current_ip_pinnable is True
    assert state.static_ip_effective is False


async def test_fixed_address_candidates_exclude_certificate_pins_across_pages(
    env, monkeypatch
):
    scan = AsyncMock(
        side_effect=[
            (7, [b"static_ip_cert:192.168.1.51"]),
            (0, ["static_ip_cert:192.168.1.55"]),
        ]
    )
    monkeypatch.setattr(env.db, "scan", scan)

    state = await sip.describe(MAC)

    assert state.free_addresses == ["192.168.1.52", "192.168.1.54"]
    assert scan.await_args_list == [
        call(0, match="static_ip_cert:*", count=2000),
        call(7, match="static_ip_cert:*", count=2000),
    ]


async def test_describe_refusals(env, monkeypatch):
    assert (await sip.describe(OTHER)).reason == "no_zone_assignment"
    env.db.store["system:network_topology"] = {"mode": "vlan"}
    assert (await sip.describe(MAC)).reason == "vlan_mode"
    env.db.store["system:network_topology"] = {"mode": "flat"}
    env.devices["guest"] = []
    env.devices["trusted"] = [make_assignment(MAC, zone_id="trusted")]
    env.manager.zones["admin"] = make_zone("admin")
    env.devices["admin"] = []
    env.manager.zones["trusted"].dhcp_range_start = None
    state = await sip.describe(MAC)
    assert state.reason == "zone_without_range"
    env.devices["trusted"] = []
    env.devices["admin"] = [make_assignment(MAC, zone_id="admin")]
    assert (await sip.describe(MAC)).reason == "zone_admin"
    env.manager.device_service = None
    assert (await sip.describe(MAC)).reason == "no_zone_assignment"
    env.dhcp.current_lease_ip.side_effect = RuntimeError("x")
    assert await sip._current_ip(MAC) is None


async def test_zone_range_prefers_record(env):
    env.db.store["network_zone:guest"] = {
        "dhcp_range_start": "192.168.1.60",
        "dhcp_range_end": "192.168.1.61",
    }
    assert await sip.zone_range("guest") == ("192.168.1.60", "192.168.1.61")
    assert await sip.zone_range("missing") == (None, None)


async def test_pin_moves_device(env):
    result = await sip.pin(MAC, " 192.168.1.51 ", "admin")
    assert result == {
        "zone_id": "guest",
        "static_ip": "192.168.1.51",
        "previous": None,
        "current_ip": "192.168.1.54",
        "moved": True,
        "reconnect": "arp",
    }
    env.manager.device_service.save_zone_device.assert_awaited_once()
    env.dhcp.release_and_remove_lease.assert_awaited_once_with(
        MAC, lease_ip_hint="192.168.1.54", expected_ip="192.168.1.54"
    )
    env.dhcp.nudge_client_redhcp.side_effect = RuntimeError("arping")
    result = await sip.pin(MAC, "192.168.1.52", "admin")
    assert result["reconnect"] == "none"


@pytest.mark.parametrize(
    ("ip", "code"),
    [
        ("nope", "invalid_ip"),
        ("192.168.1.90", "outside_zone_range"),
        ("192.168.1.53", "address_leased"),
    ],
)
async def test_pin_refusals(env, ip, code):
    with pytest.raises(sip.StaticIpError) as err:
        await sip.pin(MAC, ip, "admin")
    assert err.value.code == code


async def test_pin_unsupported_and_vanished(env, monkeypatch):
    env.db.store["system:network_topology"] = {"mode": "vlan"}
    with pytest.raises(sip.StaticIpError) as err:
        await sip.pin(MAC, "192.168.1.51", "admin")
    assert err.value.code == "vlan_mode" and "flat" in err.value.message
    env.db.store["system:network_topology"] = {"mode": "flat"}
    real_find = sip._find_assignment
    calls = {"n": 0}

    async def find(mac):
        calls["n"] += 1
        return await real_find(mac) if calls["n"] == 1 else (None, None)

    monkeypatch.setattr(sip, "_find_assignment", find)
    with pytest.raises(sip.StaticIpError) as err:
        await sip.pin(MAC, "192.168.1.51", "admin")
    assert err.value.code == "no_zone_assignment"


async def test_unpin(env):
    assert (await sip.unpin(MAC, "admin"))["previous"] is None
    env.assignment.static_ip = "192.168.1.51"
    result = await sip.unpin(MAC, "admin")
    assert result == {"zone_id": "guest", "static_ip": None, "previous": "192.168.1.51"}
    env.dhcp.generate_flat_mode_hosts.assert_awaited_once_with("guest")
    with pytest.raises(sip.StaticIpError):
        await sip.unpin(OTHER, "admin")
    assert (
        sip._reason_text("other") == "A fixed address is not available for this device."
    )
