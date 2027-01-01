from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from api.network.ports import failover, service, store, wan_switch, watcher
from api.network.ports import zones as zones_mod
from api.network.ports.inventory import Port

from .test_ports_core import WAN, FakeDB, _port, env  # noqa: F401

ZONES = {"iot": {"id": "iot", "name": "IoT", "bridge": "br-iot", "vlan_id": 30}}


def _in_flight(env: dict[str, Any]) -> None:
    env["db"].data[store.WAN_SWITCH_KEY] = {
        "nonce": "n",
        "finished": False,
        "deadline": store.now() + 100,
    }


@pytest.mark.asyncio
async def test_role_change_refused_while_a_wan_switch_runs(env) -> None:
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    _in_flight(env)
    for role in ("lan", "off", "trunk", "wan", "wan2"):
        with pytest.raises(service.PortRoleError) as err:
            await service.set_role("aa:aa:aa:aa:aa:02", role)
        assert err.value.code == "ports.error.wan_switch_in_progress"
        assert err.value.status == 409
    assert env["pins"] == "" and env["switches"] == []


@pytest.mark.asyncio
async def test_trunk_settings_and_failover_refused_while_a_wan_switch_runs(
    env, monkeypatch
) -> None:
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02", master="br-lan")]
    monkeypatch.setattr(zones_mod, "vlan_mode", lambda: True)
    monkeypatch.setattr(zones_mod, "zones", lambda: dict(ZONES))
    _in_flight(env)
    with pytest.raises(service.PortRoleError) as err:
        await service.set_trunk("aa:aa:aa:aa:aa:02", native="lan", tagged={"iot": None})
    assert err.value.code == "ports.error.wan_switch_in_progress"
    with pytest.raises(service.PortRoleError) as err:
        await service.add_tagged_zone("aa:aa:aa:aa:aa:02", "iot")
    assert err.value.code == "ports.error.wan_switch_in_progress"
    with pytest.raises(service.PortRoleError) as err:
        await service.update_settings("aa:aa:aa:aa:aa:02", mtu=1400)
    assert err.value.code == "ports.error.wan_switch_in_progress"
    with pytest.raises(service.PortRoleError) as err:
        await service.set_failover_settings(failover.FailoverSettings())
    assert err.value.code == "ports.error.wan_switch_in_progress"
    with pytest.raises(service.PortRoleError) as err:
        await service.precheck_segment(
            "aa:aa:aa:aa:aa:02", zone_id="cam", vlan_id=40, mode="access"
        )
    assert err.value.code == "ports.error.wan_switch_in_progress"


@pytest.mark.asyncio
async def test_a_label_is_not_held_back_by_a_wan_switch(env) -> None:
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    _in_flight(env)
    result = await service.update_settings("aa:aa:aa:aa:aa:02", name="Office")
    assert result["changed"]["label"] == {"name": "Office"}


@pytest.mark.asyncio
async def test_public_switch_says_when_keep_is_possible(tmp_path, monkeypatch) -> None:
    db = FakeDB()
    monkeypatch.setattr(wan_switch, "db", db)
    monkeypatch.setattr(wan_switch, "deadline_path", lambda: tmp_path / "dl")
    monkeypatch.setattr(wan_switch, "IS_WINDOWS", False)
    monkeypatch.setattr(wan_switch, "IS_DEVELOPMENT", False)
    db.data[store.WAN_SWITCH_KEY] = {
        "nonce": "n1",
        "deadline": store.now() + 200,
        "finished": False,
        "confirmed": False,
        "target_name": "eth1",
    }
    assert service._public_switch(await wan_switch.current())["waiting"] is False
    (tmp_path / "dl").write_text(
        f"NONCE=n1\nDEADLINE={store.now() + 100}\n", encoding="utf-8"
    )
    assert service._public_switch(await wan_switch.current())["waiting"] is True


@pytest.mark.asyncio
async def test_early_keep_answers_409(monkeypatch) -> None:
    from api.admin.routes import ports

    async def not_ready() -> Any:
        raise wan_switch.WanSwitchNotReady("not yet")

    monkeypatch.setattr(ports.wan_switch, "confirm", not_ready)
    with pytest.raises(HTTPException) as err:
        await ports.confirm_wan_switch(current_user=SimpleNamespace(username="boss"))
    assert err.value.status_code == 409
    assert err.value.detail["code"] == "ports.error.switch_not_ready"


UNAPPROVED = {
    "WAN_IFACE": "eth1",
    "WAN_STATE": "carrier-unapproved",
    "WAN_MAC": "aa:aa:aa:aa:aa:02",
}


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ["lan", "off"])
async def test_unapproved_uplink_can_be_given_back(env, role: str) -> None:
    env["roles"] = dict(UNAPPROVED)
    env["ports"] = [_port("eth1", "aa:aa:aa:aa:aa:02")]
    result = await service.set_role("aa:aa:aa:aa:aa:02", role)
    assert result == {"applied": True, "restart_required": True, "wan_switch": None}
    assert store.parse_pins(env["pins"]) == {"aa:aa:aa:aa:aa:02": role}
    assert ("link", "set", "eth1", "down") in env["ip"]
    assert env["switches"] == []
    assert service.wan_unapproved(env["roles"], store.read_pins()) is False
    row = (await _overview(env))["ports"][0]
    assert row["wan_release_pending"] is True and row["unapproved_wan"] is False


@pytest.mark.asyncio
async def test_unapproved_uplink_takes_no_bridge_role_by_a_trunk(env) -> None:
    env["roles"] = dict(UNAPPROVED)
    env["ports"] = [_port("eth1", "aa:aa:aa:aa:aa:02")]
    with pytest.raises(service.PortRoleError) as err:
        await service.set_role("aa:aa:aa:aa:aa:02", "trunk")
    assert err.value.code == "ports.error.wan_needs_replacement"


@pytest.mark.asyncio
async def test_an_approved_wan_still_needs_a_replacement(env) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:01=wan"
    env["roles"] = {"WAN_IFACE": "eth0", "WAN_STATE": "carrier+dhcp+inet"}
    env["ports"] = [WAN]
    with pytest.raises(service.PortRoleError) as err:
        await service.set_role(WAN.mac, "lan")
    assert err.value.code == "ports.error.wan_needs_replacement"


@pytest.mark.asyncio
async def test_approve_branch_does_not_fire_on_a_promoted_spare(env) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:09=wan aa:aa:aa:aa:aa:02=wan2"
    env["roles"] = {"WAN_IFACE": "eth1", "WAN_STATE": "standby-promoted"}
    env["ports"] = [_port("eth1", "aa:aa:aa:aa:aa:02")]
    result = await service.set_role("aa:aa:aa:aa:aa:02", "wan")
    assert result["applied"] is False
    ((pins, kwargs),) = env["switches"]
    assert pins == {"aa:aa:aa:aa:aa:02": "wan", "aa:aa:aa:aa:aa:09": "off"}
    assert kwargs["target_name"] == "eth1"
    assert env["pins"] == "aa:aa:aa:aa:aa:09=wan aa:aa:aa:aa:aa:02=wan2"


@pytest.mark.asyncio
async def test_promoted_spare_takes_no_other_role(env) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:09=wan aa:aa:aa:aa:aa:02=wan2"
    env["roles"] = {"WAN_IFACE": "eth1", "WAN_STATE": "standby-promoted"}
    env["ports"] = [_port("eth1", "aa:aa:aa:aa:aa:02")]
    with pytest.raises(service.PortRoleError) as err:
        await service.set_role("aa:aa:aa:aa:aa:02", "lan")
    assert err.value.code == "ports.error.standby_active"
    assert env["switches"] == []


async def _overview(env: dict[str, Any]) -> dict[str, Any]:
    import api.network.ports.service as svc

    orig = svc.unsupported_adapters
    svc.unsupported_adapters = list  # type: ignore[assignment]
    try:
        return await svc.overview()
    finally:
        svc.unsupported_adapters = orig


@pytest.mark.asyncio
async def test_spare_to_lan_with_a_small_mtu_is_refused(env) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=wan2"
    env["conf"]["PORT_LINK_SETTINGS"] = "aa:aa:aa:aa:aa:02=mtu:1200"
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    assert service._stored_mtu("aa:aa:aa:aa:aa:02") == 1200
    with pytest.raises(service.PortRoleError) as err:
        await service.set_role("aa:aa:aa:aa:aa:02", "lan")
    assert err.value.code == "ports.error.mtu_too_small_for_lan"
    assert env["switches"] == []
    await service.set_role("aa:aa:aa:aa:aa:02", "wan2")
    assert len(env["switches"]) == 1


@pytest.mark.asyncio
async def test_spare_to_a_second_vlan_base_is_refused(env) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=wan2"
    env["roles"] = {"WAN_IFACE": "eth0", "TRUNK_INTERFACE": "eth2"}
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    with pytest.raises(service.PortRoleError) as err:
        await service.set_role("aa:aa:aa:aa:aa:02", "trunk")
    assert err.value.code == "ports.error.trunk_base_taken"
    assert env["switches"] == []


@pytest.mark.asyncio
async def test_flapping_uplink_is_reapplied_with_back_off(env, monkeypatch) -> None:
    clock = {"t": 2_000_000}
    monkeypatch.setattr(store, "now", lambda: clock["t"])
    env["pins"] = "aa:aa:aa:aa:aa:01=wan"
    env["roles"] = {"WAN_IFACE": "eth0", "WAN_MAC": "aa:aa:aa:aa:aa:01"}

    def plug(ifindex: int) -> None:
        env["ports"] = [
            Port(
                name="eth0",
                mac="aa:aa:aa:aa:aa:01",
                bus="usb",
                carrier=True,
                ifindex=ifindex,
            )
        ]

    async def unplug_and_back(ifindex: int) -> None:
        env["ports"] = []
        await watcher.tick()
        plug(ifindex)
        await watcher.tick()

    await unplug_and_back(10)
    assert len(env["switches"]) == 1
    clock["t"] += 10
    await unplug_and_back(11)
    assert len(env["switches"]) == 1
    clock["t"] += watcher.UPLINK_REAPPLY_MIN_SECONDS
    await watcher.tick()
    assert len(env["switches"]) == 2
    clock["t"] += 10
    await unplug_and_back(12)
    clock["t"] += watcher.UPLINK_REAPPLY_MIN_SECONDS + 1
    await watcher.tick()
    assert len(env["switches"]) == 2
    clock["t"] += watcher.UPLINK_REAPPLY_MIN_SECONDS
    await watcher.tick()
    assert len(env["switches"]) == 3


@pytest.mark.asyncio
async def test_recorded_wan_without_a_wan_pin_is_not_reapplied(env) -> None:
    env["pins"] = ""
    env["roles"] = {"WAN_IFACE": "eth0", "WAN_MAC": "aa:aa:aa:aa:aa:01"}
    env["ports"] = []
    await watcher.tick()
    env["ports"] = [
        Port(name="eth0", mac="aa:aa:aa:aa:aa:01", bus="usb", carrier=True, ifindex=4)
    ]
    await watcher.tick()
    assert env["switches"] == []


@pytest.mark.asyncio
async def test_uplink_reapply_holds_the_mutation_lock_and_reads_fresh_pins(
    env, monkeypatch
) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:01=wan"
    env["roles"] = {"WAN_IFACE": "eth0", "WAN_MAC": "aa:aa:aa:aa:aa:01"}
    env["ports"] = []
    await watcher.tick()
    seen: list[Any] = []

    async def start(pins: Any, **kwargs: Any) -> dict[str, Any]:
        seen.append((service._mutation_lock.locked(), dict(pins)))
        return {"finished": False}

    monkeypatch.setattr(service.wan_switch, "start", start)
    env["ports"] = [
        Port(name="eth0", mac="aa:aa:aa:aa:aa:01", bus="usb", carrier=True, ifindex=5)
    ]
    original = store.read_pins

    def read_pins() -> dict[str, str]:
        pins = original()
        if service._mutation_lock.locked():
            pins["aa:aa:aa:aa:aa:03"] = "lan"
        return pins

    monkeypatch.setattr(store, "read_pins", read_pins)
    await watcher.tick()
    ((locked, pins),) = seen
    assert locked is True
    assert pins == {"aa:aa:aa:aa:aa:01": "wan", "aa:aa:aa:aa:aa:03": "lan"}


@pytest.mark.asyncio
async def test_concurrent_starts_launch_one_helper(monkeypatch) -> None:
    class SlowDB(FakeDB):
        async def get(self, key: str) -> Any:
            await asyncio.sleep(0)
            return await super().get(key)

    db = SlowDB()
    monkeypatch.setattr(wan_switch, "db", db)
    monkeypatch.setattr(wan_switch, "IS_DEVELOPMENT", True)

    async def one() -> Any:
        return await wan_switch.start(
            {"aa:aa:aa:aa:aa:01": "wan"},
            target_name="eth0",
            target_mac="aa:aa:aa:aa:aa:01",
            previous_name="eth0",
            auto_confirm=True,
        )

    results = await asyncio.gather(one(), one(), return_exceptions=True)
    errors = [r for r in results if isinstance(r, wan_switch.WanSwitchError)]
    assert len(errors) == 1


@pytest.mark.asyncio
async def test_segment_precheck_refuses_before_any_zone(env, monkeypatch) -> None:
    monkeypatch.setattr(zones_mod, "vlan_mode", lambda: True)
    monkeypatch.setattr(zones_mod, "zones", lambda: dict(ZONES))
    monkeypatch.setattr(service, "resolve_vlan_base_interface", lambda: "")
    env["pins"] = "aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=lan"
    env["ports"] = [
        WAN,
        _port("eth1", "aa:aa:aa:aa:aa:02", master="br-lan"),
        _port("eth2", "bb:bb:bb:aa:aa:02"),
    ]
    with pytest.raises(service.PortRoleError) as err:
        await service.precheck_segment(
            WAN.mac, zone_id="cam", vlan_id=40, mode="access"
        )
    assert err.value.code == "ports.error.wan_needs_replacement"

    env["conf"]["PORT_LINK_SETTINGS"] = "aa:aa:aa:aa:aa:02=mtu:1200"
    with pytest.raises(service.PortRoleError) as err:
        await service.precheck_segment(
            "aa:aa:aa:aa:aa:02", zone_id="cam", vlan_id=40, mode="trunk"
        )
    assert err.value.code == "ports.error.mtu_too_small_for_lan"
    env["conf"].pop("PORT_LINK_SETTINGS")

    env["conf"]["PORT_TRUNK_CONFIG"] = "bb:bb:bb:aa:aa:02=native:none;tagged:iot/40"
    with pytest.raises(service.PortRoleError) as err:
        await service.precheck_segment(
            "aa:aa:aa:aa:aa:02", zone_id="cam", vlan_id=40, mode="trunk"
        )
    assert err.value.code == "ports.error.subif_collision"

    monkeypatch.setattr(service, "port_of_client", lambda bridge, ip: "eth1")
    with pytest.raises(service.PortRoleError) as err:
        await service.precheck_segment(
            "aa:aa:aa:aa:aa:02",
            zone_id="cam",
            vlan_id=41,
            mode="access",
            client_ip="192.0.2.5",
        )
    assert err.value.code == "ports.error.admin_port_move"
    port = await service.precheck_segment(
        "aa:aa:aa:aa:aa:02",
        zone_id="cam",
        vlan_id=41,
        mode="trunk",
        client_ip="192.0.2.5",
    )
    assert port.name == "eth1"


def _segment_route(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    from api.admin.routes import ports
    from api.admin.routes import zones as zone_routes

    seen: dict[str, Any] = {"created": [], "prechecked": 0}

    class _Audit:
        async def log_event(self, event: str, **kwargs: Any) -> str:
            return "id"

    async def nothing(*_a: Any, **_k: Any) -> None:
        return None

    async def precheck(mac: str, **kwargs: Any) -> Any:
        seen["prechecked"] += 1
        return SimpleNamespace(name="eth2", mac=mac)

    async def create(request: Any, **_k: Any) -> Any:
        seen["created"].append(request)
        return (
            SimpleNamespace(
                zone_id=request.zone_id,
                zone_name=request.zone_name,
                vlan_id=request.vlan_id,
                subnet=request.subnet,
                bridge_name=f"br-{request.zone_id}",
            ),
            None,
        )

    monkeypatch.setattr(ports, "audit_logger", _Audit())
    monkeypatch.setattr(ports, "_require_fresh_proof", nothing)
    monkeypatch.setattr(ports, "get_client_ip", lambda request: "192.0.2.5")
    monkeypatch.setattr(ports.service, "precheck_segment", precheck)
    monkeypatch.setattr(zone_routes, "_enforce_zone_rate_limit", nothing)
    monkeypatch.setattr(zone_routes, "create_zone_from_request", create)
    return seen


@pytest.mark.asyncio
async def test_segment_with_a_dhcp_range_outside_the_subnet_is_422(monkeypatch) -> None:
    from api.admin.routes import ports

    seen = _segment_route(monkeypatch)
    body = ports.PortSegmentRequest(
        zone_id="cam",
        zone_name="Cameras",
        vlan_id=40,
        subnet="192.168.40.0/24",
        dhcp_range_start="192.168.41.100",
        dhcp_range_end="192.168.41.200",
    )
    with pytest.raises(HTTPException) as err:
        await ports.create_port_segment(
            "aa:bb:cc:dd:ee:ff",
            body,
            SimpleNamespace(),
            current_user=SimpleNamespace(username="boss"),
        )
    assert err.value.status_code == 422
    assert seen["created"] == [] and seen["prechecked"] == 0


@pytest.mark.asyncio
async def test_segment_on_a_spare_port_reports_the_helper_run(monkeypatch) -> None:
    from api.admin.routes import ports

    seen = _segment_route(monkeypatch)

    async def set_role(mac: str, role: str, **kwargs: Any) -> dict[str, Any]:
        return {
            "applied": False,
            "restart_required": False,
            "wan_switch": {"target_name": "eth0"},
        }

    monkeypatch.setattr(ports.service, "set_role", set_role)
    body = ports.PortSegmentRequest(
        zone_id="cam",
        zone_name="Cameras",
        vlan_id=40,
        subnet="192.168.40.0/24",
        dhcp_range_start="192.168.40.100",
        dhcp_range_end="192.168.40.200",
        subnet_v6="fd12:3456:789a:28::/64",
        gateway_v6="fd12:3456:789a:28::1",
        ipv6_enabled=True,
    )
    result = await ports.create_port_segment(
        "aa:bb:cc:dd:ee:ff",
        body,
        SimpleNamespace(),
        current_user=SimpleNamespace(username="boss"),
    )
    assert result.applied is False
    assert result.wan_switch == {"target_name": "eth0"}
    (created,) = seen["created"]
    assert created.subnet_v6 == "fd12:3456:789a:28::/64"
    assert created.gateway_v6 == "fd12:3456:789a:28::1" and created.ipv6_enabled


def _allow_wan_interface(env: dict[str, Any], monkeypatch) -> None:
    def set_value(key: str, value: str) -> None:
        if key == "PORT_ROLE_PINS":
            env["pins"] = value
        else:
            env["conf"][key] = value

    monkeypatch.setattr(store, "_set_system_value", set_value)


@pytest.mark.asyncio
async def test_first_seeding_takes_ports_held_back_before_it(env, monkeypatch) -> None:
    _allow_wan_interface(env, monkeypatch)
    monkeypatch.setattr(service, "_setup_marker_age", lambda: 600.0)
    env["pins"] = "aa:aa:aa:aa:aa:01=wan"
    env["roles"] = {"WAN_IFACE": "eth0", "PENDING_INTERFACES": "eth1"}
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    await watcher.tick()
    assert store.parse_pins(env["pins"])["aa:aa:aa:aa:aa:02"] == "lan"
    assert ("link", "set", "eth1", "master", "br-lan") in env["ip"]


@pytest.mark.asyncio
async def test_first_seeding_does_not_approve_after_the_window(
    env, monkeypatch
) -> None:
    _allow_wan_interface(env, monkeypatch)
    monkeypatch.setattr(service, "_setup_marker_age", lambda: 30 * 86400.0)
    env["pins"] = "aa:aa:aa:aa:aa:01=wan"
    env["roles"] = {"WAN_IFACE": "eth0", "PENDING_INTERFACES": "eth1"}
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    await service.seed_pins_if_needed()
    assert "aa:aa:aa:aa:aa:02" not in store.parse_pins(env["pins"])


@pytest.mark.asyncio
async def test_first_seeding_skips_an_announced_port(env, monkeypatch) -> None:
    _allow_wan_interface(env, monkeypatch)
    monkeypatch.setattr(service, "_setup_marker_age", lambda: 600.0)
    env["db"].data[store.STATE_KEY] = {"aa:aa:aa:aa:aa:02": {"notified": 1}}
    env["pins"] = "aa:aa:aa:aa:aa:01=wan"
    env["roles"] = {"WAN_IFACE": "eth0", "PENDING_INTERFACES": "eth1"}
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    await service.seed_pins_if_needed()
    assert "aa:aa:aa:aa:aa:02" not in store.parse_pins(env["pins"])


@pytest.mark.asyncio
async def test_later_seeding_never_takes_pending_ports(env, monkeypatch) -> None:
    _allow_wan_interface(env, monkeypatch)
    monkeypatch.setattr(service, "_setup_marker_age", lambda: 600.0)
    env["conf"]["PORT_PINS_SEEDED"] = "true"
    env["pins"] = "aa:aa:aa:aa:aa:01=wan"
    env["roles"] = {"WAN_IFACE": "eth0", "PENDING_INTERFACES": "eth1"}
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    await service.seed_pins_if_needed()
    assert "aa:aa:aa:aa:aa:02" not in store.parse_pins(env["pins"])


@pytest.mark.asyncio
async def test_seeding_clears_the_legacy_wan_name(env, monkeypatch) -> None:
    _allow_wan_interface(env, monkeypatch)
    env["conf"]["WAN_INTERFACE"] = "eth0"
    env["ports"] = [WAN]
    await service.seed_pins_if_needed()
    assert store.parse_pins(env["pins"]) == {"aa:aa:aa:aa:aa:01": "wan"}
    assert env["conf"]["WAN_INTERFACE"] == ""


@pytest.mark.asyncio
async def test_seeding_keeps_the_legacy_name_without_a_wan_pin(
    env, monkeypatch
) -> None:
    _allow_wan_interface(env, monkeypatch)
    env["conf"]["WAN_INTERFACE"] = "eth0"
    env["roles"] = dict(UNAPPROVED)
    env["ports"] = [_port("eth1", "aa:aa:aa:aa:aa:02")]
    await service.seed_pins_if_needed()
    assert env["conf"]["WAN_INTERFACE"] == "eth0"


@pytest.mark.asyncio
async def test_watcher_pass_keeps_a_dismiss_made_meanwhile(env) -> None:
    db = env["db"]
    base = {"aa:aa:aa:aa:aa:02": {"first_seen": 1, "last_seen": 1}}
    db.data[store.STATE_KEY] = {
        "aa:aa:aa:aa:aa:02": {"first_seen": 1, "last_seen": 1, "dismissed": True},
        "aa:aa:aa:aa:aa:03": {"first_seen": 5},
    }
    ours = {
        "aa:aa:aa:aa:aa:02": {"first_seen": 1, "last_seen": 9, "notified": 9},
        "aa:aa:aa:aa:aa:04": {"first_seen": 9},
    }
    await store.merge_state(base, ours)
    saved = db.data[store.STATE_KEY]
    assert saved["aa:aa:aa:aa:aa:02"]["dismissed"] is True
    assert saved["aa:aa:aa:aa:aa:02"]["notified"] == 9
    assert "aa:aa:aa:aa:aa:03" in saved and "aa:aa:aa:aa:aa:04" in saved


@pytest.mark.asyncio
async def test_watcher_pass_does_not_resurrect_a_forgotten_entry(env) -> None:
    db = env["db"]
    base = {"aa:aa:aa:aa:aa:02": {"first_seen": 1}}
    db.data[store.STATE_KEY] = {}
    await store.merge_state(base, {"aa:aa:aa:aa:aa:02": {"first_seen": 1, "x": 2}})
    assert db.data[store.STATE_KEY] == {}


@pytest.mark.asyncio
async def test_add_tagged_zone_reads_and_writes_under_the_lock(monkeypatch) -> None:
    seen: list[bool] = []

    async def inner(mac: str, **kwargs: Any) -> dict[str, Any]:
        seen.append(service._mutation_lock.locked())
        return {"applied": True, "trunk": {}, "changes": []}

    monkeypatch.setattr(service, "_set_trunk_locked", inner)
    monkeypatch.setattr(store, "read_conf", lambda key: "")
    monkeypatch.setattr(store, "read_pins", dict)
    await service.add_tagged_zone("aa:aa:aa:aa:aa:02", "iot")
    assert seen == [True]


@pytest.mark.asyncio
async def test_zone_deleted_meanwhile_is_not_pinned(env, monkeypatch) -> None:
    monkeypatch.setattr(zones_mod, "vlan_mode", lambda: True)
    monkeypatch.setattr(service, "resolve_vlan_base_interface", lambda: "")
    calls = {"n": 0}

    def zones() -> dict[str, Any]:
        calls["n"] += 1
        return dict(ZONES) if calls["n"] == 1 else {}

    monkeypatch.setattr(zones_mod, "zones", zones)
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    with pytest.raises(service.PortRoleError) as err:
        await service.set_role("aa:aa:aa:aa:aa:02", "zone", zone_id="iot")
    assert err.value.code == "ports.error.no_zone"
    assert env["pins"] == ""


class _ProofDB:
    def __init__(self, value: Any) -> None:
        self.value = value

    async def get(self, key: str) -> Any:
        expected = "webauthn:session-proof:boss:proof-session:proof-login:admin"
        return self.value if key == expected else None


def _switch_env(monkeypatch, *, admin_port: str | None, switch_port: str | None):
    from api.admin.routes import switch as switch_routes
    from api.auth import fresh_proof
    from api.security.manager import security_manager

    monkeypatch.setattr(
        security_manager,
        "validate_jwt_token",
        AsyncMock(
            return_value={
                "type": "access",
                "username": "boss",
                "sid": "proof-session",
                "auth_proof_id": "proof-login",
            }
        ),
    )

    calls: list[Any] = []

    class _Orch:
        async def get_all_switches(self) -> list[Any]:
            return [SimpleNamespace(mac="AA:BB:CC:00:00:01", ip="192.168.1.2")]

        async def set_device_port_vlan(self, mac: str, port: int, vid: int) -> bool:
            calls.append((mac, port, vid))
            return True

        async def resolve_uplink(self, mac: str) -> Any:
            from api.network.switch.orchestrator import UplinkState

            return UplinkState(detected=24)

    async def attachment(ip: str | None) -> Any:
        found = switch_port if ip == "192.168.1.2" else admin_port
        return service.AdminAttachment(found, "br-lan") if found else None

    monkeypatch.setattr(switch_routes, "switch_orchestrator", _Orch())
    monkeypatch.setattr(
        switch_routes, "access_vlan_refusal", lambda _vid, *_a, **_k: None
    )
    monkeypatch.setattr(switch_routes, "get_client_ip", lambda request: "192.168.1.50")
    monkeypatch.setattr(service, "admin_attachment", attachment)
    monkeypatch.setattr(service, "household_active", lambda: True)
    monkeypatch.setattr(fresh_proof, "db", _ProofDB(str(store.now())))
    return switch_routes, calls, fresh_proof


def _http_request() -> Any:
    return SimpleNamespace(
        state=SimpleNamespace(tls_cert_verified=None),
        headers={"authorization": "Bearer proof-access-token"},
        cookies={},
    )


@pytest.mark.asyncio
async def test_switch_port_change_needs_fresh_proof(monkeypatch) -> None:
    switch_routes, calls, fresh_proof = _switch_env(
        monkeypatch, admin_port="wlan0", switch_port="eth0"
    )
    monkeypatch.setattr(fresh_proof, "db", _ProofDB(None))
    with pytest.raises(HTTPException) as err:
        await switch_routes.set_port_vlan(
            "aa:bb:cc:00:00:01",
            3,
            switch_routes.PortVlanRequest(vlan_id=30),
            _http_request(),
            current_user=SimpleNamespace(username="boss"),
        )
    assert err.value.status_code == 401
    assert err.value.detail["step_up_required"] is True
    for call in (
        switch_routes.sync_switch_vlans(
            "aa:bb:cc:00:00:01",
            _http_request(),
            current_user=SimpleNamespace(username="boss"),
        ),
        switch_routes.update_switch_credentials(
            "aa:bb:cc:00:00:01",
            switch_routes.SwitchCredentialsRequest(username="a", password="b"),
            _http_request(),
            current_user=SimpleNamespace(username="boss"),
        ),
    ):
        with pytest.raises(HTTPException) as err:
            await call
        assert err.value.status_code == 401
    assert calls == []


@pytest.mark.asyncio
async def test_switch_port_change_refused_while_the_admin_is_behind_it(
    monkeypatch,
) -> None:
    switch_routes, calls, _fp = _switch_env(
        monkeypatch, admin_port="eth0", switch_port="eth0"
    )
    with pytest.raises(HTTPException) as err:
        await switch_routes.set_port_vlan(
            "aa:bb:cc:00:00:01",
            3,
            switch_routes.PortVlanRequest(vlan_id=30),
            _http_request(),
            current_user=SimpleNamespace(username="boss"),
        )
    assert err.value.status_code == 409
    assert err.value.detail["code"] == "switch.error.admin_behind_switch"
    assert calls == []


@pytest.mark.asyncio
async def test_switch_port_change_from_wifi_is_allowed(monkeypatch) -> None:
    switch_routes, calls, _fp = _switch_env(
        monkeypatch, admin_port="wlan0", switch_port="eth0"
    )

    async def _router_port_is_a_trunk(*_a, **_k):
        return None

    monkeypatch.setattr(switch_routes, "_refuse_unrouted_vlan", _router_port_is_a_trunk)
    await switch_routes.set_port_vlan(
        "aa:bb:cc:00:00:01",
        3,
        switch_routes.PortVlanRequest(vlan_id=30),
        _http_request(),
        current_user=SimpleNamespace(username="boss"),
    )
    assert calls == [("AA:BB:CC:00:00:01", 3, 30)]
