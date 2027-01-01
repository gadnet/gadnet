from __future__ import annotations

import sys
import types
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_zones_helpers import make_zone
from _cov_zones_manager_fixture import fake_dns_filter, fake_switch, mgr  # noqa: F401

from api.core.exceptions import NetworkError, ValidationError
from api.network.zones import manager as manager_mod
from api.network.zones.models import NetworkTopology, ZoneUpdateRequest

TD = "api.network.services.topology_detector"


def _lab(**kw):
    defaults = {
        "vlan_id": 40,
        "subnet": "10.40.0.0/24",
        "interface_name": "eth1.40",
        "bridge_name": "br-lab",
        "dhcp_range_start": "10.40.0.100",
        "dhcp_range_end": "10.40.0.200",
        "inter_zone_access": {},
    }
    defaults.update(kw)
    return make_zone("lab", **defaults)


async def test_initialize_rebuilds_vlan_links_before_the_firewall(mgr, monkeypatch):
    mgr._initialized = False
    mgr._init_services_with_zones = MagicMock()
    trusted = make_zone(
        "trusted", vlan_id=10, interface_name="eth1.10", inter_zone_access={}
    )
    broken = make_zone("iot", vlan_id=30, interface_name="eth1.30")
    flat_custom = make_zone("cams", bridge_name="br-lan", interface_name="br-lan")
    mgr._persistence_svc.load_zone_configs.return_value = {
        "trusted": trusted,
        "iot": broken,
        "cams": flat_custom,
    }
    mgr._create_default_zones = AsyncMock()
    mgr._verify_zones = AsyncMock()
    mgr._start_zone_jump_reconciler = AsyncMock()
    mgr._verify_gateway_ipv6 = AsyncMock()
    mgr._interface_svc.check_interface_exists.return_value = False
    mgr._dhcp_svc.restart_dnsmasq.return_value = True
    order: list[str] = []

    async def bridge(zone):
        if zone.zone_id == "iot":
            raise RuntimeError("bridge refused")
        order.append(f"bridge:{zone.zone_id}")

    async def firewall(zone, flat_mode):
        order.append(f"fw:{zone.zone_id}")

    mgr._interface_svc.create_bridge.side_effect = bridge
    mgr._firewall_svc.create_firewall_rules_for_zone.side_effect = firewall
    monkeypatch.setattr("api.network.dns_filter.dns_filter_manager", fake_dns_filter())
    with (
        patch(
            f"{TD}.TopologyDetector.detect",
            AsyncMock(return_value=NetworkTopology.VLAN_MANAGED),
        ),
        patch(f"{TD}.TopologyMonitor", return_value=MagicMock(start=AsyncMock())),
    ):
        await mgr.initialize()

    assert mgr._initialized is True
    built = [
        c.args[0].zone_id for c in mgr._interface_svc.create_bridge.await_args_list
    ]
    assert built == ["trusted", "iot"]
    assert order.index("bridge:trusted") < order.index("fw:trusted")
    mgr._firewall_svc.ensure_ra_guard.assert_awaited_once_with("br-trusted")
    mgr._dhcp_svc.restart_dnsmasq.assert_awaited_once()


async def test_restore_is_a_no_op_when_links_exist_or_flat(mgr):
    mgr.zones["trusted"] = make_zone("trusted", vlan_id=10)
    mgr._verify_gateway_ipv6 = AsyncMock()
    mgr._interface_svc.check_interface_exists.return_value = True
    assert await mgr._restore_vlan_zone_links() == []
    mgr._interface_svc.create_bridge.assert_awaited_once()
    mgr._dhcp_svc.restart_dnsmasq.assert_not_called()

    mgr._topology = NetworkTopology.FLAT_NETWORK
    mgr._interface_svc.create_bridge.reset_mock()
    assert await mgr._restore_vlan_zone_links() == []
    mgr._interface_svc.create_bridge.assert_not_called()


async def test_restore_survives_vlan_failure_and_dhcp_failure(mgr):
    mgr.zones["trusted"] = make_zone("trusted", vlan_id=10)
    mgr._verify_gateway_ipv6 = AsyncMock()
    mgr._interface_svc.check_interface_exists.return_value = False
    mgr._interface_svc.create_vlan_interface.side_effect = RuntimeError("no base")
    mgr._regenerate_all_zone_dhcp = AsyncMock(side_effect=RuntimeError("dnsmasq"))
    missing = await mgr._restore_vlan_zone_links()
    assert missing == ["eth0.20", "br-trusted"]
    mgr._interface_svc.create_bridge.assert_awaited_once()


async def test_flat_and_back_restores_a_custom_zone(mgr):
    lab = _lab()
    mgr.zones["lab"] = lab
    mgr._topology = NetworkTopology.FLAT_NETWORK
    mgr.conf["ROUTER_SUBNET"] = "192.168.1.0/24"
    await mgr._adapt_zones_to_topology(persist=False)
    assert (lab.bridge_name, lab.subnet) == ("br-lan", "192.168.1.0/24")
    assert (lab.vlan_subnet, lab.vlan_bridge_name) == ("10.40.0.0/24", "br-lab")

    mgr._topology = NetworkTopology.VLAN_MANAGED
    await mgr._adapt_zones_to_topology(persist=False)
    assert lab.bridge_name == "br-lab"
    assert lab.interface_name == "eth1.40"
    assert lab.subnet == "10.40.0.0/24"
    assert (lab.dhcp_range_start, lab.dhcp_range_end) == ("10.40.0.100", "10.40.0.200")


async def test_custom_zone_born_flat_stays_on_br_lan(mgr):
    cams = make_zone(
        "cams", bridge_name="br-lan", interface_name="br-lan", subnet="192.168.1.0/24"
    )
    mgr.zones["cams"] = cams
    await mgr._adapt_zones_to_topology(persist=False)
    assert cams.bridge_name == "br-lan"


async def test_default_zone_prefers_its_stored_vlan_subnet(mgr):
    trusted = make_zone(
        "trusted",
        vlan_id=10,
        bridge_name="br-lan",
        interface_name="br-lan",
        subnet="192.168.1.0/24",
        vlan_subnet="10.77.0.0/24",
        vlan_bridge_name="br-trusted",
    )
    mgr.zones["trusted"] = trusted
    mgr.conf["TRUSTED_SUBNET"] = "192.168.20.0/24"
    mgr.conf["TRUSTED_DHCP_START"] = "192.168.20.100"
    mgr.conf["TRUSTED_DHCP_END"] = "192.168.20.200"
    await mgr._adapt_zones_to_topology(persist=False)
    assert trusted.subnet == "10.77.0.0/24"
    assert trusted.dhcp_range_start == "192.168.20.100"


@pytest.mark.parametrize("startup", [True, False])
async def test_vlan_adaptation_preserves_zone_after_config_read_failure(
    mgr, monkeypatch, startup
):
    zone = make_zone(
        "trusted", vlan_id=10, bridge_name="br-lan", interface_name="br-lan"
    )
    mgr.zones[zone.zone_id] = zone
    previous = zone.model_copy(deep=True)
    read_config = manager_mod._get_system_value

    def read(key, default=None):
        if key == "TRUSTED_DHCP_END":
            raise OSError("config unavailable")
        return read_config(key, default)

    monkeypatch.setattr(manager_mod, "_get_system_value", read)
    if startup:
        await mgr._adapt_zones_to_topology()
        mgr._persistence_svc.sync_zone_to_file_and_redis.assert_not_awaited()
    else:
        mgr._topology = NetworkTopology.FLAT_NETWORK
        with pytest.raises(NetworkError, match="config unavailable"):
            await _apply(mgr, "vlan", NetworkTopology.VLAN_MANAGED)
        mgr.set_system_value.assert_not_called()
        mgr._interface_svc.create_vlan_interface.assert_not_awaited()
        assert mgr.topology == NetworkTopology.FLAT_NETWORK
    assert zone == previous
    assert mgr.zones[zone.zone_id] == previous


async def _apply(mgr, mode, target):
    mgr._resolve_target_topology = AsyncMock(return_value=target)
    mgr._preflight_topology = AsyncMock()
    mgr._verify_zones = AsyncMock()
    mgr._dhcp_svc.restart_dnsmasq.return_value = True
    with patch(f"{TD}.TopologyMonitor", return_value=MagicMock(start=AsyncMock())):
        return await mgr.apply_topology_mode(mode)


@pytest.mark.parametrize(
    ("mode", "target", "persisted"),
    [
        ("auto", NetworkTopology.VLAN_MANAGED, "vlan"),
        ("vlan", NetworkTopology.VLAN_MANAGED, "vlan"),
        ("auto", NetworkTopology.FLAT_NETWORK, "auto"),
        ("flat", NetworkTopology.FLAT_NETWORK, "flat"),
    ],
)
async def test_applied_vlan_mode_is_sticky(mgr, monkeypatch, mode, target, persisted):
    monkeypatch.setattr(
        "api.network.switch.orchestrator.switch_orchestrator", fake_switch(False)
    )
    mgr._topology = NetworkTopology.FLAT_NETWORK
    await _apply(mgr, mode, target)
    mgr.set_system_value.assert_called_once_with("NETWORK_MODE", persisted)


async def test_vlan_to_flat_releases_switch_ports(mgr, monkeypatch):
    switch = fake_switch()
    switch.release_zone_ports = AsyncMock(return_value={"aa:bb": ["Port 3"]})
    monkeypatch.setattr("api.network.switch.orchestrator.switch_orchestrator", switch)
    result = await _apply(mgr, "flat", NetworkTopology.FLAT_NETWORK)
    switch.release_zone_ports.assert_awaited_once()
    assert result["switch_ports_released"] == {"aa:bb": ["Port 3"]}


async def test_switch_release_failure_does_not_undo_flat(mgr, monkeypatch):
    switch = fake_switch()
    switch.release_zone_ports = AsyncMock(side_effect=RuntimeError("timeout"))
    monkeypatch.setattr("api.network.switch.orchestrator.switch_orchestrator", switch)
    result = await _apply(mgr, "flat", NetworkTopology.FLAT_NETWORK)
    assert result["new_mode"] == "flat"
    assert result["switch_ports_released"] == {"error": "timeout"}


async def test_flat_to_flat_does_not_touch_the_switch(mgr, monkeypatch):
    switch = fake_switch()
    switch.release_zone_ports = AsyncMock()
    monkeypatch.setattr("api.network.switch.orchestrator.switch_orchestrator", switch)
    mgr._topology = NetworkTopology.FLAT_NETWORK
    result = await _apply(mgr, "flat", NetworkTopology.FLAT_NETWORK)
    switch.release_zone_ports.assert_not_called()
    assert "switch_ports_released" not in result


def _assignments(monkeypatch, func):
    module = types.ModuleType("api.network.switch.assignments")
    module.switch_ports_using_zone = func  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "api.network.switch.assignments", module)


async def test_delete_refused_while_switch_ports_use_the_zone(mgr, monkeypatch):
    mgr.zones["lab"] = _lab()
    _assignments(monkeypatch, AsyncMock(return_value=["SW1 port 3", "SW1 port 4"]))
    with pytest.raises(ValidationError, match="SW1 port 3, SW1 port 4"):
        await mgr._validate_zone_deletion("lab")


async def test_delete_not_blocked_by_a_failing_switch_store(mgr, monkeypatch):
    mgr.zones["lab"] = _lab()
    _assignments(monkeypatch, AsyncMock(side_effect=RuntimeError("redis")))
    await mgr._validate_zone_deletion("lab")


async def test_delete_without_switch_module(mgr, monkeypatch):
    mgr.zones["lab"] = _lab()
    monkeypatch.setitem(sys.modules, "api.network.switch.assignments", None)
    await mgr._validate_zone_deletion("lab")


async def test_vlan_subnet_change_rebuilds_peers_and_dns_front(mgr):
    lab = _lab()
    trusted = make_zone("trusted", vlan_id=10, inter_zone_access={"lab": True})
    mgr.zones.update({"lab": lab, "trusted": trusted})
    mgr._interface_svc.remove_bridge_ip = AsyncMock()
    mgr._interface_svc.add_bridge_ip = AsyncMock()
    mgr._refresh_zone_set_consumers = AsyncMock()
    req = ZoneUpdateRequest(
        subnet="10.41.0.0/24",
        dhcp_range_start="10.41.0.100",
        dhcp_range_end="10.41.0.200",
    )
    assert await mgr.update_zone("lab", req)
    rebuilt = [
        c.args[0].zone_id
        for c in mgr._firewall_svc.create_firewall_rules_for_zone.await_args_list
    ]
    assert rebuilt == ["lab", "trusted"]
    mgr._refresh_zone_set_consumers.assert_awaited_once_with("zone-subnet:lab")


async def test_other_vlan_update_leaves_peers_alone(mgr):
    lab = _lab()
    trusted = make_zone("trusted", vlan_id=10, inter_zone_access={"lab": True})
    mgr.zones.update({"lab": lab, "trusted": trusted})
    mgr._refresh_zone_set_consumers = AsyncMock()
    assert await mgr.update_zone("lab", ZoneUpdateRequest(internet_access=False))
    rebuilt = [
        c.args[0].zone_id
        for c in mgr._firewall_svc.create_firewall_rules_for_zone.await_args_list
    ]
    assert rebuilt == ["lab"]
    mgr._refresh_zone_set_consumers.assert_not_called()


async def test_zone_on_vlan_1_is_refused_in_vlan_mode(mgr):
    with pytest.raises(ValidationError, match="GADNET reserves VLAN 1"):
        await mgr._validate_zone_config(_lab(vlan_id=1))


def test_request_model_refuses_vlan_1():
    from api.admin.models.requests import ZoneCreateRequest

    with pytest.raises(ValueError, match="GADNET reserves VLAN 1"):
        ZoneCreateRequest(
            zone_id="lab", zone_name="Lab", vlan_id=1, subnet="10.40.0.0/24"
        )
    ok = ZoneCreateRequest(
        zone_id="lab", zone_name="Lab", vlan_id=2, subnet="10.40.0.0/24"
    )
    assert ok.vlan_id == 2


def test_default_zones_never_use_vlan_1():
    from api.core.config import _get_system_value

    for key in (
        "ADMIN_VLAN",
        "TRUSTED_VLAN",
        "GUEST_VLAN",
        "IOT_VLAN",
        "ISOLATION_VLAN",
    ):
        assert str(_get_system_value(key, "")) not in {"", "1"}, key


async def test_failed_create_removes_the_links_it_added(mgr):
    mgr._verify_gateway_ip = AsyncMock()
    mgr._verify_gateway_ipv6 = AsyncMock()
    existing = {"eth1.40"}
    mgr._interface_svc.check_interface_exists.side_effect = lambda n: n in existing
    mgr._firewall_svc.create_firewall_rules_for_zone.side_effect = RuntimeError("fw")
    assert await mgr.create_zone(_lab()) is False
    deleted = [c.args[0] for c in mgr._interface_svc.delete_interface.await_args_list]
    assert deleted == ["br-lab"]


async def test_watcher_renames_zone_subifs_before_the_layout_pass(monkeypatch):
    from api.network.ports import watcher

    zm = types.SimpleNamespace(
        is_initialized=True,
        _read_only=False,
        _crud_lock=__import__("asyncio").Lock(),
        reconcile_vlan_base_names=AsyncMock(return_value=["lab"]),
    )
    monkeypatch.setattr(manager_mod, "zone_manager", zm)
    await watcher._sync_vlan_base_names()
    zm.reconcile_vlan_base_names.assert_awaited_once()

    zm.reconcile_vlan_base_names.reset_mock()
    async with zm._crud_lock:
        await watcher._sync_vlan_base_names()
    zm.is_initialized = False
    await watcher._sync_vlan_base_names()
    zm.reconcile_vlan_base_names.assert_not_called()

    zm.is_initialized = True
    zm.reconcile_vlan_base_names.side_effect = RuntimeError("disk")
    await watcher._sync_vlan_base_names()


@pytest.fixture
def no_trunks(monkeypatch):
    monkeypatch.setattr("api.network.ports.store.read_conf", lambda key: "")


async def test_zone_already_on_vlan_1_stays_editable(mgr):
    mgr.zones["lab"] = _lab(vlan_id=1)
    mgr._refresh_zone_set_consumers = AsyncMock()
    assert await mgr.update_zone("lab", ZoneUpdateRequest(internet_access=False))
    with pytest.raises(ValidationError, match="GADNET reserves VLAN 1"):
        await mgr._validate_zone_config(_lab(vlan_id=1), check_reserved_vlan=True)


async def test_flat_start_renumbers_a_zone_off_vlan_1(mgr, no_trunks):
    mgr._topology = NetworkTopology.FLAT_NETWORK
    lab = _lab(vlan_id=1)
    mgr.zones.update(
        {"lab": lab, "a": make_zone("a", vlan_id=2), "b": make_zone("b", vlan_id=3)}
    )
    assert await mgr._renumber_reserved_vlan_zones() == ["lab"]
    assert lab.vlan_id == 4
    mgr._persistence_svc.sync_zone_to_file_and_redis.assert_awaited_once_with(lab)


async def test_renumber_skips_vlan_ids_a_trunk_carries(mgr, monkeypatch):
    monkeypatch.setattr(
        "api.network.ports.store.read_conf",
        lambda key: "aa:bb:cc:dd:ee:01=native:lan;tagged:iot/2",
    )
    mgr._topology = NetworkTopology.FLAT_NETWORK
    lab = _lab(vlan_id=1)
    mgr.zones["lab"] = lab
    await mgr._renumber_reserved_vlan_zones()
    assert lab.vlan_id == 3


async def test_vlan_mode_leaves_vlan_1_and_builds_no_link(mgr, no_trunks):
    lab = _lab(vlan_id=1, interface_name="eth1.1")
    mgr.zones["lab"] = lab
    mgr._verify_gateway_ipv6 = AsyncMock()
    assert await mgr._renumber_reserved_vlan_zones() == []
    assert lab.vlan_id == 1
    mgr._persistence_svc.sync_zone_to_file_and_redis.assert_not_called()
    assert await mgr._restore_vlan_zone_links() == []
    mgr._interface_svc.create_vlan_interface.assert_not_called()
    mgr._interface_svc.create_bridge.assert_not_called()


async def test_flat_to_vlan_switch_renumbers_before_building_links(
    mgr, monkeypatch, no_trunks
):
    monkeypatch.setattr(
        "api.network.switch.orchestrator.switch_orchestrator", fake_switch(False)
    )
    mgr._topology = NetworkTopology.FLAT_NETWORK
    lab = _lab(vlan_id=1)
    mgr.zones["lab"] = lab
    await mgr._adapt_zones_to_topology(persist=False)
    await _apply(mgr, "vlan", NetworkTopology.VLAN_MANAGED)
    assert lab.vlan_id == 2
    assert lab.interface_name == "eth1.2"


async def test_vlan_to_flat_removes_the_zone_links_after_commit(mgr, monkeypatch):
    monkeypatch.setattr(
        "api.network.switch.orchestrator.switch_orchestrator", fake_switch(False)
    )
    mgr.zones["lab"] = _lab()
    mgr.zones["cams"] = make_zone("cams", bridge_name="br-lan", interface_name="br-lan")
    order: list[str] = []
    mgr.set_system_value.side_effect = lambda *a: order.append("commit")

    async def delete(name):
        order.append(name)
        return True

    mgr._interface_svc.delete_interface.side_effect = delete
    await _apply(mgr, "flat", NetworkTopology.FLAT_NETWORK)
    assert order == ["commit", "br-lab", "eth1.40"]


async def test_flat_start_removes_links_a_vlan_run_left(mgr):
    mgr._topology = NetworkTopology.FLAT_NETWORK
    mgr.zones["lab"] = _lab()
    await mgr._adapt_zones_to_topology()
    removed = [c.args[0] for c in mgr._interface_svc.delete_interface.await_args_list]
    assert removed == ["br-lab", "eth1.40"]


async def test_link_teardown_is_best_effort(mgr):
    mgr._interface_svc.delete_interface.side_effect = [RuntimeError("busy"), False]
    assert await mgr._teardown_vlan_links(["br-x", "br-lan", "eth1", "eth1.9"]) == []
