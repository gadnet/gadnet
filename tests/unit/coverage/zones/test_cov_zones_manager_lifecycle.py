from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_zones_helpers import make_zone
from _cov_zones_manager_fixture import fake_dns_filter, fake_switch, mgr  # noqa: F401

from api.core.exceptions import NetworkError, ValidationError
from api.network.zones import manager as manager_mod
from api.network.zones.models import NetworkTopology, ZoneStatus, ZoneType
from api.network.zones.services.interface_service import VLANProbeStateError

TD = "api.network.services.topology_detector"


def _flat_zone(zone_id, start, end, **kw):
    return make_zone(
        zone_id,
        subnet="192.168.1.0/24",
        bridge_name="br-lan",
        interface_name="br-lan",
        flat_mode_ip_start=start,
        flat_mode_ip_end=end,
        **kw,
    )


async def test_load_zones_from_index_and_scan(mgr):
    zone = make_zone("trusted")
    mgr.fake_db.store["network_zone:trusted"] = zone.model_dump()
    mgr.fake_db.sets["index:network_zone"] = {b"network_zone:trusted"}
    await mgr._load_zones()
    assert mgr.zones["trusted"].subnet == zone.subnet

    mgr.zones.clear()
    mgr.fake_db.sets.clear()

    async def keys(pattern, user_context=None):
        return ["network_zone:trusted"]

    mgr.fake_db.keys = keys
    await mgr._load_zones()
    assert list(mgr.zones) == ["trusted"]

    mgr.fake_db.smembers = AsyncMock(side_effect=RuntimeError("redis"))
    await mgr._load_zones()
    assert list(mgr.zones) == ["trusted"]


async def test_soft_initialize(mgr):
    mgr._initialized = False
    mgr._load_zones = AsyncMock()
    await mgr.dev_soft_initialize()
    assert mgr._initialized is True and mgr._read_only is False
    await mgr.soft_initialize(read_only=True)
    mgr._load_zones.assert_awaited_once()


def test_init_services_with_zones_builds_real_services():
    m = manager_mod.ZoneManager()
    m._init_services_with_zones()
    assert m._firewall_svc is not None
    assert m._device_svc is not None
    assert m._backup_svc is not None
    fw = m._firewall_svc
    m._init_services_with_zones()
    assert m._firewall_svc is fw


async def test_initialize_from_files_flat(mgr, monkeypatch):
    mgr._initialized = False
    mgr._init_services_with_zones = MagicMock()
    zone = _flat_zone("trusted", "192.168.1.11", "192.168.1.50")
    mgr._persistence_svc.load_zone_configs.return_value = {"trusted": zone}
    mgr._create_default_zones = AsyncMock(return_value=True)
    mgr._verify_zones = AsyncMock(return_value=True)
    mgr._start_zone_jump_reconciler = AsyncMock()
    dns_scope = AsyncMock()
    monkeypatch.setattr(mgr, "_refresh_dns_firewall_scope", dns_scope)
    mgr._firewall_svc.create_firewall_rules_for_zone.side_effect = RuntimeError("x")
    mgr._qos_svc.reapply_all.side_effect = RuntimeError("tc")
    dns = fake_dns_filter()
    monkeypatch.setattr("api.network.dns_filter.dns_filter_manager", dns)
    monitor = MagicMock(start=AsyncMock(side_effect=RuntimeError("mon")))
    with (
        patch(
            f"{TD}.TopologyDetector.detect",
            AsyncMock(return_value=NetworkTopology.FLAT_NETWORK),
        ),
        patch(f"{TD}.TopologyMonitor", return_value=monitor),
    ):
        await mgr.initialize()

    assert mgr._initialized is True
    assert mgr.startup_network_ready is False
    assert mgr.fake_db.store["network_zone:trusted"]["zone_id"] == "trusted"
    mgr._dhcp_svc.update_base_dnsmasq_for_flat_mode.assert_awaited_once()
    mgr._device_svc.migrate_certificate_assignments.assert_awaited_once()
    dns.sync_zones.assert_awaited_once_with(["trusted"])
    mgr._start_zone_jump_reconciler.assert_awaited_once()
    dns_scope.assert_awaited_once()

    mgr._dhcp_svc.update_base_dnsmasq_for_flat_mode.side_effect = RuntimeError("x")
    with pytest.raises(RuntimeError, match="x"):
        await mgr.initialize()
    assert mgr._dhcp_svc.update_base_dnsmasq_for_flat_mode.await_count == 2


async def test_initialize_from_redis_dns_not_ready(mgr, monkeypatch):
    mgr._initialized = False
    mgr._init_services_with_zones = MagicMock()
    mgr._persistence_svc.load_zone_configs.return_value = {}
    mgr._load_zones = AsyncMock()
    mgr._create_default_zones = AsyncMock(return_value=True)
    mgr._verify_zones = AsyncMock(return_value=True)
    mgr._start_zone_jump_reconciler = AsyncMock()
    monkeypatch.setattr(
        "api.network.dns_filter.dns_filter_manager", fake_dns_filter(False)
    )
    with (
        patch(
            f"{TD}.TopologyDetector.detect",
            AsyncMock(return_value=NetworkTopology.VLAN_MANAGED),
        ),
        patch(f"{TD}.TopologyMonitor", return_value=MagicMock(start=AsyncMock())),
    ):
        await mgr.initialize()
    mgr._load_zones.assert_awaited_once()
    assert mgr.startup_network_ready is True
    mgr._dhcp_svc.update_base_dnsmasq_for_flat_mode.assert_not_called()


async def test_initialize_failure_resets_flag(mgr):
    mgr._initialized = False
    mgr._init_services_with_zones = MagicMock()
    mgr._device_svc.migrate_certificate_assignments.side_effect = RuntimeError("db")
    with pytest.raises(NetworkError, match="db"):
        await mgr.initialize()
    assert mgr._initialized is False


async def test_create_default_zones_vlan_post_admin(mgr, monkeypatch):
    mgr.fake_db.store["system:admin_configured"] = True
    mgr._verify_gateway_ip = AsyncMock()
    mgr._verify_gateway_ipv6 = AsyncMock()
    mgr.fake_db.store["network_zone:guest"] = make_zone(
        "guest",
        vlan_id=20,
        subnet="192.168.25.0/24",
        inter_zone_access=dict(manager_mod.DEFAULT_ZONE_INTER_ACCESS["guest"]),
    ).model_dump()
    mgr.fake_db.store["network_zone:iot"] = {"zone_id": "iot"}
    real_create = mgr.create_zone

    async def create(zone, skip_dnsmasq_restart=False, check_subnet_overlap=False):
        if zone.zone_id == "iot":
            return False
        return await real_create(
            zone,
            skip_dnsmasq_restart=skip_dnsmasq_restart,
            check_subnet_overlap=check_subnet_overlap,
        )

    mgr.create_zone = create
    with patch.object(manager_mod.os.path, "exists", return_value=True):
        await mgr._create_default_zones()

    assert set(mgr.zones) == {"isolation", "guest", "iot", "trusted", "admin"}
    assert mgr.zones["iot"].status == ZoneStatus.PENDING
    assert mgr.zones["admin"].bridge_name == "br-admin"
    assert mgr.zones["admin"].interface_name == "eth1.5"
    assert mgr.zones["trusted"].status == ZoneStatus.ACTIVE
    mgr._dhcp_svc.restart_dnsmasq.assert_awaited_once()


async def test_create_default_zones_pre_admin(mgr, monkeypatch):
    monkeypatch.setattr(
        "api.core.admin_state.pre_admin_access_confirmed", AsyncMock(return_value=True)
    )
    mgr.create_zone = AsyncMock(side_effect=RuntimeError("boom"))
    run = AsyncMock(return_value=(0, "", ""))
    with (
        patch("api.network.zones.utils._execute_validated_command", run),
        patch.object(manager_mod.os.path, "exists", return_value=False),
    ):
        await mgr._create_default_zones()
    assert {z.status for z in mgr.zones.values()} == {ZoneStatus.PENDING}
    mgr._dhcp_svc.restart_dnsmasq.assert_not_called()

    mgr.zones.clear()
    mgr._topology = NetworkTopology.FLAT_NETWORK
    with patch.object(manager_mod.os.path, "exists", return_value=False):
        await mgr._create_default_zones()
    mgr._firewall_svc.nft_refresh_shared_chains.assert_awaited_with(True)


async def test_create_default_zones_config_missing_attributes(mgr):
    mgr.net = SimpleNamespace()
    with patch.object(
        manager_mod, "get_config", lambda: SimpleNamespace(network=mgr.net)
    ):
        mgr.create_zone = AsyncMock(return_value=True)
        mgr.fake_db.get = AsyncMock(side_effect=[None] * 5 + [RuntimeError("x")])
        with patch.object(manager_mod.os.path, "exists", return_value=False):
            await mgr._create_default_zones()
    vlans = sorted(c.args[0].vlan_id for c in mgr.create_zone.await_args_list)
    assert vlans == [5, 10, 20, 30, 99]


async def test_required_zone_restart_rejects_missing_setup_marker(mgr):
    with patch.object(manager_mod.os.path, "exists", return_value=False):
        with pytest.raises(
            manager_mod.NetworkError, match="Setup completion marker missing"
        ):
            await mgr._restart_default_zone_dnsmasq(required=True)
    mgr._dhcp_svc.restart_dnsmasq.assert_not_awaited()


def test_create_minimal_zone_entry(mgr):
    cfg = {
        "zone_name": "Lab",
        "zone_type": ZoneType.CUSTOM,
        "vlan_id": 42,
        "subnet": "10.42.0.0/24",
        "dhcp_range_start": "10.42.0.100",
        "dhcp_range_end": "10.42.0.200",
        "internet_access": True,
        "inter_zone_access": {},
        "qos_priority": 1,
    }
    mgr._create_minimal_zone_entry("lab", cfg)
    assert mgr.zones["lab"].bridge_name == "br-lab"
    assert mgr.zones["lab"].status == ZoneStatus.PENDING
    mgr._topology = NetworkTopology.FLAT_NETWORK
    mgr._create_minimal_zone_entry("lab2", cfg)
    assert mgr.zones["lab2"].subnet == "192.168.1.0/24"
    mgr._create_minimal_zone_entry("broken", {})
    assert "broken" not in mgr.zones


@pytest.mark.parametrize("startup", [False, True])
async def test_firewall_repair_waits_for_zone_mutation(mgr, monkeypatch, startup):
    old = make_zone("trusted", status=ZoneStatus.ACTIVE)
    current = make_zone("trusted", status=ZoneStatus.ACTIVE, zone_name="Updated")
    mgr.zones["trusted"] = old
    updating = asyncio.Event()
    finish_update = asyncio.Event()
    repair_requested = asyncio.Event()
    firewall = mgr._firewall_svc
    repair = (
        mgr._restore_startup_zone_firewall if startup else mgr._reconcile_zone_jump_pass
    )
    first_write = (
        firewall.remove_zone_firewall_rules
        if startup
        else firewall.reconcile_forward_jumps
    )
    mgr._reconcile_zone_auxiliary_rules = AsyncMock()

    async def apply_update(zone_id, updates):
        updating.set()
        await finish_update.wait()
        mgr.zones[zone_id] = current
        return True

    async def run_repair():
        repair_requested.set()
        return await repair()

    monkeypatch.setattr(mgr, "_update_zone_locked", apply_update)
    update = asyncio.create_task(mgr.update_zone("trusted", {}))
    tasks: list[asyncio.Task] = [update]
    try:
        await asyncio.wait_for(updating.wait(), timeout=2)
        reconcile = asyncio.create_task(run_repair())
        tasks.append(reconcile)
        await asyncio.wait_for(repair_requested.wait(), timeout=2)
        first_write.assert_not_awaited()
        finish_update.set()
        assert await asyncio.wait_for(update, timeout=2) is True
        await asyncio.wait_for(reconcile, timeout=2)
        if startup:
            first_write.assert_awaited_once_with(current)
        else:
            first_write.assert_awaited_once_with([current], flat_mode=False)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def test_zone_jump_reconciler_pass_and_loop(mgr, monkeypatch):
    mgr.zones["trusted"] = make_zone("trusted", status=ZoneStatus.ACTIVE)
    mgr._firewall_svc.reconcile_mac_ip_pinning.return_value = (False, "stale")
    mgr._firewall_svc.reconcile_portscan_chain.return_value = (False, "missing")
    fw = SimpleNamespace(enabled=True, _replay_netmap_rules=AsyncMock())
    monkeypatch.setattr("api.network.firewall.firewall_manager", fw)
    bus = MagicMock(subscribe=AsyncMock(return_value="sub-1"))
    monkeypatch.setattr(
        "api.infrastructure.system.system_events.get_event_bus", lambda: bus
    )
    mgr.net.ZONE_JUMP_RECONCILE_INTERVAL_MINUTES = 5

    await mgr._start_zone_jump_reconciler()
    try:
        mgr._firewall_svc.reconcile_forward_jumps.assert_awaited_once_with(
            [mgr.zones["trusted"]], flat_mode=False
        )
        mgr._firewall_svc.reconcile_boot_window_permit.assert_awaited_once()
        fw._replay_netmap_rules.assert_awaited_once_with(quiet=True)
        assert mgr._firewall_reset_subscription == "sub-1"
        assert mgr._zone_jump_reconciler_task is not None

        task = mgr._zone_jump_reconciler_task
        await mgr._start_zone_jump_reconciler()
        assert mgr._zone_jump_reconciler_task is task
        bus.subscribe.assert_awaited_once()

        handler = bus.subscribe.await_args.args[1]
        mgr._firewall_svc.reconcile_forward_jumps.side_effect = RuntimeError("x")
        await handler(None)
        assert mgr._firewall_svc.reconcile_forward_jumps.await_count == 3
    finally:
        mgr._zone_jump_reconciler_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await mgr._zone_jump_reconciler_task


async def test_zone_jump_reconciler_without_firewall_or_period(mgr, monkeypatch):
    fw = mgr._firewall_svc
    mgr._firewall_svc = None
    await mgr._start_zone_jump_reconciler()
    assert mgr._zone_jump_reconcile_pass is None
    mgr._firewall_svc = fw
    fw.reconcile_forward_jumps.side_effect = RuntimeError("startup")
    fw.reconcile_portscan_chain.side_effect = RuntimeError("scan")
    monkeypatch.setattr(
        "api.network.firewall.firewall_manager",
        SimpleNamespace(
            enabled=True, _replay_netmap_rules=AsyncMock(side_effect=OSError)
        ),
    )
    bus = MagicMock(subscribe=AsyncMock(side_effect=RuntimeError("bus")))
    monkeypatch.setattr(
        "api.infrastructure.system.system_events.get_event_bus", lambda: bus
    )
    await mgr._start_zone_jump_reconciler()
    assert mgr._zone_jump_reconciler_task is None
    assert mgr._firewall_reset_subscription is None
    fw.reconcile_forward_jumps.side_effect = None
    mgr.zones["trusted"] = make_zone("trusted", status=ZoneStatus.ACTIVE)
    await mgr._zone_jump_reconcile_pass()
    fw.reconcile_boot_window_permit.assert_awaited_once()


async def test_apply_topology_mode_rejects_unknown(mgr):
    with pytest.raises(ValidationError, match="Unknown topology"):
        await mgr.apply_topology_mode("mesh")


async def test_apply_auto_does_not_change_topology_after_probe_cleanup_failure(mgr):
    mgr._interface_svc.check_interface_exists.return_value = True
    mgr._interface_svc.probe_vlan_capability.side_effect = VLANProbeStateError(
        "VLAN probe cleanup could not remove br-zprobe"
    )
    topology = mgr.topology

    with pytest.raises(ValidationError, match="cleanup could not remove br-zprobe"):
        await mgr.apply_topology_mode("auto")

    assert mgr.topology == topology
    mgr._persistence_svc.write_topology_recovery.assert_not_awaited()


async def test_resolve_target_topology_auto(mgr, monkeypatch):
    assert await mgr._resolve_target_topology("vlan") == NetworkTopology.VLAN_MANAGED
    assert await mgr._resolve_target_topology("flat") == NetworkTopology.FLAT_NETWORK
    mgr._interface_svc.check_interface_exists.return_value = False
    assert await mgr._resolve_target_topology("auto") == NetworkTopology.FLAT_NETWORK
    mgr._interface_svc.check_interface_exists.return_value = True
    mgr._interface_svc.probe_vlan_capability.side_effect = NetworkError("no vlan")
    assert await mgr._resolve_target_topology("auto") == NetworkTopology.FLAT_NETWORK
    mgr._interface_svc.probe_vlan_capability.side_effect = None
    with patch(
        f"{TD}.TopologyDetector._check_tagged_traffic", AsyncMock(return_value=True)
    ):
        assert (
            await mgr._resolve_target_topology("auto") == NetworkTopology.VLAN_MANAGED
        )
    from api.network.switch.models import SwitchCapability

    switch = fake_switch()
    switch.get_managed_switch.return_value = SimpleNamespace(
        capabilities=[SwitchCapability.VLAN_802_1Q]
    )
    monkeypatch.setattr("api.network.switch.orchestrator.switch_orchestrator", switch)
    with patch(
        f"{TD}.TopologyDetector._check_tagged_traffic",
        AsyncMock(side_effect=RuntimeError("tcpdump")),
    ):
        assert (
            await mgr._resolve_target_topology("auto") == NetworkTopology.VLAN_MANAGED
        )
        switch.get_managed_switch.side_effect = RuntimeError("x")
        assert (
            await mgr._resolve_target_topology("auto") == NetworkTopology.FLAT_NETWORK
        )


async def test_preflight_topology(mgr):
    mgr._interface_svc.check_interface_exists.return_value = False
    with pytest.raises(ValidationError, match="VLAN mode"):
        await mgr._preflight_topology(NetworkTopology.VLAN_MANAGED)
    with pytest.raises(ValidationError, match="flat mode"):
        await mgr._preflight_topology(NetworkTopology.FLAT_NETWORK)
    mgr._interface_svc.check_interface_exists.return_value = True
    mgr._interface_svc.probe_vlan_capability.side_effect = NetworkError("x")
    with pytest.raises(ValidationError, match="cannot create"):
        await mgr._preflight_topology(NetworkTopology.VLAN_MANAGED)


async def test_apply_topology_flat_to_vlan_success(mgr, monkeypatch):
    mgr._topology = NetworkTopology.FLAT_NETWORK
    mgr.zones["trusted"] = _flat_zone("trusted", "192.168.1.11", "192.168.1.50")
    mgr.zones["lab"] = _flat_zone("lab", "192.168.1.200", "192.168.1.210")
    mgr.conf["TRUSTED_SUBNET"] = "192.168.20.0/24"
    mgr.conf["TRUSTED_DHCP_START"] = "192.168.20.100"
    mgr.conf["TRUSTED_DHCP_END"] = "192.168.20.200"
    mgr._interface_svc.check_interface_exists.side_effect = lambda n: n == "eth1"
    mgr._dhcp_svc.restart_dnsmasq.return_value = True
    old_monitor = MagicMock(stop=AsyncMock(side_effect=RuntimeError("stop")))
    mgr._topology_monitor = old_monitor
    switch = fake_switch()
    monkeypatch.setattr("api.network.switch.orchestrator.switch_orchestrator", switch)
    mgr._verify_zones = AsyncMock()
    mgr.fake_db.store["system:topology_upgrade_available"] = True
    with patch(f"{TD}.TopologyMonitor", return_value=MagicMock(start=AsyncMock())):
        result = await mgr.apply_topology_mode("vlan")

    assert result == {
        "previous_mode": "flat",
        "new_mode": "vlan",
        "zones_adapted": 2,
        "switch_synced": True,
    }
    trusted = mgr.zones["trusted"]
    assert trusted.bridge_name == "br-trusted" and trusted.subnet == "192.168.20.0/24"
    assert mgr.zones["lab"].bridge_name == "br-lan"
    mgr.set_system_value.assert_called_once_with("NETWORK_MODE", "vlan")
    assert mgr.fake_db.store["system:network_topology"]["mode"] == "vlan"
    assert "system:topology_upgrade_available" not in mgr.fake_db.store
    switch.initialize.assert_awaited_once()


async def test_apply_topology_vlan_to_flat_failure_rolls_back(mgr):
    mgr.zones["trusted"] = make_zone("trusted")
    mgr._interface_svc.check_interface_exists.return_value = True
    mgr._dhcp_svc.restart_dnsmasq.return_value = False
    with pytest.raises(NetworkError, match="step 'dhcp'"):
        await mgr.apply_topology_mode("flat")
    assert mgr._topology == NetworkTopology.VLAN_MANAGED
    assert mgr.zones["trusted"].bridge_name == "br-trusted"
    mgr.set_system_value.assert_not_called()
    actions = [
        c.kwargs["action"]
        for c in manager_mod.security_logger.log_admin_action.await_args_list
    ]
    assert actions == ["topology_mode_apply_failed"]


async def test_rollback_topology_switch_best_effort(mgr):
    snap = {"trusted": make_zone("trusted")}
    mgr._interface_svc.delete_interface.side_effect = RuntimeError("busy")
    mgr._firewall_svc.create_firewall_rules_for_zone.side_effect = RuntimeError("f")
    mgr._persistence_svc.sync_zone_to_file_and_redis.side_effect = RuntimeError("p")
    mgr._regenerate_all_zone_dhcp = AsyncMock(side_effect=RuntimeError("d"))
    await mgr._rollback_topology_switch(
        snap, NetworkTopology.VLAN_MANAGED, ["eth1.10", "br-trusted"], True
    )
    assert mgr.zones == snap
    deleted = [c.args[0] for c in mgr._interface_svc.delete_interface.await_args_list]
    assert deleted == ["br-trusted", "eth1.10"]


async def test_create_zone_links_reports_only_new(mgr):
    zone = make_zone("trusted")
    mgr._interface_svc.check_interface_exists.side_effect = lambda n: n == "eth0.20"
    created = []
    await mgr._create_zone_links(zone, created)
    assert created == ["br-trusted"]


async def test_cache_topology_redis_failure(mgr):
    from api.network.services.topology_detector import TopologyDetector

    mgr.fake_db.set = AsyncMock(side_effect=RuntimeError("redis"))
    await TopologyDetector.publish_applied_topology(
        NetworkTopology.FLAT_NETWORK, "test"
    )
    mgr.fake_db.set.assert_awaited_once()


async def test_adapt_zones_to_topology(mgr):
    await mgr._adapt_zones_to_topology()
    mgr._topology = NetworkTopology.FLAT_NETWORK
    trusted = make_zone(
        "trusted", flat_mode_ip_start="192.168.1.11", flat_mode_ip_end="192.168.1.50"
    )
    iot = make_zone("iot")
    lab = make_zone("lab")
    mgr.zones.update({"trusted": trusted, "iot": iot, "lab": lab})
    await mgr._adapt_zones_to_topology()
    assert (
        trusted.bridge_name == "br-lan" and trusted.dhcp_range_start == "192.168.1.11"
    )
    assert (iot.flat_mode_ip_start, iot.flat_mode_ip_end) == (
        "192.168.1.101",
        "192.168.1.150",
    )
    assert lab.flat_mode_ip_start is None
    assert mgr._persistence_svc.sync_zone_to_file_and_redis.await_count == 3


@pytest.mark.parametrize("result", [False, None, 1])
async def test_topology_base_preparation_must_be_confirmed_before_applying_network(
    mgr, result
):
    mgr.zones["trusted"] = make_zone("trusted")
    mgr._dhcp_svc.update_base_dnsmasq_for_flat_mode.return_value = result
    with pytest.raises(NetworkError, match="base_dnsmasq"):
        await mgr.apply_topology_mode("flat")
    mgr._dhcp_svc.update_base_dnsmasq_for_flat_mode.assert_awaited_once()
    args = mgr._dhcp_svc.update_base_dnsmasq_for_flat_mode.await_args.kwargs
    assert args["apply"] is False
    assert args["snapshot"] is mgr._dhcp_svc.snapshot_base_dnsmasq.return_value
    (prepared_zone,) = args["zones"]
    assert prepared_zone.bridge_name == mgr.base_interface
    assert prepared_zone.flat_mode_ip_start
    mgr._dhcp_svc.restart_dnsmasq.assert_not_awaited()
    mgr.set_system_value.assert_not_called()
    assert mgr._topology == NetworkTopology.VLAN_MANAGED


@pytest.mark.parametrize("conflict", [False, True])
async def test_topology_restores_base_profile_before_restart(mgr, conflict):
    mgr.zones["trusted"] = make_zone("trusted")
    snapshot = mgr._dhcp_svc.snapshot_base_dnsmasq.return_value
    operations = []

    async def prepare(*, apply, snapshot, zones):
        assert apply is False
        assert all(zone.bridge_name == mgr.base_interface for zone in zones)
        snapshot.prepared = b"flat"
        return True

    async def restore(previous):
        assert previous is snapshot
        operations.append("restore")
        if conflict:
            raise NetworkError("base configuration changed")

    async def restart():
        operations.append("restart")
        return len(operations) > 1

    mgr._dhcp_svc.update_base_dnsmasq_for_flat_mode.side_effect = prepare
    mgr._dhcp_svc.restore_base_dnsmasq.side_effect = restore
    mgr._dhcp_svc.restart_dnsmasq.side_effect = restart
    expected = "Rollback incomplete" if conflict else "Previous mode restored"
    with pytest.raises(NetworkError, match=expected):
        await mgr.apply_topology_mode("flat")

    assert operations == (
        ["restart", "restore"] if conflict else ["restart", "restore", "restart"]
    )
    assert mgr._topology == NetworkTopology.VLAN_MANAGED
    mgr.set_system_value.assert_not_called()


async def test_default_zone_batch_restart_failure_propagates(mgr):
    mgr._dhcp_svc.restart_dnsmasq.return_value = False
    with patch.object(manager_mod.os.path, "exists", return_value=True):
        with pytest.raises(NetworkError, match="restart failed"):
            await mgr._create_default_zones()


@pytest.mark.parametrize(
    "topology", [NetworkTopology.FLAT_NETWORK, NetworkTopology.VLAN_MANAGED]
)
async def test_default_zone_batch_restart_follows_all_configs(
    mgr, monkeypatch, topology
):
    mgr._topology = topology
    mgr.fake_db.store["system:admin_configured"] = True
    events = []

    async def create(zone, *, skip_dnsmasq_restart, check_subnet_overlap):
        assert skip_dnsmasq_restart is True
        assert check_subnet_overlap is False
        events.append(("zone", zone.zone_id))
        mgr.zones[zone.zone_id] = zone
        return True

    async def hosts(zone_id):
        events.append(("hosts", zone_id))

    async def restart():
        events.append(("restart", None))
        return True

    monkeypatch.setattr(mgr, "create_zone", create)
    mgr._dhcp_svc.generate_flat_mode_hosts.side_effect = hosts
    mgr._dhcp_svc.restart_dnsmasq.side_effect = restart
    with patch.object(manager_mod.os.path, "exists", return_value=True):
        await mgr._create_default_zones()
    expected = ["isolation", "guest", "iot", "trusted", "admin"]
    assert events[:5] == [("zone", zone_id) for zone_id in expected]
    assert events[-1] == ("restart", None)
    assert events.count(("restart", None)) == 1
    middle = events[5:-1]
    assert middle == (
        [("hosts", zone_id) for zone_id in expected]
        if topology == NetworkTopology.FLAT_NETWORK
        else []
    )
