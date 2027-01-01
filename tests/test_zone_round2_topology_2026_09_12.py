from __future__ import annotations

import asyncio
import os
import stat
import threading
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.core.exceptions import NetworkError, ValidationError
from api.network.zones import manager as manager_mod
from api.network.zones.manager import (
    TopologyModeConflictError,
    ZoneManager,
    unknown_inter_zone_targets,
)
from api.network.zones.models import (
    NetworkTopology,
    NetworkZone,
    ZoneStatus,
    ZoneType,
)
from api.network.zones.services import device_service as device_mod
from api.network.zones.services import interface_service as iface_mod
from api.network.zones.services.device_service import (
    DeviceService,
    zone_count_key,
    zone_devices_index_key,
)
from api.network.zones.services.interface_service import (
    InterfaceService,
    validate_interface_name,
)

ROUTER_SUBNET = "192.168.1.0/24"
ROUTER_IP = "192.168.1.1"

FLAT_RANGES = {
    "admin": ("192.168.1.2", "192.168.1.10"),
    "trusted": ("192.168.1.11", "192.168.1.50"),
    "guest": ("192.168.1.51", "192.168.1.100"),
    "iot": ("192.168.1.101", "192.168.1.150"),
    "isolation": ("192.168.1.200", "192.168.1.250"),
}
VLAN_IDS = {"admin": 5, "trusted": 10, "guest": 20, "iot": 30, "isolation": 99}


def _zone(template: str, **overrides) -> NetworkZone:
    start, end = FLAT_RANGES[template]
    inter = {other: False for other in FLAT_RANGES if other != template}
    fields = {
        "zone_id": template,
        "zone_name": template.title(),
        "zone_type": ZoneType(template),
        "vlan_id": VLAN_IDS[template],
        "subnet": ROUTER_SUBNET,
        "interface_name": "br-lan",
        "bridge_name": "br-lan",
        "dhcp_range_start": start,
        "dhcp_range_end": end,
        "flat_mode_ip_start": start,
        "flat_mode_ip_end": end,
        "inter_zone_access": inter,
        "dns_servers": [ROUTER_IP],
        "status": ZoneStatus.ACTIVE,
        "created_at": datetime.now(UTC),
        "last_modified": datetime.now(UTC),
    }
    fields.update(overrides)
    return NetworkZone(**fields)


class _Recorder:

    def __init__(self) -> None:
        self.calls: list[str] = []

    def mark(self, name: str):
        async def _f(*args, **kwargs):
            self.calls.append(name)
            return True

        return _f

    def mark_sync(self, name: str):
        def _f(*args, **kwargs):
            self.calls.append(name)

        return _f


class _Harness:
    def __init__(self, topology=NetworkTopology.FLAT_NETWORK, existing=None):
        self.rec = _Recorder()
        self.existing: set[str] = set(existing or {"br-lan", "eth1"})
        mgr = ZoneManager.__new__(ZoneManager)
        mgr.zones = {zid: _zone(zid) for zid in FLAT_RANGES}
        mgr._topology = topology
        mgr._topology_before_switch = None
        mgr._initialized = True
        mgr._zone_set_live = True
        mgr._read_only = False
        mgr.topology_recovery_required = False
        mgr.router_ip = ROUTER_IP
        mgr.base_interface = "br-lan"
        mgr.vlan_base_interface = "eth1"
        mgr._crud_lock = asyncio.Lock()
        mgr.last_init_error = None
        mgr._topology_monitor = None
        mgr._ensure_initialized = MagicMock(return_value=None)
        mgr._invalidate_firewall_zone_cache = MagicMock()
        mgr._notify_zone_change = AsyncMock()
        mgr._verify_zones = AsyncMock()

        async def _exists(name: str) -> bool:
            return name in self.existing

        async def _create_vlan(zone):
            self.rec.calls.append(f"vlan:{zone.zone_id}")
            self.existing.add(zone.interface_name)

        async def _create_bridge(zone, *, strict=False):
            self.rec.calls.append(f"bridge:{zone.zone_id}")
            self.existing.add(zone.bridge_name)

        async def _delete(name):
            self.rec.calls.append(f"del:{name}")
            self.existing.discard(name)
            return True

        mgr._interface_svc = MagicMock(
            check_interface_exists=AsyncMock(side_effect=_exists),
            probe_vlan_capability=AsyncMock(side_effect=self.rec.mark("probe")),
            create_vlan_interface=AsyncMock(side_effect=_create_vlan),
            create_bridge=AsyncMock(side_effect=_create_bridge),
            delete_interface=AsyncMock(side_effect=_delete),
            configure_flat_zone=AsyncMock(),
        )
        mgr._persistence_svc = MagicMock(
            sync_zone_to_file_and_redis=AsyncMock(side_effect=self.rec.mark("persist")),
            write_topology_recovery=AsyncMock(),
            save_zone_config=AsyncMock(),
            delete_zone_config=AsyncMock(),
        )
        mgr._dhcp_svc = MagicMock(
            configure_dhcp=AsyncMock(side_effect=self.rec.mark("dhcp")),
            generate_flat_mode_hosts=AsyncMock(return_value=True),
            restart_dnsmasq=AsyncMock(side_effect=self.rec.mark("dnsmasq_restart")),
            update_base_dnsmasq_for_flat_mode=AsyncMock(return_value=True),
            snapshot_base_dnsmasq=AsyncMock(
                return_value=SimpleNamespace(prepared=None)
            ),
            prepare_base_dnsmasq_for_vlan_mode=AsyncMock(
                side_effect=self.rec.mark("vlan_base_profile")
            ),
            restore_base_dnsmasq=AsyncMock(side_effect=self.rec.mark("restore_base")),
            remove_zone_dhcp=AsyncMock(),
        )
        mgr._qos_svc = MagicMock(remove_zone_class=AsyncMock())
        mgr._firewall_svc = MagicMock(
            create_firewall_rules_for_zone=AsyncMock(
                side_effect=self.rec.mark("firewall")
            ),
            create_ipv6_firewall_rules_for_zone=AsyncMock(),
            remove_zone_firewall_rules=AsyncMock(),
            remove_ipv6_firewall_rules=AsyncMock(),
        )
        mgr._device_svc = MagicMock(
            get_zone_devices=AsyncMock(return_value=[]),
            migrate_zone_devices=AsyncMock(),
        )
        mgr._backup_svc = MagicMock(
            backup_zone_for_deletion=AsyncMock(return_value=MagicMock()),
            rollback_zone_deletion=AsyncMock(),
        )
        self.mgr = mgr


@pytest.fixture
def harness(monkeypatch, tmp_path):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    h = _Harness()
    fake_db = SimpleNamespace(
        delete=AsyncMock(), set=AsyncMock(), sadd=AsyncMock(), get=AsyncMock()
    )
    monkeypatch.setattr(manager_mod, "db", fake_db)
    monkeypatch.setattr("api.network.services.topology_detector.db", fake_db)
    monkeypatch.setattr(
        "api.network.services.topology_detector.TopologyDetector._pending_publication",
        None,
    )
    monkeypatch.setattr(
        "api.network.services.topology_detector.TOPOLOGY_RUNTIME_FILE",
        str(tmp_path / "network_mode"),
    )
    monkeypatch.setattr(
        manager_mod, "_get_system_value", lambda key, default=None, **kw: default
    )
    monkeypatch.setattr(
        manager_mod,
        "_set_system_value",
        MagicMock(side_effect=h.rec.mark_sync("set_system_value")),
    )
    monkeypatch.setattr(manager_mod.security_logger, "log_admin_action", AsyncMock())
    monkeypatch.setattr(manager_mod, "schedule_lbu_commit_debounced", MagicMock())
    monkeypatch.setattr(
        "api.network.services.topology_detector.TopologyMonitor",
        lambda: SimpleNamespace(start=AsyncMock(), stop=AsyncMock()),
    )
    h.db = fake_db
    return h


async def test_nm10_mode_is_persisted_only_after_every_step(harness):
    mgr = harness.mgr
    result = await mgr.apply_topology_mode("vlan")

    calls = harness.rec.calls
    assert calls.count("set_system_value") == 1
    commit = calls.index("set_system_value")
    for name in ("vlan:", "bridge:", "firewall", "dhcp", "dnsmasq_restart", "persist"):
        idx = [i for i, c in enumerate(calls) if c.startswith(name)]
        assert idx, name
        assert max(idx) < commit, f"{name} ran after NETWORK_MODE was persisted"
    assert calls[0] == "probe"
    assert max(i for i, c in enumerate(calls) if c.startswith("bridge:")) < calls.index(
        "firewall"
    )
    assert calls.index("firewall") < calls.index("dhcp")
    assert calls.index("vlan_base_profile") < calls.index("dhcp")
    assert calls.index("dnsmasq_restart") < calls.index("persist")

    manager_mod._set_system_value.assert_called_once_with("NETWORK_MODE", "vlan")
    assert result["previous_mode"] == "flat"
    assert result["new_mode"] == "vlan"
    assert result["zones_adapted"] == 5
    assert mgr.topology == NetworkTopology.VLAN_MANAGED
    assert mgr.zones["guest"].bridge_name == "br-guest"
    assert mgr.zones["guest"].interface_name == "eth1.20"


async def test_nm10_success_updates_redis_topology_key(harness):
    mgr = harness.mgr
    await mgr.apply_topology_mode("vlan")

    from api.network.services.topology_detector import (
        TOPOLOGY_CACHE_TTL,
        TOPOLOGY_REDIS_KEY,
    )

    topo_calls = [
        c for c in harness.db.set.await_args_list if c.args[0] == TOPOLOGY_REDIS_KEY
    ]
    assert len(topo_calls) == 1
    payload = topo_calls[0].args[1]
    assert payload["mode"] == "vlan"
    assert payload["reason"] == "admin_apply:vlan"
    assert "detected_at" in payload
    assert topo_calls[0].kwargs["expire"] == TOPOLOGY_CACHE_TTL
    assert harness.rec.calls.index("set_system_value") < len(harness.rec.calls)


@pytest.mark.parametrize("failure", [None, "write", "overlay"])
async def test_topology_commit_keeps_event_loop_responsive(
    harness, monkeypatch, tmp_path, failure
):
    from api.admin.routes import topology as topology_routes
    from api.core import config
    from api.network.services.topology_detector import TOPOLOGY_REDIS_KEY

    path = tmp_path / "system.conf"
    path.write_text('NETWORK_MODE="flat"\n')
    monkeypatch.setattr(config, "_find_system_conf_path", lambda: str(path))
    monkeypatch.setattr(config, "SYSTEM_CONFIG", {"NETWORK_MODE": "flat"})
    monkeypatch.setattr(config, "IS_DEVELOPMENT", True)
    monkeypatch.setattr(manager_mod, "_set_system_value", config._set_system_value)
    monkeypatch.setattr(topology_routes, "zone_manager", harness.mgr)
    monkeypatch.setattr(topology_routes, "db", harness.db)
    monkeypatch.setattr(
        topology_routes.TopologyDetector,
        "get_topology_info",
        AsyncMock(return_value={"mode": "flat", "reason": "config_override"}),
    )
    monkeypatch.setattr(
        "api.infrastructure.system.lbu_debounce.schedule_lbu_commit_debounced",
        MagicMock(),
    )
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    resume = threading.Event()
    write = config._write_system_conf_atomic
    overlay_loops: list[asyncio.AbstractEventLoop] = []

    def schedule(_reason):
        overlay_loops.append(asyncio.get_running_loop())
        if failure == "overlay":
            raise RuntimeError("overlay timer unavailable")

    def delayed_write(conf_path, payload):
        loop.call_soon_threadsafe(started.set)
        if not resume.wait(5):
            raise TimeoutError("event loop did not release the writer")
        if failure == "write":
            raise OSError("disk write refused")
        write(conf_path, payload)

    monkeypatch.setattr(config, "_write_system_conf_atomic", delayed_write)
    monkeypatch.setattr(manager_mod, "schedule_lbu_commit_debounced", schedule)
    task = asyncio.create_task(harness.mgr.apply_topology_mode("vlan"))
    try:
        await asyncio.wait_for(started.wait(), timeout=5)
        assert not task.done()
        assert path.read_text() == 'NETWORK_MODE="flat"\n'
        assert harness.mgr._topology == NetworkTopology.VLAN_MANAGED
        status = await topology_routes.get_topology(current_user=MagicMock())
        assert status["data"]["mode"] == "flat"
        assert overlay_loops == []
    finally:
        resume.set()
        (outcome,) = await asyncio.wait_for(
            asyncio.gather(task, return_exceptions=True), timeout=5
        )

    cached = [
        c for c in harness.db.set.await_args_list if c.args[0] == TOPOLOGY_REDIS_KEY
    ]
    if failure == "write":
        assert isinstance(outcome, NetworkError)
        assert "step 'commit'" in str(outcome)
        assert "Previous mode restored" in str(outcome)
        assert harness.mgr.topology == NetworkTopology.FLAT_NETWORK
        assert config.SYSTEM_CONFIG["NETWORK_MODE"] == "flat"
        assert path.read_text() == 'NETWORK_MODE="flat"\n'
        assert not cached
        assert overlay_loops == []
    else:
        assert isinstance(outcome, dict)
        assert outcome["new_mode"] == "vlan"
        assert config.SYSTEM_CONFIG["NETWORK_MODE"] == "vlan"
        assert path.read_text() == 'NETWORK_MODE="vlan"\n'
        assert cached[0].args[1]["mode"] == "vlan"
        assert overlay_loops == [loop]
        status = await topology_routes.get_topology(current_user=MagicMock())
        assert status["data"]["mode"] == "vlan"
        assert status["data"]["reason"] == "unknown"


async def test_nm10_firewall_failure_restores_snapshot_and_old_rules(harness):
    mgr = harness.mgr
    before = {zid: z.model_dump() for zid, z in mgr.zones.items()}
    zones_dict_id = id(mgr.zones)

    fw = mgr._firewall_svc.create_firewall_rules_for_zone
    fw_calls: list[tuple[str, bool]] = []
    fail_once = {"armed": True}

    async def _fw(zone, flat_mode=False):
        fw_calls.append((zone.zone_id, flat_mode))
        if fail_once["armed"]:
            fail_once["armed"] = False
            raise RuntimeError("iptables refused")

    fw.side_effect = _fw

    with pytest.raises(NetworkError, match=r"step 'firewall'.*iptables refused"):
        await mgr.apply_topology_mode("vlan")

    manager_mod._set_system_value.assert_not_called()
    assert mgr.topology == NetworkTopology.FLAT_NETWORK
    assert id(mgr.zones) == zones_dict_id
    assert {zid: z.model_dump() for zid, z in mgr.zones.items()} == before
    failed = fw_calls[0]
    assert failed[1] is False
    rollback = fw_calls[1:]
    assert {zid for zid, _ in rollback} == set(FLAT_RANGES)
    assert all(flat for _, flat in rollback)
    deleted = {c[4:] for c in harness.rec.calls if c.startswith("del:")}
    assert deleted == {"eth1.5", "eth1.10", "eth1.20", "eth1.30", "eth1.99"} | {
        "br-admin",
        "br-trusted",
        "br-guest",
        "br-iot",
        "br-isolation",
    }
    assert not (deleted & {"br-lan", "eth1"})
    mgr._dhcp_svc.configure_dhcp.assert_not_awaited()
    assert mgr._persistence_svc.sync_zone_to_file_and_redis.await_count == 5
    actions = [
        c.kwargs["action"]
        for c in manager_mod.security_logger.log_admin_action.await_args_list
    ]
    assert actions == ["topology_mode_apply_failed"]
    from api.network.services.topology_detector import TOPOLOGY_REDIS_KEY

    assert not [
        c for c in harness.db.set.await_args_list if c.args[0] == TOPOLOGY_REDIS_KEY
    ]


async def test_nm10_dhcp_failure_reverts_dhcp_in_old_mode(harness):
    mgr = harness.mgr
    snapshot = mgr._dhcp_svc.snapshot_base_dnsmasq.return_value

    async def prepare(saved):
        assert saved is snapshot
        saved.prepared = b"vlan profile"
        harness.rec.calls.append("vlan_base_profile")

    mgr._dhcp_svc.prepare_base_dnsmasq_for_vlan_mode.side_effect = prepare
    mgr._dhcp_svc.restart_dnsmasq.side_effect = None
    mgr._dhcp_svc.restart_dnsmasq.return_value = False
    mgr._dhcp_svc.restart_dnsmasq.side_effect = [False, True]

    with pytest.raises(NetworkError, match="step 'dhcp'"):
        await mgr.apply_topology_mode("vlan")

    manager_mod._set_system_value.assert_not_called()
    dhcp_modes = [
        c.kwargs["flat_mode"] for c in mgr._dhcp_svc.configure_dhcp.await_args_list
    ]
    assert dhcp_modes == [False] * 5 + [True] * 5
    assert [
        c.kwargs["schedule_lease_reconcile"]
        for c in mgr._dhcp_svc.configure_dhcp.await_args_list
    ] == [True] * 5 + [False] * 5
    mgr._dhcp_svc.generate_flat_mode_hosts.assert_not_awaited()
    assert mgr.zones["guest"].bridge_name == "br-lan"
    mgr._dhcp_svc.restore_base_dnsmasq.assert_awaited_once_with(snapshot)
    assert harness.rec.calls.index("restore_base") < max(
        index for index, action in enumerate(harness.rec.calls) if action == "dhcp"
    )


@pytest.mark.parametrize("removal_fails", [False, True])
async def test_dhcp_rebuild_clears_disabled_fragments_before_restart(
    harness, removal_fails
):
    mgr = harness.mgr
    mgr.zones["guest"].dhcp_enabled = False
    dhcp = mgr._dhcp_svc

    async def remove(zone_id, *, skip_restart):
        assert zone_id == "guest" and skip_restart is True
        harness.rec.calls.append("remove_guest_dhcp")
        if removal_fails:
            raise OSError("fragment removal refused")

    dhcp.remove_zone_dhcp.side_effect = remove
    if removal_fails:
        with pytest.raises(OSError, match="fragment removal refused"):
            await mgr._regenerate_all_zone_dhcp(is_flat=True)
        dhcp.restart_dnsmasq.assert_not_awaited()
    else:
        await mgr._regenerate_all_zone_dhcp(is_flat=True)
        dhcp.restart_dnsmasq.assert_awaited_once()
        assert harness.rec.calls.index("remove_guest_dhcp") < harness.rec.calls.index(
            "dnsmasq_restart"
        )
    assert all(
        call.args[0].zone_id != "guest" for call in dhcp.configure_dhcp.await_args_list
    )


async def test_nm10_preflight_refuses_vlan_without_base_interface(harness):
    mgr = harness.mgr
    harness.existing.discard("eth1")

    with pytest.raises(ValidationError, match="eth1 does not exist"):
        await mgr.apply_topology_mode("vlan")

    assert harness.rec.calls == []
    manager_mod._set_system_value.assert_not_called()
    mgr._firewall_svc.create_firewall_rules_for_zone.assert_not_awaited()
    mgr._persistence_svc.sync_zone_to_file_and_redis.assert_not_awaited()
    assert mgr.zones["guest"].bridge_name == "br-lan"
    assert mgr.topology == NetworkTopology.FLAT_NETWORK


async def test_nm10_preflight_refuses_vlan_when_probe_fails(harness):
    mgr = harness.mgr
    mgr._interface_svc.probe_vlan_capability.side_effect = NetworkError(
        "Cannot create VLAN on eth1: Operation not supported"
    )

    with pytest.raises(ValidationError, match="cannot create a VLAN"):
        await mgr.apply_topology_mode("vlan")

    manager_mod._set_system_value.assert_not_called()
    mgr._interface_svc.create_vlan_interface.assert_not_awaited()
    mgr._persistence_svc.sync_zone_to_file_and_redis.assert_not_awaited()


async def test_nm10_preflight_refuses_flat_without_br_lan(harness):
    mgr = harness.mgr
    mgr._topology = NetworkTopology.VLAN_MANAGED
    harness.existing.discard("br-lan")

    with pytest.raises(ValidationError, match="br-lan does not exist"):
        await mgr.apply_topology_mode("flat")

    manager_mod._set_system_value.assert_not_called()


async def test_nm10_unknown_mode_rejected(harness):
    with pytest.raises(ValidationError, match="Unknown topology mode"):
        await harness.mgr.apply_topology_mode("mesh")
    manager_mod._set_system_value.assert_not_called()


async def test_nm10_holds_crud_lock_for_whole_switch(harness):
    mgr = harness.mgr
    seen_locked: list[bool] = []

    async def _fw(zone, flat_mode=False):
        seen_locked.append(mgr._crud_lock.locked())

    mgr._firewall_svc.create_firewall_rules_for_zone.side_effect = _fw
    await mgr.apply_topology_mode("vlan")
    assert seen_locked and all(seen_locked)
    assert not mgr._crud_lock.locked()


async def test_topology_rechecks_expected_mode_after_waiting_for_another_change(
    harness,
):
    mgr = harness.mgr
    started = asyncio.Event()
    resume = asyncio.Event()
    preflight = mgr._preflight_topology

    async def paused_preflight(target):
        started.set()
        await resume.wait()
        await preflight(target)

    mgr._preflight_topology = AsyncMock(side_effect=paused_preflight)

    async def apply_stale_mode():
        with pytest.raises(TopologyModeConflictError) as error:
            await mgr.apply_topology_mode("flat", expected_current_mode="flat")
        assert error.value.current_mode == "vlan"

    async with asyncio.timeout(5), asyncio.TaskGroup() as tasks:
        first = tasks.create_task(
            mgr.apply_topology_mode("vlan", expected_current_mode="flat")
        )
        await started.wait()
        assert mgr.topology == NetworkTopology.FLAT_NETWORK
        stale = tasks.create_task(apply_stale_mode())
        await asyncio.sleep(0)
        assert not stale.done()
        resume.set()

    assert first.result()["new_mode"] == mgr.topology.value == "vlan"
    mgr._preflight_topology.assert_awaited_once_with(NetworkTopology.VLAN_MANAGED)
    mgr._dhcp_svc.restart_dnsmasq.assert_awaited_once()
    manager_mod._set_system_value.assert_called_once_with("NETWORK_MODE", "vlan")


async def test_topology_cancel_finishes_switch_under_crud_lock(harness):
    mgr = harness.mgr
    started = asyncio.Event()
    resume = asyncio.Event()
    original = mgr._interface_svc.create_bridge.side_effect

    async def delayed_bridge(zone, *, strict=False):
        started.set()
        await resume.wait()
        await original(zone, strict=strict)

    mgr._interface_svc.create_bridge.side_effect = delayed_bridge
    task = asyncio.create_task(mgr.apply_topology_mode("vlan"))
    try:
        await asyncio.wait_for(started.wait(), timeout=5)
        from api.auth.services.ip_reconciler import IPReconciler

        reconciler = IPReconciler()
        reconciler._reconcile_all = AsyncMock()
        await reconciler.run_once(force=True)
        reconciler._reconcile_all.assert_not_awaited()
        task.cancel()
        await asyncio.sleep(0)
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
        assert mgr._crud_lock.locked()
        manager_mod._set_system_value.assert_not_called()
    finally:
        resume.set()
        (outcome,) = await asyncio.wait_for(
            asyncio.gather(task, return_exceptions=True), timeout=5
        )

    assert isinstance(outcome, asyncio.CancelledError)
    assert mgr.topology == NetworkTopology.VLAN_MANAGED
    assert not mgr._crud_lock.locked()
    manager_mod._set_system_value.assert_called_once_with("NETWORK_MODE", "vlan")


async def test_address_reconciliation_can_run_during_post_commit_switch_sync(
    harness, monkeypatch
):
    from api.auth.services import ip_reconciler
    from api.network.services.topology_detector import TOPOLOGY_REDIS_KEY

    started = asyncio.Event()
    resume = asyncio.Event()
    flat_modes = []

    async def sync_zones():
        started.set()
        await resume.wait()
        return {"switch": True}

    async def reconcile_addresses():
        flat_modes.append(await ip_reconciler._detect_flat_mode())

    harness.db.set.return_value = False
    harness.db.get.return_value = {"mode": "flat"}
    monkeypatch.setattr(ip_reconciler, "db", harness.db)
    monkeypatch.setattr("api.network.zones.zone_manager", harness.mgr)
    monkeypatch.setattr(
        "api.network.switch.orchestrator.switch_orchestrator",
        SimpleNamespace(
            _initialized=True,
            has_managed_switch=True,
            sync_zones_to_switch=sync_zones,
        ),
    )
    reconciler = ip_reconciler.IPReconciler()
    reconcile = AsyncMock(side_effect=reconcile_addresses)
    monkeypatch.setattr(reconciler, "_reconcile_all", reconcile)
    task = asyncio.create_task(harness.mgr.apply_topology_mode("vlan"))
    try:
        await asyncio.wait_for(started.wait(), timeout=5)
        manager_mod._set_system_value.assert_called_once_with("NETWORK_MODE", "vlan")
        assert any(
            c.args[0] == TOPOLOGY_REDIS_KEY and c.args[1]["mode"] == "vlan"
            for c in harness.db.set.await_args_list
        )
        assert harness.mgr._crud_lock.locked()
        await reconciler.run_once(force=True)
        reconcile.assert_awaited_once()
        assert flat_modes == [False]
        assert not any(
            c.args[0] == TOPOLOGY_REDIS_KEY for c in harness.db.get.await_args_list
        )
    finally:
        resume.set()
        result = await asyncio.wait_for(task, timeout=5)

    assert result["switch_synced"] is True


async def test_vlan_cleanup_failure_cannot_roll_back_a_committed_flat_mode(harness):
    mgr = harness.mgr
    mgr._topology = NetworkTopology.VLAN_MANAGED
    mgr._teardown_vlan_links = AsyncMock(side_effect=OSError("link cleanup failed"))
    result = await mgr.apply_topology_mode("flat")
    assert result["new_mode"] == mgr.topology.value == "flat"
    manager_mod._set_system_value.assert_called_once_with("NETWORK_MODE", "flat")
    assert all(
        call.kwargs["flat_mode"]
        for call in mgr._dhcp_svc.configure_dhcp.await_args_list
    )
    manager_mod.security_logger.log_admin_action.assert_awaited_once()
    action = manager_mod.security_logger.log_admin_action.await_args.kwargs["action"]
    assert action == "topology_mode_applied"


@pytest.mark.parametrize("remove_ok", [True, False])
async def test_topology_bridge_failure_rolls_back_partly_created_pair(
    harness, remove_ok
):
    mgr = harness.mgr
    bridged = []

    async def fail_bridge(zone, *, strict=False):
        assert strict
        bridged.append(zone)
        assert zone.interface_name in harness.existing
        raise RuntimeError("bridge creation failed")

    original_delete = mgr._interface_svc.delete_interface.side_effect

    async def delete_link(name):
        if name == bridged[0].interface_name and not remove_ok:
            return False
        return await original_delete(name)

    mgr._interface_svc.create_bridge.side_effect = fail_bridge
    mgr._interface_svc.delete_interface.side_effect = delete_link
    expected = "Previous mode restored" if remove_ok else "Rollback incomplete"
    with pytest.raises(NetworkError, match=expected):
        await mgr.apply_topology_mode("vlan")

    zone = bridged[0]
    assert mgr.topology == NetworkTopology.FLAT_NETWORK
    assert (zone.interface_name not in harness.existing) is remove_ok
    assert mgr._interface_svc.delete_interface.await_args_list[-1].args == (
        zone.interface_name,
    )
    details = manager_mod.security_logger.log_admin_action.await_args.kwargs["details"]
    assert details["rollback_complete"] is remove_ok
    assert (zone.interface_name in details["links_removed"]) is remove_ok
    assert mgr.topology_recovery_required is not remove_ok
    assert mgr.live_topology == (NetworkTopology.FLAT_NETWORK if remove_ok else None)


async def test_incomplete_topology_rollback_defers_dhcp_until_successful_reapply(
    harness, monkeypatch, tmp_path
):
    from api.auth.services import ip_reconciler
    from api.network.zones.services import persistence_service

    mgr = harness.mgr
    persistence = persistence_service.PersistenceService()
    marker = tmp_path / "topology-recovery.pending"
    monkeypatch.setattr(persistence, "_topology_recovery_path", lambda: marker)
    monkeypatch.setattr(
        persistence_service, "schedule_lbu_commit_debounced", MagicMock()
    )
    mgr._persistence_svc.write_topology_recovery = persistence.write_topology_recovery
    start_dnsmasq = mgr._dhcp_svc.restart_dnsmasq
    start_dnsmasq.side_effect = [False, False, False, True, True]
    with pytest.raises(NetworkError, match="Rollback incomplete"):
        await mgr.apply_topology_mode("vlan")
    assert mgr.topology_recovery_required
    assert marker.is_file()

    restarted = _Harness().mgr
    restarted._initialized = False
    restarted.topology_recovery_required = False
    restarted._persistence_svc.topology_recovery_pending = (
        persistence.topology_recovery_pending
    )
    restarted._load_startup_zone_records = AsyncMock()
    restarted._prepare_startup_zone_topology = AsyncMock()
    restarted._restore_startup_zone_firewall = AsyncMock(return_value=True)
    restarted._create_default_zones = AsyncMock(return_value=True)
    restarted._start_zone_runtime_services = AsyncMock(return_value=True)
    await restarted.initialize()
    assert restarted.topology_recovery_required
    assert restarted.live_topology is None

    with pytest.raises(NetworkError, match="Previous topology still requires recovery"):
        await mgr.apply_topology_mode("vlan")
    assert mgr.topology_recovery_required

    monkeypatch.setattr(ip_reconciler, "db", harness.db)
    monkeypatch.setattr("api.network.zones.zone_manager", mgr)
    recover_revocations = AsyncMock()
    monkeypatch.setattr(
        "api.certificates.network.revocation_recovery.recover_revocations",
        recover_revocations,
    )
    reconciler = ip_reconciler.IPReconciler()
    reconcile_zones = AsyncMock()
    monkeypatch.setattr(reconciler, "_reconcile_zones", reconcile_zones)

    await reconciler.run_once(force=True)
    recover_revocations.assert_awaited_once()
    reconcile_zones.assert_not_awaited()
    harness.db.get.assert_not_awaited()

    await mgr.apply_topology_mode("vlan")
    assert mgr.topology_recovery_required is False
    assert mgr.live_topology == NetworkTopology.VLAN_MANAGED
    assert not marker.exists()


async def test_topology_switch_refuses_to_mutate_without_recovery_marker(harness):
    mgr = harness.mgr
    mgr._persistence_svc.write_topology_recovery.side_effect = OSError("write refused")
    with pytest.raises(
        NetworkError, match="Could not persist topology recovery marker"
    ):
        await mgr.apply_topology_mode("vlan")
    assert mgr.topology == NetworkTopology.FLAT_NETWORK
    mgr._interface_svc.create_vlan_interface.assert_not_awaited()
    mgr._firewall_svc.create_firewall_rules_for_zone.assert_not_awaited()
    mgr._dhcp_svc.configure_dhcp.assert_not_awaited()
    manager_mod._set_system_value.assert_not_called()


@pytest.mark.skipif(os.name != "posix", reason="directory fsync is used on POSIX")
async def test_topology_switch_requires_recovery_directory_fsync(
    harness, monkeypatch, tmp_path
):
    from api.network.zones.services.persistence_service import PersistenceService

    persistence = PersistenceService()
    marker = tmp_path / "topology-recovery.pending"
    monkeypatch.setattr(persistence, "_topology_recovery_path", lambda: marker)
    mgr = harness.mgr
    mgr._persistence_svc.write_topology_recovery = persistence.write_topology_recovery
    fsync = os.fsync

    def fail_directory_sync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("directory sync refused")
        fsync(fd)

    with monkeypatch.context() as files:
        files.setattr(os, "fsync", fail_directory_sync)
        with pytest.raises(
            NetworkError, match="Could not persist topology recovery marker"
        ):
            await mgr.apply_topology_mode("vlan")

    assert marker.read_text() == "pending\n"
    assert mgr.topology == NetworkTopology.FLAT_NETWORK
    mgr._interface_svc.create_vlan_interface.assert_not_awaited()
    mgr._firewall_svc.create_firewall_rules_for_zone.assert_not_awaited()
    mgr._dhcp_svc.configure_dhcp.assert_not_awaited()
    manager_mod._set_system_value.assert_not_called()


async def test_topology_switch_reports_recovery_if_marker_cannot_be_cleared(harness):
    mgr = harness.mgr
    mgr._persistence_svc.write_topology_recovery.side_effect = [
        None,
        OSError("unlink refused"),
    ]
    result = await mgr.apply_topology_mode("vlan")
    assert result["new_mode"] == "vlan"
    assert mgr.topology_recovery_required
    assert mgr.live_topology is None
    manager_mod._set_system_value.assert_called_once_with("NETWORK_MODE", "vlan")


async def test_nm32_delete_zone_removes_leftover_keys(harness, monkeypatch):
    mgr = harness.mgr
    mgr._validate_zone_deletion = AsyncMock()
    mgr._remove_inter_zone_references = AsyncMock(return_value=[])
    harness.db.delete_durable = AsyncMock(return_value=True)
    harness.db.srem = AsyncMock()

    ok, _msg = await mgr.delete_zone("guest", force=True)
    assert ok

    deleted = [c.args[0] for c in harness.db.delete.await_args_list]
    harness.db.delete_durable.assert_awaited_once_with("network_zone:guest")
    harness.db.srem.assert_awaited_once_with("index:network_zone", "network_zone:guest")
    assert zone_count_key("guest") in deleted
    assert zone_devices_index_key("guest") in deleted
    assert "zone_certificates:guest" in deleted


class _CounterDB:
    def __init__(self) -> None:
        self.store: dict = {}
        self.counters: dict[str, int] = {}

    async def set(self, key, value, **kw):
        if key.startswith("zone:assignment_count:"):
            self.counters[key] = int(value)
        else:
            self.store[key] = value
        return True

    async def get(self, key, **kw):
        return self.store.get(key)

    async def delete(self, key, **kw):
        return self.store.pop(key, None) is not None

    async def scan(self, cursor=0, match="*", count=100, **kw):
        import fnmatch

        return 0, [k for k in self.store if fnmatch.fnmatch(k, match)]

    async def incr(self, key, amount=1):
        self.counters[key] = self.counters.get(key, 0) + amount
        return self.counters[key]

    async def sadd(self, *a, **k):
        return 1

    async def srem(self, *a, **k):
        return 1


def _device_service() -> DeviceService:
    zones = {
        zid: MagicMock(
            zone_id=zid,
            zone_name=zid.title(),
            device_count=0,
            model_dump=lambda zid=zid: {"zone_id": zid},
        )
        for zid in ("isolation", "trusted")
    }
    svc = DeviceService(zones)
    svc.get_zone_device_count = AsyncMock(return_value=0)
    return svc


@pytest.fixture
def counter_db(monkeypatch):
    fake = _CounterDB()
    monkeypatch.setattr(device_mod, "db", fake)
    monkeypatch.setattr(device_mod.audit_logger, "log_security_event", AsyncMock())
    return fake


async def test_nm32_begin_zone_change_decrements_old_zone(counter_db):
    svc = _device_service()
    mac = "aa:bb:cc:dd:ee:01"
    counter_db.store["zone_assignment:aabbccddee01_isolation"] = {
        "device_mac": mac,
        "zone_id": "isolation",
    }
    counter_db.counters[zone_count_key("isolation")] = 3

    _assignment, old = await svc.begin_zone_change(mac, "phone", "trusted", "admin")

    assert old == ["isolation"]
    assert counter_db.counters[zone_count_key("isolation")] == 2
    assert counter_db.counters[zone_count_key("trusted")] == 1


async def test_nm32_begin_zone_change_counter_floors_at_zero(counter_db):
    svc = _device_service()
    mac = "aa:bb:cc:dd:ee:02"
    counter_db.store["zone_assignment:aabbccddee02_isolation"] = {
        "device_mac": mac,
        "zone_id": "isolation",
    }
    counter_db.counters[zone_count_key("isolation")] = 0

    await svc.begin_zone_change(mac, "phone", "trusted", "admin")

    assert counter_db.counters[zone_count_key("isolation")] == 0


def test_nm32_unknown_targets_reported_for_operator_input():
    live = {"admin", "trusted", "guest", "iot", "isolation"}
    assert unknown_inter_zone_targets({"ghost", "dmz"}, live) == {"ghost", "dmz"}
    assert unknown_inter_zone_targets({"all", "internet"}, live) == set()
    assert unknown_inter_zone_targets(live, live) == set()
    assert unknown_inter_zone_targets({"iot"}, {"admin"}) == set()


def test_nm32_manager_warns_but_does_not_raise_on_unknown_key(harness, caplog):
    zones = dict(harness.mgr.zones)
    guest = zones["guest"]
    guest.inter_zone_access = dict(guest.inter_zone_access) | {"dmz": True}

    with caplog.at_level("WARNING"):
        ZoneManager._assert_inter_zone_symmetry(zones)

    assert any("unknown zones" in r.message for r in caplog.records)
    caplog.clear()
    guest.inter_zone_access = dict(guest.inter_zone_access)
    del guest.inter_zone_access["dmz"]
    guest.inter_zone_access["internet"] = True
    with caplog.at_level("WARNING"):
        ZoneManager._assert_inter_zone_symmetry(zones)
    assert not [r for r in caplog.records if "unknown zones" in r.message]


async def test_nm32_create_still_validates_the_rest_of_the_matrix(harness):
    mgr = harness.mgr
    mgr._validate_zone_config = AsyncMock()
    guest = mgr.zones["guest"]
    other = next(z for z in mgr.zones if z not in ("guest",))
    guest.inter_zone_access = dict(guest.inter_zone_access)
    guest.inter_zone_access.pop(other, None)
    zone = _zone(
        "guest",
        zone_id="lab",
        zone_name="Lab",
        zone_type=ZoneType.GUEST,
        vlan_id=40,
        flat_mode_ip_start="192.168.1.160",
        flat_mode_ip_end="192.168.1.170",
        inter_zone_access={"admin": False},
    )
    with pytest.raises(ValidationError, match=r"missing entries"):
        await mgr.create_zone(zone)

    mgr._interface_svc.configure_flat_zone.assert_not_awaited()
    mgr._dhcp_svc.configure_dhcp.assert_not_awaited()
    assert "lab" not in mgr.zones
    assert all("lab" not in z.inter_zone_access for z in mgr.zones.values())


def test_nm32_default_zone_names_stay_accepted_during_bootstrap():
    only_isolation = {"isolation": _zone("isolation")}
    ZoneManager._assert_inter_zone_symmetry(only_isolation)


@pytest.mark.parametrize(
    "name", ["br-lan", "eth1", "eth1.4094", "br-guest", "a", "b" * 15, "w_lan0"]
)
def test_nm33_valid_interface_names(name):
    assert validate_interface_name(name) == name


@pytest.mark.parametrize(
    "name",
    [
        "",
        "-x",
        "BR-LAN",
        "br lan",
        "br-lan;rm",
        "b" * 16,
        "1eth",
        "eth$1",
        None,
        ["br-lan"],
    ],
)
def test_nm33_invalid_interface_names(name):
    with pytest.raises(ValidationError, match="Invalid interface name"):
        validate_interface_name(name)


@pytest.fixture
def iface_svc(monkeypatch):
    executed: list[list[str]] = []

    async def _exec(cmd, *a, **k):
        executed.append(list(cmd))
        return (0, "", "")

    monkeypatch.setattr(iface_mod, "_execute_validated_command", _exec)
    monkeypatch.setattr(
        iface_mod.CommandExecutor,
        "execute_validated_command",
        AsyncMock(return_value=SimpleNamespace(return_code=0, stdout="", stderr="")),
    )
    svc = InterfaceService.__new__(InterfaceService)
    svc._logger = MagicMock()
    svc.base_interface = "br-lan"
    svc.vlan_base_interface = "eth1"
    svc.ip_path = "/sbin/ip"
    svc.executed = executed
    return svc


async def test_nm33_create_bridge_rejects_bad_name_before_any_command(iface_svc):
    zone = _zone("guest", bridge_name="br-guest;reboot", interface_name="eth1.20")
    with pytest.raises(ValidationError, match="Invalid bridge name"):
        await iface_svc.create_bridge(zone)
    assert iface_svc.executed == []
    iface_mod.CommandExecutor.execute_validated_command.assert_not_awaited()


async def test_nm33_create_vlan_rejects_bad_name_before_any_command(iface_svc):
    zone = _zone("guest", bridge_name="br-guest", interface_name="eth1.20 up")
    with pytest.raises(ValidationError, match="Invalid VLAN interface name"):
        await iface_svc.create_vlan_interface(zone)
    assert iface_svc.executed == []
    iface_mod.CommandExecutor.execute_validated_command.assert_not_awaited()


async def test_tagged_traffic_probe_does_not_modify_existing_interfaces(monkeypatch):
    from api.network.services import topology_detector

    detector = topology_detector.TopologyDetector
    run = AsyncMock(return_value=SimpleNamespace(return_code=2, stderr="File exists"))
    monkeypatch.setattr(
        detector, "_interface_has_carrier", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(
        topology_detector.CommandExecutor, "execute_validated_command", run
    )

    assert await detector._check_tagged_traffic("eth0") is False
    assert run.await_count == len(topology_detector.PROBE_VLAN_IDS)
    assert all(
        call.kwargs["cmd"][:3] == ["ip", "link", "add"] for call in run.await_args_list
    )


async def test_nm33_probe_creates_and_always_deletes_the_pair(iface_svc):
    await iface_svc.probe_vlan_capability()
    adds = [c for c in iface_svc.executed if c[1:3] == ["link", "add"]]
    dels = [c for c in iface_svc.executed if c[1:3] == ["link", "del"]]
    assert [c[6] if "vlan" in c else c[4] for c in adds] == ["eth1.4094", "br-zprobe"]
    assert {c[3] for c in dels} == {"eth1.4094", "br-zprobe"}
    for c in adds + dels:
        for token in c:
            assert ";" not in token
