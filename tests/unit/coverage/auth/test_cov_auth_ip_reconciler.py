from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_auth_helpers import install_db

from api.auth.services.ip_reconciler import (
    IPReconciler,
    _detect_flat_mode,
    _get_zone_range,
    _get_zone_v6_subnet,
)

MAC = "aa:bb:cc:dd:ee:01"
MAC2 = "aa:bb:cc:dd:ee:02"
ADMIN_ZONE = {"dhcp_range_start": "192.168.1.2", "dhcp_range_end": "192.168.1.20"}
TRUSTED_ZONE = {
    "flat_mode_ip_start": "192.168.1.100",
    "flat_mode_ip_end": "192.168.1.150",
    "ipv6_enabled": True,
    "subnet_v6": "fd00:1::/64",
}


@pytest.fixture
def db(monkeypatch):
    return install_db(monkeypatch)


@pytest.fixture
def rec(monkeypatch, tmp_path):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    r = IPReconciler()
    r._phase_a_macs = set()
    return r


def _cfg(**net):
    defaults = {
        "SETUP_LAN_DHCP_START": "192.168.1.200",
        "SETUP_LAN_DHCP_END": "192.168.1.220",
        "IPV6_ENABLED": True,
        "IP_RECONCILER_MIN_GAP_SECONDS": 120,
        "IP_RECONCILER_MAX_PASS_SECONDS": 60,
    }
    defaults.update(net)
    return SimpleNamespace(network=SimpleNamespace(**defaults))


def _dhcp(lease=None, pin=True, released=True):
    svc = MagicMock()
    svc.current_lease_ip = AsyncMock(side_effect=lambda mac: (lease or {}).get(mac))
    svc.generate_flat_mode_hosts = AsyncMock(return_value=True)
    svc.reload_dnsmasq = AsyncMock(return_value=True)
    svc.verify_admin_pin_present = AsyncMock(return_value=pin)
    svc.ensure_admin_pin = AsyncMock(return_value=False)
    svc.release_and_remove_lease = AsyncMock(return_value=released)
    svc.nudge_client_redhcp = AsyncMock(return_value="arp")
    svc._find_mac_for_cert = AsyncMock(return_value=None)
    return svc


def test_zone_range_and_v6_subnet_helpers():
    assert _get_zone_range(ADMIN_ZONE) == ("192.168.1.2", "192.168.1.20")
    assert _get_zone_range(TRUSTED_ZONE) == ("192.168.1.100", "192.168.1.150")
    assert _get_zone_range({}) == (None, None)
    assert _get_zone_v6_subnet(TRUSTED_ZONE) == "fd00:1::/64"
    assert _get_zone_v6_subnet({"subnet_v6": "fd00::/64"}) is None
    assert _get_zone_v6_subnet({"ipv6_enabled": True, "subnet_v6": ""}) is None


async def test_detect_flat_mode(db, monkeypatch):
    from api.network.zones.models import NetworkTopology

    monkeypatch.setattr(
        "api.network.zones.zone_manager", SimpleNamespace(live_topology=None)
    )
    assert await _detect_flat_mode() is False
    db.store["system:network_topology"] = {"mode": NetworkTopology.FLAT_NETWORK.value}
    assert await _detect_flat_mode() is True
    db.store["system:network_topology"] = {"mode": "vlan"}
    assert await _detect_flat_mode() is False
    db.store["system:network_topology"] = "flat"
    assert await _detect_flat_mode() is False


async def test_detect_flat_mode_uses_local_manager_if_cache_is_unavailable(
    db, monkeypatch
):
    from api.network.zones.models import NetworkTopology

    monkeypatch.setattr(
        "api.network.zones.zone_manager",
        SimpleNamespace(live_topology=NetworkTopology.FLAT_NETWORK),
    )
    db.get = AsyncMock(side_effect=OSError("Redis unavailable"))
    assert await _detect_flat_mode() is True
    db.get.assert_not_awaited()


def test_scan_stats_and_thresholds(rec):
    assert rec._format_scan_stats() == ""
    rec._record_scan("b:*", 2)
    rec._record_scan("a:*", 1)
    rec._record_scan("b:*", 3)
    assert rec._format_scan_stats() == " scans[a:*=1 b:*=5]"
    rec._reset_scan_stats()
    assert rec._format_scan_stats() == ""
    with patch("api.core.config._get_system_value", return_value="12.5"):
        assert IPReconciler._slow_pass_threshold_seconds() == 12.5
    with patch("api.core.config._get_system_value", return_value="bogus"):
        assert IPReconciler._slow_pass_threshold_seconds() == 60.0
    with patch("api.core.config.get_config", return_value=_cfg()):
        assert rec._min_gap_seconds() == 120
        assert rec._max_pass_seconds() == 60
    with patch("api.core.config.get_config", side_effect=RuntimeError("x")):
        assert rec._min_gap_seconds() == 120
        assert rec._max_pass_seconds() == 60


def test_classify_force_release():
    c = IPReconciler._classify_force_release
    assert c("192.168.1.205", 0, "192.168.1.200", "192.168.1.220") == (
        True,
        "stale setup-pool lease",
    )
    assert c("192.168.1.50", 1, "192.168.1.200", "192.168.1.220") == (False, "")
    ok, reason = c("192.168.1.50", 2, "192.168.1.200", "192.168.1.220")
    assert ok is True and "stuck 2+" in reason


async def test_stuck_counter_and_nudge(rec, db):
    assert await rec._bump_stuck_counter("AA:BB:CC:DD:EE:01") == 1
    assert await rec._bump_stuck_counter(MAC) == 2
    assert db.expires[f"ip_reconciler:stuck:{MAC}"] == rec._STUCK_COUNTER_TTL
    db.store[f"ip_reconciler:stuck:{MAC}"] = "garbage"
    assert await rec._bump_stuck_counter(MAC) == 1
    await rec._clear_stuck_counter(MAC)
    assert f"ip_reconciler:stuck:{MAC}" not in db.store

    assert await rec._nudge_once(MAC) is True
    assert await rec._nudge_once(MAC) is False
    assert db.expires[f"ip_reconciler:nudged:{MAC}"] == rec._NUDGE_ONCE_TTL


async def test_ensure_cross_bridge_grant(rec, db):
    za = MagicMock()
    za._create_cross_bridge_admin_rules = AsyncMock(return_value=True)
    with patch("api.auth.services.zone_assigner.zone_assigner", za):
        assert await rec._ensure_cross_bridge_grant(MAC, "192.168.1.76") is True
        za._create_cross_bridge_admin_rules.assert_awaited_once_with(
            "192.168.1.76", MAC
        )
        db.store["cross_bridge_admin:192.168.1.76"] = {"x": 1}
        assert await rec._ensure_cross_bridge_grant(MAC, "192.168.1.76") is False
        za._create_cross_bridge_admin_rules = AsyncMock(side_effect=RuntimeError())
        assert await rec._ensure_cross_bridge_grant(MAC, "192.168.1.77") is False


async def test_transition_detection(rec, db):
    assert await rec._is_device_in_transition(MAC, "u1") is False
    db.store["zone_transition:device:u1"] = {"status": "pending"}
    assert await rec._is_device_in_transition(MAC, "u1") is True
    db.store["zone_transition:device:u1"] = {"status": "completed"}
    assert await rec._is_device_in_transition(MAC, "u1") is False
    db.store[f"ip_zone_mismatch_fix:{MAC}"] = "1"
    assert await rec._is_device_in_transition(MAC) is True


async def test_get_lease_ip(rec, db):
    assert await rec._get_lease_ip(MAC) is None
    db.store[f"dhcp_lease:{MAC}"] = {"ip_address": "192.168.1.9"}
    assert await rec._get_lease_ip(MAC) == "192.168.1.9"
    svc = _dhcp(lease={MAC: "192.168.1.10"})
    assert await rec._get_lease_ip(MAC, svc) == "192.168.1.10"


async def test_run_once_min_gap_skips(rec, db):
    db.store[rec.LAST_PASS_KEY] = time.time() - 5
    with (
        patch("api.core.config.get_config", return_value=_cfg()),
        patch.object(rec, "_reconcile_all", AsyncMock()) as run_all,
    ):
        await rec.run_once()
    run_all.assert_not_awaited()


async def test_run_once_runs_and_releases_lock(rec, db):
    db.store[rec.LAST_PASS_KEY] = "unreadable"
    with patch.object(rec, "_reconcile_all", AsyncMock()) as run_all:
        await rec.run_once()
    run_all.assert_awaited_once()
    assert isinstance(db.store[rec.LAST_PASS_KEY], float)


async def test_run_once_uses_router_lock_when_cooldown_read_fails(rec, db):
    with (
        patch.object(db, "get", AsyncMock(side_effect=OSError("storage unavailable"))),
        patch.object(rec, "_reconcile_all", AsyncMock()) as run_all,
    ):
        await rec.run_once()
    run_all.assert_awaited_once()


async def test_run_once_cancellation_releases_router_lock(rec, db):
    first_entered = asyncio.Event()
    first_blocked = asyncio.Event()
    other = IPReconciler()

    async def pause():
        first_entered.set()
        await first_blocked.wait()

    with (
        patch.object(rec, "_reconcile_all", pause),
        patch.object(other, "_reconcile_all", AsyncMock()) as other_run,
    ):
        first = asyncio.create_task(rec.run_once(force=True))
        try:
            await asyncio.wait_for(first_entered.wait(), timeout=2)
            await other.run_once(force=True)
            other_run.assert_not_awaited()
            assert rec.LAST_PASS_KEY not in db.store
        finally:
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first

        await other.run_once()
        other_run.assert_not_awaited()
        await other.run_once(force=True)
        other_run.assert_awaited_once()


async def test_run_once_error_releases_router_lock(rec, db):
    with patch.object(rec, "_reconcile_all", AsyncMock(side_effect=RuntimeError())):
        await rec.run_once(force=True)
    with patch.object(rec, "_reconcile_all", AsyncMock()) as run_all:
        await rec.run_once(force=True)
    run_all.assert_awaited_once()
    assert isinstance(db.store[rec.LAST_PASS_KEY], float)


async def test_run_once_holds_work_when_lock_storage_is_unavailable(rec, db):
    with (
        patch("api.auth.security_lock._lock_directory", side_effect=PermissionError),
        patch.object(rec, "_reconcile_all", AsyncMock()) as run_all,
    ):
        await rec.run_once(force=True)
    run_all.assert_not_awaited()
    assert rec.LAST_PASS_KEY not in db.store


async def test_reconcile_all_runs_phases_in_order(rec, db):
    order: list[str] = []

    def _phase(label):
        async def _run(*_a, **_k):
            order.append(label)

        return _run

    with (
        patch("api.network.zones.services.dhcp_service.DHCPService", MagicMock()),
        patch.object(rec, "_reconcile_admin_devices", _phase("A")),
        patch.object(rec, "_reconcile_zones", _phase("B")),
        patch.object(rec, "_reconcile_cert_assignments", _phase("C")),
        patch.object(rec, "_resume_pending_migrations", _phase("D")),
        patch.object(rec, "_reconcile_ipv6_zones", _phase("E")),
        patch.object(IPReconciler, "_slow_pass_threshold_seconds", return_value=0.0),
    ):
        rec._record_scan("x:*", 1)
        await rec._reconcile_all()
    assert order == ["A", "B", "C", "D", "E"]
    assert rec._scan_stats == {}


async def test_reconcile_all_budget_exhausted_and_timeout(rec, db):
    called: list[str] = []

    async def _slow(*_a, **_k):
        called.append("A")
        await asyncio.sleep(5)

    async def _never(*_a, **_k):
        called.append("late")

    rec.PHASE_TIMEOUT = 0.01
    with (
        patch("api.network.zones.services.dhcp_service.DHCPService", MagicMock()),
        patch.object(rec, "_max_pass_seconds", return_value=0.02),
        patch.object(rec, "_reconcile_admin_devices", _slow),
        patch.object(rec, "_reconcile_zones", _slow),
        patch.object(rec, "_reconcile_cert_assignments", _slow),
        patch.object(rec, "_resume_pending_migrations", _slow),
        patch.object(rec, "_reconcile_ipv6_zones", _never),
    ):
        await rec._reconcile_all()
    assert "A" in called
    assert "late" not in called


def _patch_phase_a(admin=True):
    return (
        patch(
            "api.core.admin_state.is_admin_configured",
            AsyncMock(return_value=admin),
        ),
        patch("api.core.config.get_config", return_value=_cfg()),
    )


async def test_phase_a_stage1_skips(rec, db):
    db.store["cert_ip_binding:device:u1"] = {"zone": "admin", "mac_address": MAC}
    svc = _dhcp()
    p1, p2 = _patch_phase_a(admin=False)
    with p1, p2:
        await rec._reconcile_admin_devices(True, svc)
    svc.reload_dnsmasq.assert_not_awaited()


async def test_phase_a_in_range_clears_counter(rec, db):
    db.store["network_zone:admin"] = ADMIN_ZONE
    db.store["cert_ip_binding:device:u1"] = {"zone": "admin", "mac_address": MAC}
    db.store["cert_ip_binding:device:u2"] = {"zone": "", "mac_address": MAC2}
    db.store["cert_ip_binding:device:u3"] = "not-a-dict"
    db.store["cert_ip_binding:device:u4"] = {"zone": "nozone", "mac_address": MAC2}
    db.store[f"ip_reconciler:stuck:{MAC}"] = 3
    svc = _dhcp(lease={MAC: "192.168.1.5"})
    p1, p2 = _patch_phase_a()
    with p1, p2:
        await rec._reconcile_admin_devices(True, svc)
    assert f"ip_reconciler:stuck:{MAC}" not in db.store
    svc.reload_dnsmasq.assert_not_awaited()


async def test_phase_a_unresolvable_mac(rec, db):
    db.store["network_zone:admin"] = ADMIN_ZONE
    db.store["cert_ip_binding:device:u1"] = {
        "zone": "admin",
        "certificate_serial": "SER1",
    }
    svc = _dhcp()
    p1, p2 = _patch_phase_a()
    with p1, p2:
        await rec._reconcile_admin_devices(True, svc)
    svc._find_mac_for_cert.assert_awaited_once_with("SER1")
    svc.reload_dnsmasq.assert_not_awaited()


async def test_phase_a_setup_pool_lease_released_and_nudged(rec, db):
    db.store["network_zone:admin"] = ADMIN_ZONE
    db.store["cert_ip_binding:device:u1"] = {
        "zone": "admin",
        "certificate_serial": "SER1",
        "username": "boss",
    }
    db.store["admin_static_ip:SER1"] = {"ip_address": "192.168.1.90"}
    db.store["static_ip_cert:192.168.1.90"] = "SER1"
    db.sets["admin_static_ips:index"] = {"SER1"}
    svc = _dhcp(lease={MAC: "192.168.1.205"})
    svc._find_mac_for_cert = AsyncMock(return_value=MAC)
    binding = MagicMock()
    binding.reserve_static_ip_for_certificate = AsyncMock(return_value="192.168.1.7")
    za = MagicMock()
    za._create_cross_bridge_admin_rules = AsyncMock(return_value=True)
    p1, p2 = _patch_phase_a()
    with (
        p1,
        p2,
        patch("api.certificates.network.cert_ip_binding_manager", binding),
        patch("api.auth.services.zone_assigner.zone_assigner", za),
    ):
        await rec._reconcile_admin_devices(True, svc)
    assert "admin_static_ip:SER1" not in db.store
    assert "static_ip_cert:192.168.1.90" not in db.store
    assert "SER1" not in db.sets["admin_static_ips:index"]
    binding.reserve_static_ip_for_certificate.assert_awaited_once()
    svc.generate_flat_mode_hosts.assert_awaited_once_with("admin", raise_on_error=True)
    svc.reload_dnsmasq.assert_awaited_once()
    svc.release_and_remove_lease.assert_awaited_once_with(
        MAC, lease_ip_hint="192.168.1.205", expected_ip="192.168.1.205"
    )
    svc.nudge_client_redhcp.assert_awaited_once_with(MAC, "192.168.1.205")
    za._create_cross_bridge_admin_rules.assert_awaited_once_with("192.168.1.205", MAC)
    assert f"ip_reconciler:stuck:{MAC}" not in db.store
    assert MAC in rec._phase_a_macs


async def test_phase_a_hold_when_pin_absent(rec, db):
    db.store["network_zone:admin"] = ADMIN_ZONE
    db.store["cert_ip_binding:device:u1"] = {"zone": "admin", "mac_address": MAC}
    db.store["cross_bridge_admin:192.168.1.205"] = {"x": 1}
    svc = _dhcp(lease={MAC: "192.168.1.205"}, pin=False)
    p1, p2 = _patch_phase_a()
    with p1, p2:
        await rec._reconcile_admin_devices(True, svc)
    svc.ensure_admin_pin.assert_awaited_once_with(MAC)
    svc.release_and_remove_lease.assert_not_awaited()
    assert db.store[f"ip_reconciler:stuck:{MAC}"] == 2


async def test_phase_a_not_yet_stuck_holds(rec, db):
    db.store["network_zone:trusted"] = TRUSTED_ZONE
    db.store["cert_ip_binding:device:u1"] = {"zone": "trusted", "mac_address": MAC}
    svc = _dhcp(lease={MAC: "192.168.1.50"})
    p1, p2 = _patch_phase_a()
    with p1, p2:
        await rec._reconcile_admin_devices(True, svc)
    svc.generate_flat_mode_hosts.assert_not_awaited()
    svc.reload_dnsmasq.assert_awaited_once()
    svc.verify_admin_pin_present.assert_awaited_once_with(MAC, "admin")
    svc.release_and_remove_lease.assert_not_awaited()
    assert db.store[f"ip_reconciler:stuck:{MAC}"] == 1


async def test_phase_a_unreleasable_escalation(rec, db):
    db.store["network_zone:trusted"] = TRUSTED_ZONE
    db.store["cert_ip_binding:device:u1"] = {"zone": "trusted", "mac_address": MAC}
    db.store[f"ip_reconciler:stuck:{MAC}"] = 6
    svc = _dhcp(lease={MAC: "192.168.1.50"}, released=False)
    p1, p2 = _patch_phase_a()
    with p1, p2:
        await rec._reconcile_admin_devices(False, svc)
    svc.release_and_remove_lease.assert_awaited_once()
    assert f"ip_reconciler:stuck:{MAC}" not in db.store


async def test_phase_a_release_error_and_transition_skip(rec, db):
    db.store["network_zone:trusted"] = TRUSTED_ZONE
    db.store["cert_ip_binding:device:u1"] = {"zone": "trusted", "mac_address": MAC}
    db.store["cert_ip_binding:device:u2"] = {"zone": "trusted", "mac_address": MAC2}
    db.store["zone_transition:device:u2"] = {"status": "pending"}
    db.store[f"ip_reconciler:stuck:{MAC}"] = 4
    svc = _dhcp(lease={MAC: "192.168.1.50", MAC2: "192.168.1.51"})
    svc.release_and_remove_lease = AsyncMock(side_effect=RuntimeError("rel"))
    p1, p2 = _patch_phase_a()
    with p1, p2:
        await rec._reconcile_admin_devices(False, svc)
    svc.release_and_remove_lease.assert_awaited_once()
    assert MAC2 not in rec._phase_a_macs
    assert db.store[f"ip_reconciler:stuck:{MAC}"] == 5


async def test_phase_a_fix_static_ip_failure_counts(rec, db):
    db.store["network_zone:trusted"] = TRUSTED_ZONE
    db.store["cert_ip_binding:device:u1"] = {
        "zone": "trusted",
        "mac_address": MAC,
        "certificate_serial": "S",
    }
    svc = _dhcp(lease={MAC: "192.168.1.50"})
    db.store[f"ip_reconciler:stuck:{MAC}"] = rec.FORCE_RELEASE_AFTER_ATTEMPTS
    svc.generate_flat_mode_hosts = AsyncMock(side_effect=RuntimeError())
    p1, p2 = _patch_phase_a()
    with (
        p1,
        p2,
        patch.object(rec, "_fix_admin_static_ip", AsyncMock(side_effect=OSError())),
    ):
        await rec._reconcile_admin_devices(True, svc)
    assert MAC in rec._phase_a_macs
    svc.release_and_remove_lease.assert_not_awaited()


@pytest.mark.parametrize(
    "phase", ["generation", "reload", "reload_error", "repair_reload"]
)
async def test_phase_a_keeps_the_lease_when_dhcp_is_not_ready(rec, db, phase):
    db.store["network_zone:admin"] = ADMIN_ZONE
    db.store["cert_ip_binding:device:u1"] = {"zone": "admin", "mac_address": MAC}
    db.store["cross_bridge_admin:192.168.1.205"] = {"x": 1}
    svc = _dhcp(lease={MAC: "192.168.1.205"}, pin=phase != "repair_reload")
    if phase == "generation":
        svc.generate_flat_mode_hosts.side_effect = RuntimeError("generation")
    elif phase == "reload":
        svc.reload_dnsmasq.return_value = False
    elif phase == "reload_error":
        svc.reload_dnsmasq.side_effect = RuntimeError("reload")
    else:
        svc.ensure_admin_pin.return_value = True
        svc.reload_dnsmasq.side_effect = [True, False]
    p1, p2 = _patch_phase_a()
    with p1, p2:
        await rec._reconcile_admin_devices(True, svc)
    svc.release_and_remove_lease.assert_not_awaited()
    svc.nudge_client_redhcp.assert_not_awaited()
    if phase == "repair_reload":
        assert svc.reload_dnsmasq.await_count == 2


async def test_fix_admin_static_ip_variants(rec, db):
    args = ("S", MAC, "u", "admin", "1.1.1.1", "1.1.1.9", set())
    assert await rec._fix_admin_static_ip(*args)
    db.store["admin_static_ip:S"] = {"ip_address": ""}
    assert await rec._fix_admin_static_ip(*args)
    db.store["admin_static_ip:S"] = {"ip_address": "1.1.1.5"}
    assert await rec._fix_admin_static_ip(*args)
    assert db.store["admin_static_ip:S"] == {"ip_address": "1.1.1.5"}

    db.store["admin_static_ip:S"] = {"ip_address": "1.1.1.50"}
    binding = MagicMock()
    binding.reserve_static_ip_for_certificate = AsyncMock(return_value=None)
    db.srem = AsyncMock(side_effect=RuntimeError())
    with patch("api.certificates.network.cert_ip_binding_manager", binding):
        assert not await rec._fix_admin_static_ip(*args)
    assert "admin_static_ip:S" not in db.store


async def test_phase_b_empty_and_inactive(rec, db):
    svc = _dhcp()
    await rec._reconcile_zones(True, svc)
    db.store["zone_assignment:x"] = {"zone_id": "trusted", "is_active": False}
    db.store["zone_assignment:y"] = {"zone_id": ""}
    db.store["zone_assignment:cert:z"] = {"zone_id": "trusted"}
    await rec._reconcile_zones(True, svc)
    svc.generate_flat_mode_hosts.assert_not_awaited()


async def test_phase_b_regen_and_isolation_rebuild(rec, db):
    db.store["network_zone:trusted"] = TRUSTED_ZONE
    db.store["network_zone:isolation"] = {
        "dhcp_range_start": "192.168.1.240",
        "dhcp_range_end": "192.168.1.250",
    }
    db.store["zone_assignment:1"] = {
        "assignment_id": "1",
        "device_mac": MAC,
        "zone_id": "trusted",
    }
    db.store["zone_assignment:2"] = {
        "assignment_id": "2",
        "device_mac": MAC2,
        "zone_id": "isolation",
        "device_uuid": "u2",
    }
    db.store["zone_assignment:3"] = {"assignment_id": "3", "zone_id": "nozone"}
    db.store[f"dhcp_lease:{MAC}"] = {"ip_address": "192.168.1.120"}
    db.store[f"dhcp_lease:{MAC2}"] = {"ip_address": "192.168.1.120"}
    svc = _dhcp()
    fw = MagicMock()
    fw.reconcile_isolation_rules = AsyncMock(return_value=(True, "ok"))

    async def generate_hosts(*_args, **_kwargs):
        fw.reconcile_isolation_rules.assert_awaited_once()
        return True

    svc.generate_flat_mode_hosts.side_effect = generate_hosts
    zm = SimpleNamespace(_firewall_svc=fw)
    with patch("api.network.zones.zone_manager", zm):
        await rec._reconcile_zones(True, svc)
    assert svc.generate_flat_mode_hosts.await_count == 2
    svc.reload_dnsmasq.assert_awaited_once()
    fw.reconcile_isolation_rules.assert_awaited_once_with(pending_only=False)

    await db.delete(f"dhcp_lease:{MAC2}")
    svc2 = _dhcp()
    with patch("api.network.zones.zone_manager", zm):
        await rec._reconcile_zones(True, svc2)
    svc2.generate_flat_mode_hosts.assert_not_awaited()
    svc2.reload_dnsmasq.assert_not_awaited()
    fw.reconcile_isolation_rules.assert_awaited_with(pending_only=True)


@pytest.mark.parametrize("failed_step", ["generation", "reload"])
async def test_phase_b_retries_unapplied_hosts(rec, db, failed_step):
    zone = "trusted"
    key = f"reconciler:zone_hash:{zone}"
    db.store["network_zone:trusted"] = TRUSTED_ZONE
    db.store["zone_assignment:1"] = {"zone_id": zone, "device_mac": MAC}
    svc = _dhcp()
    if failed_step == "generation":
        svc.generate_flat_mode_hosts.side_effect = [OSError("write failed"), False]
    else:
        svc.generate_flat_mode_hosts.side_effect = [True, False]
        svc.reload_dnsmasq.side_effect = [False, True]

    await rec._reconcile_zones(True, svc)
    assert db.store[key] == "pending"
    await rec._reconcile_zones(True, svc)
    assert db.expires[key] == 86400
    assert svc.generate_flat_mode_hosts.await_count == 2
    assert svc.reload_dnsmasq.await_count == (1 if failed_step == "generation" else 2)
    svc.generate_flat_mode_hosts.assert_awaited_with(zone, raise_on_error=True)

    unchanged = _dhcp()
    await rec._reconcile_zones(True, unchanged)
    unchanged.generate_flat_mode_hosts.assert_not_awaited()
    unchanged.reload_dnsmasq.assert_not_awaited()

    db.store["network_zone:trusted"] = {
        **TRUSTED_ZONE,
        "flat_mode_ip_end": "192.168.1.151",
    }
    await rec._reconcile_zones(True, unchanged)
    unchanged.generate_flat_mode_hosts.assert_awaited_once_with(
        zone, raise_on_error=True
    )
    unchanged.reload_dnsmasq.assert_awaited_once()


async def test_phase_b_reapplies_previous_config_after_failed_reload(rec, db):
    key = "reconciler:zone_hash:trusted"
    db.store["network_zone:trusted"] = TRUSTED_ZONE
    db.store["zone_assignment:1"] = {"zone_id": "trusted", "device_mac": MAC}
    svc = _dhcp()
    svc.reload_dnsmasq.side_effect = [True, False, True]
    await rec._reconcile_zones(True, svc)
    original_hash = db.store[key]

    db.store["network_zone:trusted"] = {
        **TRUSTED_ZONE,
        "flat_mode_ip_end": "192.168.1.151",
    }
    await rec._reconcile_zones(True, svc)
    assert db.store[key] == "pending"

    db.store["network_zone:trusted"] = TRUSTED_ZONE
    await rec._reconcile_zones(True, svc)
    assert svc.generate_flat_mode_hosts.await_count == 3
    assert svc.reload_dnsmasq.await_count == 3
    assert db.store[key] == original_hash


@pytest.mark.parametrize("indexed", [True, False])
async def test_phase_b_removes_last_mac_and_retries_reload(rec, db, tmp_path, indexed):
    from api.network.zones.services import dhcp_service

    zone_key = "network_zone:trusted"
    hash_key = "reconciler:zone_hash:trusted"
    assignment_key = "zone_assignment:1"
    db.store[zone_key] = TRUSTED_ZONE
    db.store[assignment_key] = {"zone_id": "trusted", "device_mac": MAC}
    if indexed:
        await db.sadd("index:network_zone", zone_key.encode(), "network_zone:deleted")

    svc = dhcp_service.DHCPService()
    svc.DHCP_HOSTS_DIR = str(tmp_path)
    reload = AsyncMock(side_effect=[True, False, True])
    hosts_file = tmp_path / "trusted.conf"
    with (
        patch.object(svc, "reload_dnsmasq", reload),
        patch.object(dhcp_service, "_execute_validated_command", AsyncMock()),
    ):
        await rec._reconcile_zones(True, svc)
        assert f"set:zone_trusted,{MAC}" in hosts_file.read_text()
        await db.delete(assignment_key)

        await rec._reconcile_zones(True, svc)
        assert MAC not in hosts_file.read_text()
        assert db.store[hash_key] == "pending"
        await rec._reconcile_zones(True, svc)
        assert db.store[hash_key] != "pending"
        await rec._reconcile_zones(True, svc)

    assert reload.await_count == 3
    assert not (tmp_path / "deleted.conf").exists()


async def test_phase_b_reapplies_changed_static_pin(rec, db):
    db.store["network_zone:trusted"] = TRUSTED_ZONE
    db.store["zone_assignment:1"] = {"zone_id": "trusted", "device_mac": MAC}
    svc = _dhcp()
    await rec._reconcile_zones(True, svc)
    db.store["zone_assignment:1"]["static_ip"] = "192.168.1.120"
    await rec._reconcile_zones(True, svc)
    assert svc.generate_flat_mode_hosts.await_count == 2
    assert svc.reload_dnsmasq.await_count == 2


async def test_phase_b_skips_phase_a_and_transition(rec, db):
    db.store["network_zone:trusted"] = TRUSTED_ZONE
    db.store["zone_assignment:1"] = {"device_mac": MAC, "zone_id": "trusted"}
    db.store["zone_assignment:2"] = {"device_mac": MAC2, "zone_id": "trusted"}
    db.store[f"dhcp_lease:{MAC}"] = {"ip_address": "192.168.1.5"}
    db.store[f"dhcp_lease:{MAC2}"] = {"ip_address": "192.168.1.5"}
    db.store[f"ip_zone_mismatch_fix:{MAC2}"] = "1"
    rec._phase_a_macs = {MAC}
    svc = _dhcp()
    svc.generate_flat_mode_hosts = AsyncMock(side_effect=RuntimeError())
    with patch.object(
        rec, "_is_device_in_transition", wraps=rec._is_device_in_transition
    ) as trans:
        await rec._reconcile_zones(True, svc)
    trans.assert_awaited_once_with(MAC2, None)
    svc.reload_dnsmasq.assert_not_awaited()


async def test_phase_c_cert_assignments(rec, db):
    db.store["network_zone:trusted"] = TRUSTED_ZONE
    db.store["zone_assignment:cert:SER1"] = {"zone_id": "trusted"}
    db.store["zone_assignment:cert:SER2"] = {
        "zone_id": "trusted",
        "certificate_serial": "SER2",
        "mac_address": MAC2,
    }
    db.store["zone_assignment:cert:SER3"] = {"zone_id": "trusted", "is_active": False}
    db.store["zone_assignment:cert:SER4"] = {"zone_id": "ghost", "mac_address": "x"}
    db.store[f"mac_cert_binding:{MAC}"] = {"certificate_serial": "SER1"}
    db.store["mac_cert_binding:ff:ff:ff:ff:ff:ff"] = "junk"
    svc = _dhcp(lease={MAC: "192.168.1.5", MAC2: "192.168.1.120"})
    await rec._reconcile_cert_assignments(True, svc)
    svc.generate_flat_mode_hosts.assert_awaited_once_with(
        "trusted", raise_on_error=True
    )
    svc.reload_dnsmasq.assert_awaited_once()

    svc = _dhcp(lease={MAC: "192.168.1.5"})
    svc.reload_dnsmasq = AsyncMock(side_effect=RuntimeError())
    await rec._reconcile_cert_assignments(False, svc)
    svc.generate_flat_mode_hosts.assert_not_awaited()
    svc.reload_dnsmasq.assert_awaited_once()


async def test_phase_c_checks_newest_binding_over_stored_mac(rec, db):
    db.store["network_zone:trusted"] = TRUSTED_ZONE
    db.store["zone_assignment:cert:SER1"] = {"zone_id": "trusted", "mac_address": MAC}
    db.store[f"mac_cert_binding:{MAC2}"] = {
        "certificate_serial": "SER1",
        "created_at": "2026-11-19T07:00:00+00:00",
    }
    db.store[f"mac_cert_binding:{MAC}"] = {
        "certificate_serial": "SER1",
        "created_at": "2026-11-18T07:00:00+00:00",
    }
    svc = _dhcp(lease={MAC: "192.168.1.120", MAC2: "192.168.1.5"})
    await rec._reconcile_cert_assignments(True, svc)
    svc.current_lease_ip.assert_awaited_once_with(MAC2)
    svc.generate_flat_mode_hosts.assert_awaited_once_with(
        "trusted", raise_on_error=True
    )


@pytest.mark.parametrize("lease_still_wrong", [True, False])
async def test_phase_c_retries_failed_reload(rec, db, lease_still_wrong):
    db.store["network_zone:trusted"] = TRUSTED_ZONE
    db.store["zone_assignment:cert:SER1"] = {"zone_id": "trusted", "mac_address": MAC}
    svc = _dhcp(lease={MAC: "192.168.1.5"})
    svc.generate_flat_mode_hosts.side_effect = [True, False, False]
    svc.reload_dnsmasq.side_effect = [False, True]
    key = IPReconciler._CERT_RELOAD_PENDING_KEY
    await rec._reconcile_cert_assignments(True, svc)
    assert db.store[key] == "pending"

    if not lease_still_wrong:
        await db.delete("zone_assignment:cert:SER1")
    fresh = IPReconciler()
    fresh._phase_a_macs = set()
    await fresh._reconcile_cert_assignments(True, svc)
    assert key not in db.store
    assert svc.generate_flat_mode_hosts.await_count == (2 if lease_still_wrong else 1)
    await fresh._reconcile_cert_assignments(True, svc)
    assert svc.reload_dnsmasq.await_count == 2


async def test_phase_c_skip_paths(rec, db):
    svc = _dhcp()
    await rec._reconcile_cert_assignments(True, svc)
    db.store["zone_assignment:cert:SER1"] = {"zone_id": "trusted", "mac_address": MAC}
    db.store["zone_assignment:cert:SER2"] = {
        "zone_id": "trusted",
        "mac_address": MAC2,
        "device_uuid": "u2",
    }
    db.store["zone_assignment:cert:SER3"] = {"zone_id": ""}
    db.store["network_zone:trusted"] = TRUSTED_ZONE
    db.store["zone_transition:device:u2"] = {"status": "pending"}
    rec._phase_a_macs = {MAC}
    svc = _dhcp(lease={MAC2: "192.168.1.5"})
    svc.generate_flat_mode_hosts = AsyncMock(side_effect=RuntimeError())
    await rec._reconcile_cert_assignments(True, svc)
    svc.reload_dnsmasq.assert_not_awaited()


async def test_phase_d_cleans_pending_migrations(rec, db, monkeypatch):
    db.store["pending_ip_migration:a"] = {"x": 1}
    db.store["pending_ip_migration:b"] = {"x": 1}
    await rec._resume_pending_migrations()
    assert not [k for k in db.store if k.startswith("pending_ip_migration")]
    assert rec._scan_stats["pending_ip_migration:*"] == 2
    db.keys = AsyncMock(side_effect=RuntimeError())
    await rec._resume_pending_migrations()


NEIGH = (
    "fd00:1::5 dev br-lan lladdr AA:BB:CC:DD:EE:01 REACHABLE\n"
    "fd00:9::5 dev br-lan lladdr aa:bb:cc:dd:ee:01 STALE\n"
    "fe80::1 dev br-lan lladdr aa:bb:cc:dd:ee:01 DELAY\n"
    "fd00:9::6 dev br-lan lladdr aa:bb:cc:dd:ee:02 FAILED\n"
    "fd00:9::7 dev br-lan router extra noaddr STALE\n"
    "short line\n"
)


async def test_get_ipv6_neighbor_table(rec):
    target = "api.network.zones.utils._execute_validated_command"
    with patch(target, AsyncMock(return_value=(0, NEIGH, ""))):
        table = await rec._get_ipv6_neighbor_table()
    assert table == {MAC: ["fd00:1::5", "fd00:9::5", "fe80::1"]}
    with patch(target, AsyncMock(return_value=(1, "", ""))):
        assert await rec._get_ipv6_neighbor_table() is None
    with patch(target, AsyncMock(side_effect=RuntimeError())):
        assert await rec._get_ipv6_neighbor_table() is None


async def test_build_mac_zone_lookup(rec, db):
    assert await rec._build_mac_zone_lookup() == {}
    db.store["zone_assignment:1"] = {"device_mac": "AA:BB:CC:DD:EE:01", "zone_id": "t"}
    db.store["zone_assignment:2"] = {"device_mac": MAC2, "zone_id": "t", "is_active": 0}
    db.store["zone_assignment:3"] = "junk"
    db.store["zone_assignment:device:x"] = {"device_mac": MAC2, "zone_id": "t"}
    db.store["mac_cert_binding:aa:bb:cc:dd:ee:03"] = {"zone": "admin"}
    db.store["mac_cert_binding:aa:bb:cc:dd:ee:04"] = None
    lookup = await rec._build_mac_zone_lookup()
    assert lookup == {MAC: "t", "aa:bb:cc:dd:ee:03": "admin"}
    await db.delete("zone_assignment:1", "zone_assignment:2", "zone_assignment:3")
    assert await rec._build_mac_zone_lookup() == {"aa:bb:cc:dd:ee:03": "admin"}


def test_ipv6_zone_block_rules():
    rules = IPReconciler.ipv6_zone_block_rules(
        [
            (MAC, "fd00:9::5", "trusted"),
            (MAC, "fd00:9::5", "guest"),
            (MAC, "not-an-ip", "trusted"),
        ]
    )
    assert len(rules) == 2
    assert rules[0].startswith("ip6 saddr fd00:9::5 counter log prefix")
    assert "IPV6_ZONE_BLOCK_trusted:" in rules[0]
    assert rules[1] == "ip6 saddr fd00:9::5 counter drop"


async def test_phase_e_disabled_or_empty(rec, db):
    with patch("api.core.config.get_config", return_value=_cfg(IPV6_ENABLED=False)):
        with patch.object(rec, "_get_ipv6_neighbor_table", AsyncMock()) as nt:
            await rec._reconcile_ipv6_zones(True)
    nt.assert_not_awaited()
    with patch("api.core.config.get_config", side_effect=RuntimeError()):
        await rec._reconcile_ipv6_zones(True)
    with (
        patch("api.core.config.get_config", return_value=_cfg()),
        patch.object(
            rec, "_get_ipv6_neighbor_table", AsyncMock(side_effect=[None, {}, {}])
        ),
        patch.object(rec, "_build_mac_zone_lookup", AsyncMock()) as lookup,
        patch.object(
            rec, "_apply_ipv6_zone_block_nft", AsyncMock(return_value=True)
        ) as apply,
    ):
        db.store[rec._IPV6_BLOCK_HASH_KEY] = "old-hash"
        await rec._reconcile_ipv6_zones(True)
        assert db.store[rec._IPV6_BLOCK_HASH_KEY] == "old-hash"
        apply.assert_not_awaited()
        await rec._reconcile_ipv6_zones(True)
        assert db.store[rec._IPV6_BLOCK_HASH_KEY] != "old-hash"
        await rec._reconcile_ipv6_zones(True)
        apply.assert_awaited_once_with([])
    lookup.assert_not_awaited()


def _phase_e_patches(rec, apply_ok=True):
    return (
        patch("api.core.config.get_config", return_value=_cfg()),
        patch.object(
            rec,
            "_get_ipv6_neighbor_table",
            AsyncMock(
                return_value={
                    MAC: ["fd00:1::5", "fd00:9::5", "fe80::1"],
                    MAC2: ["fd00:9::6"],
                    "aa:bb:cc:dd:ee:03": ["fd00:9::7"],
                }
            ),
        ),
        patch.object(
            rec,
            "_build_mac_zone_lookup",
            AsyncMock(
                return_value={MAC: "trusted", MAC2: "nov6", "aa:bb:cc:dd:ee:03": "x"}
            ),
        ),
        patch.object(
            rec, "_apply_ipv6_zone_block_nft", AsyncMock(return_value=apply_ok)
        ),
    )


async def test_phase_e_recreates_nft_blocks_after_kernel_restart(rec, db):
    db.store["network_zone:trusted"] = TRUSTED_ZONE
    rec._ipv6_boot_identity = "boot-a"
    patches = _phase_e_patches(rec)
    for p in patches:
        p.start()
    try:
        await rec._reconcile_ipv6_zones(True)
        before = db.store[rec._IPV6_BLOCK_HASH_KEY]
        await rec._reconcile_ipv6_zones(True)
        rec._apply_ipv6_zone_block_nft.assert_awaited_once()

        rec._ipv6_boot_identity = "boot-b"
        await rec._reconcile_ipv6_zones(True)
        assert rec._apply_ipv6_zone_block_nft.await_count == 2
        assert db.store[rec._IPV6_BLOCK_HASH_KEY] != before
    finally:
        for p in reversed(patches):
            p.stop()


async def test_phase_e_records_hash_only_on_success(rec, db):
    db.store["network_zone:trusted"] = TRUSTED_ZONE
    patches = _phase_e_patches(rec, apply_ok=False)
    for p in patches:
        p.start()
    try:
        await rec._reconcile_ipv6_zones(True)
        apply = rec._apply_ipv6_zone_block_nft
        apply.assert_awaited_once_with([(MAC, "fd00:9::5", "trusted")])
        assert db.store[rec._IPV6_BLOCK_HASH_KEY] == "pending"
        apply.return_value = True
        await rec._reconcile_ipv6_zones(True)
        assert db.store[rec._IPV6_BLOCK_HASH_KEY] != "pending"
    finally:
        for p in reversed(patches):
            p.stop()


async def test_apply_ipv6_zone_block_nft(rec):
    with patch("api.network.netfilter.nft.replace_chain", AsyncMock()) as rc:
        assert await rec._apply_ipv6_zone_block_nft([(MAC, "fd00::5", "z")]) is True
    from api.network.netfilter import names

    assert rc.await_args.args[0] == names.IPV6_ZONE_BLOCK
    assert rc.await_args.args[1][-1] == "ip6 saddr fd00::5 counter drop"
    with patch(
        "api.network.netfilter.nft.replace_chain", AsyncMock(side_effect=OSError())
    ):
        assert await rec._apply_ipv6_zone_block_nft([]) is False
