from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.core.exceptions import StorageError
from api.network.infrastructure import dhcp_events as de
from api.network.infrastructure.dhcp_events import DHCPEventHandler

MAC = "aa:bb:cc:dd:ee:01"
IP = "192.168.1.120"


@pytest.fixture
def handler():
    return DHCPEventHandler()


@pytest.fixture
def zm(monkeypatch, tmp_path):
    from api.auth import security_lock
    from api.network.zones import zone_manager

    fw = SimpleNamespace(
        reconcile_mac_ip_pinning=AsyncMock(return_value=(True, "ok")),
        reconcile_isolation_rules=AsyncMock(),
    )
    monkeypatch.setattr(zone_manager, "_firewall_svc", fw)
    monkeypatch.setattr(zone_manager, "assign_device_to_zone", AsyncMock())
    monkeypatch.setattr(
        zone_manager, "begin_zone_change", AsyncMock(return_value=(None, ["guest"]))
    )
    monkeypatch.setattr(zone_manager, "apply_zone_network_effects", AsyncMock())
    monkeypatch.setattr(security_lock, "_lock_directory", lambda: tmp_path)
    monkeypatch.setattr(zone_manager, "get_device_zone", AsyncMock(return_value=None))
    monkeypatch.setattr(zone_manager, "get_zone_info", AsyncMock(return_value=None))
    monkeypatch.setattr(zone_manager, "_is_flat_mode", lambda: True)
    return SimpleNamespace(mgr=zone_manager, fw=fw)


@pytest.fixture
def first_boot(monkeypatch):
    mock = AsyncMock(return_value=False)
    monkeypatch.setattr("api.core.admin_state.pre_admin_access_confirmed", mock)
    return mock


@pytest.fixture
def dhcp_svc(monkeypatch):
    import api.network.zones.services.dhcp_service as mod

    svc = SimpleNamespace(
        verify_admin_pin_present=AsyncMock(return_value=True),
        release_and_remove_lease=AsyncMock(return_value=True),
        reload_dnsmasq_debounced=AsyncMock(),
        nudge_client_redhcp=AsyncMock(),
        generate_flat_mode_hosts=AsyncMock(),
    )
    monkeypatch.setattr(mod, "DHCPService", lambda: svc)
    monkeypatch.setattr("asyncio.sleep", AsyncMock())
    return svc


class TestAutoIsolate:
    async def test_router_ip_is_never_isolated(self, handler, fake_db, zm):
        await handler._auto_isolate_device(MAC, "192.168.1.1", None)
        zm.mgr.begin_zone_change.assert_not_awaited()

    async def test_setup_authorized_mac_skipped(self, handler, fake_db, zm, first_boot):
        fake_db.store[f"setup_authorized_mac:{MAC}"] = {"ok": 1}
        await handler._auto_isolate_device(MAC, IP, None)
        zm.mgr.begin_zone_change.assert_not_awaited()

    async def test_stage1_skip_logged_once(self, handler, fake_db, zm, first_boot):
        first_boot.return_value = True
        await handler._auto_isolate_device(MAC, IP, None)
        assert fake_db.ttls[f"dhcp_auto_isolate_skip_logged:{MAC}"] == 300
        await handler._auto_isolate_device(MAC, IP, None)
        zm.mgr.begin_zone_change.assert_not_awaited()

    async def test_unassigned_device_goes_to_isolation(
        self, handler, fake_db, zm, first_boot
    ):
        from api.network.zones.services.device_service import AUTO_ISOLATION_ASSIGNER

        await handler._auto_isolate_device(MAC, IP, None)
        kwargs = zm.mgr.begin_zone_change.await_args.kwargs
        assert kwargs["zone_id"] == "isolation"
        assert kwargs["device_name"] == "unknown-ee:01"
        assert kwargs["assigned_by"] == AUTO_ISOLATION_ASSIGNER
        zm.mgr.apply_zone_network_effects.assert_awaited_once_with(
            **kwargs, old_zone_ids=["guest"]
        )

    async def test_assign_failure_swallowed(self, handler, fake_db, zm, first_boot):
        zm.mgr.begin_zone_change.side_effect = RuntimeError("x")
        await handler._auto_isolate_device(MAC, IP, "h")
        zm.mgr.begin_zone_change.assert_awaited_once()

    async def test_assigned_device_out_of_range_released(
        self, handler, fake_db, zm, first_boot, monkeypatch
    ):
        fake_db.store["zone_assignment:aabbccddee01_trusted"] = {
            "zone_id": "trusted",
            "is_active": True,
        }
        monkeypatch.setattr(
            handler, "_is_ip_in_zone_range", AsyncMock(return_value=False)
        )
        monkeypatch.setattr(
            handler, "_lease_already_in_zone_range", AsyncMock(return_value=False)
        )
        release = AsyncMock()
        monkeypatch.setattr(handler, "_trigger_wrong_ip_release", release)
        await handler._auto_isolate_device(MAC, IP, "h")
        release.assert_awaited_once_with(MAC, IP, "trusted")
        zm.mgr.begin_zone_change.assert_not_awaited()

    async def test_late_admin_binding_skips(
        self, handler, fake_db, zm, first_boot, monkeypatch
    ):
        monkeypatch.setattr(handler, "_find_zone_for_mac", AsyncMock(return_value=None))
        fake_db.store[f"mac_cert_binding:{MAC}"] = {"zone": "admin"}
        await handler._auto_isolate_device(MAC, IP, "h")
        zm.mgr.begin_zone_change.assert_not_awaited()

    async def test_first_boot_error_falls_through(
        self, handler, fake_db, zm, first_boot
    ):
        first_boot.side_effect = RuntimeError("redis")
        await handler._auto_isolate_device(MAC, IP, "h")
        zm.mgr.begin_zone_change.assert_awaited_once()

    async def test_isolation_rechecks_mac_after_waiting_for_mutation_lock(
        self, handler, fake_db, zm
    ):
        from api.auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

        async with security_lock(IPS_MUTATION_LOCK_KEY):
            isolation = asyncio.create_task(
                handler._isolate_unassigned_lease(MAC, IP, None)
            )
            await asyncio.sleep(0)
            zm.mgr.begin_zone_change.assert_not_awaited()
            fake_db.store[f"mac_cert_binding:{MAC}"] = {"zone": "admin"}

        await asyncio.wait_for(isolation, timeout=2)
        zm.mgr.begin_zone_change.assert_not_awaited()
        zm.mgr.apply_zone_network_effects.assert_not_awaited()


class TestZoneRangeHelpers:
    async def test_lease_already_in_range(self, handler, monkeypatch):
        import api.network.infrastructure.lease_lookup as ll

        monkeypatch.setattr(
            ll, "resolve_ips_for_mac", AsyncMock(return_value=[IP, "192.168.1.30"])
        )
        monkeypatch.setattr(
            handler,
            "_is_ip_in_zone_range",
            AsyncMock(side_effect=lambda ip, z: ip == "192.168.1.30"),
        )
        assert await handler._lease_already_in_zone_range(MAC, IP, "trusted") is True

    async def test_lease_lookup_failure(self, handler, monkeypatch):
        import api.network.infrastructure.lease_lookup as ll

        monkeypatch.setattr(
            ll, "resolve_ips_for_mac", AsyncMock(side_effect=RuntimeError())
        )
        assert await handler._lease_already_in_zone_range(MAC, IP, "trusted") is False

    async def test_is_ip_in_zone_range(self, handler, zm):
        assert await handler._is_ip_in_zone_range(IP, "trusted") is True
        zm.mgr.get_zone_info.return_value = SimpleNamespace(
            flat_mode_ip_start=None,
            dhcp_range_start="192.168.1.100",
            flat_mode_ip_end=None,
            dhcp_range_end="192.168.1.150",
        )
        assert await handler._is_ip_in_zone_range(IP, "trusted") is True
        assert await handler._is_ip_in_zone_range("192.168.1.200", "trusted") is False
        assert await handler._is_ip_in_zone_range("bad", "trusted") is True
        zm.mgr.get_zone_info.return_value = SimpleNamespace(
            flat_mode_ip_start=None,
            dhcp_range_start=None,
            flat_mode_ip_end=None,
            dhcp_range_end=None,
        )
        assert await handler._is_ip_in_zone_range("192.168.1.200", "x") is True

    async def test_find_zone_for_mac(self, handler, fake_db):
        assert await handler._find_zone_for_mac(MAC) is None
        fake_db.store["zone_assignment:aabbccddee01_iot"] = {"is_active": False}
        assert await handler._find_zone_for_mac(MAC) is None
        fake_db.store["zone_assignment:aabbccddee01_guest"] = {"zone_id": "guest"}
        assert await handler._find_zone_for_mac(MAC) == "guest"
        fake_db.store[f"mac_cert_binding:{MAC}"] = {"zone": "admin"}
        assert await handler._find_zone_for_mac(MAC) == "admin"


class TestTriggerWrongIpRelease:
    async def test_releases_and_dedups(self, handler, fake_db, dhcp_svc):
        await handler._trigger_wrong_ip_release(MAC, IP, "trusted")
        dhcp_svc.generate_flat_mode_hosts.assert_awaited_once_with("trusted")
        dhcp_svc.release_and_remove_lease.assert_awaited_once_with(
            MAC, lease_ip_hint=IP, expected_ip=IP
        )
        dhcp_svc.nudge_client_redhcp.assert_awaited_once_with(MAC, IP)
        await handler._trigger_wrong_ip_release(MAC, IP, "trusted")
        assert dhcp_svc.release_and_remove_lease.await_count == 1

    @pytest.mark.parametrize("result", [False, None])
    async def test_unconfirmed_release_does_not_nudge(
        self, handler, fake_db, dhcp_svc, result
    ):
        dhcp_svc.release_and_remove_lease.return_value = result
        await handler._trigger_wrong_ip_release(MAC, IP, "trusted")
        dhcp_svc.nudge_client_redhcp.assert_not_awaited()

    async def test_admin_without_pin_holds_lease(self, handler, fake_db, dhcp_svc):
        dhcp_svc.verify_admin_pin_present.return_value = False
        await handler._trigger_wrong_ip_release(MAC, IP, "admin")
        dhcp_svc.release_and_remove_lease.assert_not_awaited()

    async def test_failure_logged(self, handler, fake_db, dhcp_svc):
        dhcp_svc.generate_flat_mode_hosts.side_effect = RuntimeError("io")
        await handler._trigger_wrong_ip_release(MAC, IP, "guest")
        dhcp_svc.release_and_remove_lease.assert_not_awaited()
        assert f"ip_zone_mismatch_fix:{MAC}" in fake_db.store


class TestNeighbourRefresh:
    async def test_flat_mode_runs_arping(self, handler, fake_db, monkeypatch):
        from api.infrastructure.system.command_executor import CommandExecutor

        run = AsyncMock()
        monkeypatch.setattr(CommandExecutor, "execute_validated_command", run)
        fake_db.store["system:network_topology"] = {"mode": "flat"}
        await handler._refresh_returning_device_neighbor(MAC, IP, "trusted")
        assert run.await_args.kwargs["cmd"] == [
            "arping",
            "-c",
            "2",
            "-I",
            "br-lan",
            IP,
        ]

    async def test_skips_isolation_and_vlan(self, handler, fake_db, monkeypatch):
        from api.infrastructure.system.command_executor import CommandExecutor

        run = AsyncMock()
        monkeypatch.setattr(CommandExecutor, "execute_validated_command", run)
        await handler._refresh_returning_device_neighbor(MAC, IP, "isolation")
        await handler._refresh_returning_device_neighbor(MAC, IP, "trusted")
        fake_db.store["system:network_topology"] = {"mode": "flat"}
        run.side_effect = RuntimeError("doas")
        await handler._refresh_returning_device_neighbor(MAC, IP, "guest")
        assert run.await_count == 1


class TestFollowers:
    async def test_pinhole_targets(self, handler, zm, monkeypatch):
        printer = SimpleNamespace(on_lease=AsyncMock(side_effect=RuntimeError("x")))
        camera = SimpleNamespace(on_lease=AsyncMock())
        monkeypatch.setattr(zm.mgr, "_print_mode_manager", printer, raising=False)
        monkeypatch.setattr(zm.mgr, "_camera_mode_manager", camera, raising=False)
        await handler._follow_pinhole_targets(MAC, IP)
        printer.on_lease.assert_awaited_once_with(MAC, IP)
        camera.on_lease.assert_awaited_once_with(MAC, IP)

    async def test_network_map_hooks(self, handler, monkeypatch):
        from api.network.ui.network_map import network_map_service as svc

        rescope = AsyncMock(side_effect=RuntimeError("x"))
        on_lease = AsyncMock(side_effect=RuntimeError("y"))
        rotated = AsyncMock(side_effect=RuntimeError("z"))
        monkeypatch.setattr(svc, "rescope_address_reuse", rescope)
        monkeypatch.setattr(svc, "on_lease", on_lease)
        monkeypatch.setattr(svc, "on_device_mac_rotated", rotated)
        await handler._withdraw_reused_address_scope(MAC, IP)
        await handler._follow_connection_rule_peers(MAC, IP)
        await DHCPEventHandler._follow_connection_rule_identity("S", MAC, IP)
        rescope.assert_awaited_once_with(MAC, IP)
        on_lease.assert_awaited_once_with(MAC, IP)
        rotated.assert_awaited_once_with("S", MAC, IP)

    async def test_follow_same_device(self, first_boot, monkeypatch):
        from api.devices import merge_proposals as mp

        monkeypatch.setattr(mp, "fingerprint_for", AsyncMock(return_value="fp1"))
        on_fp = AsyncMock()
        monkeypatch.setattr(mp, "on_lease_fingerprint", on_fp)
        await DHCPEventHandler._follow_same_device(MAC, IP, "h", None)
        on_fp.assert_awaited_once_with(MAC, IP, "fp1")
        first_boot.return_value = True
        await DHCPEventHandler._follow_same_device(MAC, IP, "h", None)
        assert on_fp.await_count == 1
        first_boot.return_value = False
        on_fp.side_effect = RuntimeError("x")
        await DHCPEventHandler._follow_same_device(MAC, IP, "h", None)
        assert on_fp.await_count == 2


class TestMacIpPinning:
    async def test_not_flat_returns(self, handler, fake_db, zm):
        await handler._apply_mac_ip_pinning(MAC, IP)
        zm.fw.reconcile_mac_ip_pinning.assert_not_awaited()

    async def test_flat_stage1_trusted(self, handler, fake_db, zm, first_boot):
        fake_db.store["system:network_topology"] = {"mode": "flat"}
        first_boot.return_value = True
        await handler._apply_mac_ip_pinning(MAC, IP)
        assert zm.fw.reconcile_mac_ip_pinning.await_args.kwargs == {
            "dhcp_lease": (MAC, IP, "trusted"),
        }

    async def test_flat_stage2_uses_device_info_zone(
        self, handler, fake_db, zm, first_boot
    ):
        fake_db.store["system:network_topology"] = {"mode": "flat"}
        fake_db.store[f"device_info:{MAC}"] = {"zone": "guest"}
        zm.fw.reconcile_mac_ip_pinning.return_value = (False, "bad")
        await handler._apply_mac_ip_pinning(MAC, IP)
        zm.fw.reconcile_mac_ip_pinning.assert_awaited_once_with(
            dhcp_lease=(MAC, IP, "guest")
        )

    async def test_flat_stage2_default_isolation(
        self, handler, fake_db, zm, first_boot
    ):
        fake_db.store["system:network_topology"] = {"mode": "flat"}
        await handler._apply_mac_ip_pinning(MAC, IP)
        zm.fw.reconcile_mac_ip_pinning.assert_awaited_once_with(
            dhcp_lease=(MAC, IP, "isolation")
        )

    async def test_vlan_only_reconciles(self, handler, fake_db, zm):
        fake_db.store["system:network_topology"] = {"mode": "vlan"}
        fake_db.store[f"mac_cert_binding:{MAC}"] = {"zone": "iot"}
        await handler._apply_mac_ip_pinning(MAC, IP)
        assert zm.fw.reconcile_mac_ip_pinning.await_args.kwargs == {
            "dhcp_lease": (MAC, IP, "iot"),
        }

    async def test_no_firewall_service(self, handler, fake_db, zm, monkeypatch):
        fake_db.store["system:network_topology"] = {"mode": "flat"}
        fake_db.store[f"mac_cert_binding:{MAC}"] = {"zone": "iot"}
        monkeypatch.setattr(zm.mgr, "_firewall_svc", None)
        await handler._apply_mac_ip_pinning(MAC, IP)
        zm.fw.reconcile_mac_ip_pinning.assert_not_awaited()

    async def test_error_swallowed(self, handler, fake_db, zm):
        fake_db.store["system:network_topology"] = {"mode": "flat"}
        fake_db.store[f"mac_cert_binding:{MAC}"] = {"zone": "iot"}
        zm.fw.reconcile_mac_ip_pinning.side_effect = RuntimeError("ipt")
        await handler._apply_mac_ip_pinning(MAC, IP)
        zm.fw.reconcile_mac_ip_pinning.assert_awaited_once()


@pytest.fixture
def fp_env(fake_db, zm, first_boot, monkeypatch):
    from api.infrastructure.logging import audit_logger as al

    audit = AsyncMock()
    monkeypatch.setattr(al.audit_logger, "log_security_event", audit)
    alert = AsyncMock()
    monkeypatch.setattr(
        "api.infrastructure.notifications.dispatch.notify_admin_alert", alert
    )
    return SimpleNamespace(db=fake_db, zm=zm, audit=audit, alert=alert)


class TestIsolationFingerprint:
    async def test_stage1_and_unflagged(self, handler, fp_env, first_boot):
        first_boot.return_value = True
        await handler._match_isolation_fingerprint(MAC, IP, "h", None)
        first_boot.return_value = False
        fp_env.db.store[f"device_info:{MAC}"] = {"nic_vendor": "Acme"}
        await handler._match_isolation_fingerprint(MAC, IP, "h", None)
        assert fp_env.db.store[f"device_info:{MAC}"]["dhcp_fp"]
        fp_env.zm.mgr.assign_device_to_zone.assert_not_awaited()

    async def test_flagged_device_reisolated(self, handler, fp_env):
        db = fp_env.db.store
        db[f"device_info:{MAC}"] = {
            "fingerprint": {"dhcp_fp": "fpX"},
            "hostname": "cam",
        }
        db["device_isolation_fp:fpX"] = {"mac": "11:22:33:44:55:66"}
        fp_env.zm.mgr.get_device_zone.return_value = "trusted"
        await handler._match_isolation_fingerprint(MAC, IP, "h", None)
        assert db["device_isolation_fp_mac:fpX"]["mac"] == MAC
        kwargs = fp_env.zm.mgr.assign_device_to_zone.await_args.kwargs
        assert kwargs["zone_id"] == "isolation"
        assert kwargs["device_name"] == "cam"
        assert fp_env.audit.await_args.kwargs["event_type"] == "device_isolated"
        assert fp_env.alert.await_args.args[0] == "device_auto_isolated"

    async def test_already_isolated_reconciles(self, handler, fp_env):
        db = fp_env.db.store
        db[f"device_info:{MAC}"] = {"dhcp_fp": "fpY"}
        db["device_isolation_fp:fpY"] = {"mac": MAC}
        fp_env.zm.mgr.get_device_zone.return_value = "isolation"
        await handler._match_isolation_fingerprint(MAC, IP, "h", None)
        fp_env.zm.fw.reconcile_isolation_rules.assert_awaited_once()
        fp_env.zm.mgr.assign_device_to_zone.assert_not_awaited()

    async def test_admin_placed_device_reports_collision(self, handler, fp_env):
        db = fp_env.db.store
        db[f"device_info:{MAC}"] = {"dhcp_fp": "fpZ"}
        db["device_isolation_fp:fpZ"] = {"mac": "11:22:33:44:55:66"}
        db["zone_assignment:aabbccddee01_trusted"] = {"assigned_by": "root"}
        fp_env.zm.mgr.get_device_zone.return_value = "trusted"
        await handler._match_isolation_fingerprint(MAC, IP, "h", None)
        details = fp_env.audit.await_args.kwargs["details"]
        assert fp_env.audit.await_args.kwargs["event_type"] == (
            "isolation_fingerprint_collision"
        )
        assert details["assigned_by"] == "root"
        assert "device_isolation_fp_mac:fpZ" not in db

    async def test_admin_assignment_by(self, fake_db):
        from api.network.zones.services.device_service import SYSTEM_ASSIGNERS

        assert await DHCPEventHandler._admin_assignment_by(MAC, None) is None
        assert await DHCPEventHandler._admin_assignment_by(MAC, "isolation") is None
        assert await DHCPEventHandler._admin_assignment_by(MAC, "iot") is None
        fake_db.store["zone_assignment:AABBCCDDEE01_iot"] = {
            "assigned_by": next(iter(SYSTEM_ASSIGNERS))
        }
        assert await DHCPEventHandler._admin_assignment_by(MAC, "iot") is None


class TestRelease:
    def _lease(self, seconds_ago):
        return {"last_seen": (datetime.now(UTC) - timedelta(seconds=seconds_ago))}

    def test_parse_duration(self):
        p = DHCPEventHandler._parse_dnsmasq_duration
        assert p("3600") == 3600
        assert p("2m") == 120
        assert p("1w") == 604800
        assert p("infinite") is None
        assert p("") is None
        assert p("abc") is None
        assert p("0") is None

    def test_classify_teardown(self, handler, monkeypatch):
        c = handler._classify_lease_teardown
        assert c(None) == "unknown"
        assert c({}) == "unknown"
        assert c({"last_seen": "garbage"}) == "unknown"
        old = (datetime.now(UTC) - timedelta(hours=13)).isoformat()
        assert c({"last_seen": old}) == "expired"
        recent = datetime.now(UTC).replace(tzinfo=None).isoformat()
        assert c({"last_seen": recent}) == "released"
        import api.core.config as cfg

        monkeypatch.setattr(cfg, "_get_system_value", lambda *_a, **_k: "infinite")
        assert c({"last_seen": old}) == "unknown"

    async def test_handle_release(self, handler, fake_db, zm, monkeypatch):
        from api.network.ui.network_map import network_map_service as svc

        on_release = AsyncMock()
        monkeypatch.setattr(svc, "on_release", on_release)
        fake_db.store[f"dhcp_lease:{MAC}"] = {
            "ip_address": IP,
            "last_seen": datetime.now(UTC).isoformat(),
            "event_stamp": "00000000-0000-0000-0000-000000000001:99.99",
        }
        fake_db.store[f"dhcp_lease_by_ip:{IP}"] = {"mac_address": MAC}
        assert (
            await handler._handle_release(
                MAC, IP, event_stamp="00000000-0000-0000-0000-000000000001:100.00"
            )
            == "released"
        )
        assert f"dhcp_lease:{MAC}" not in fake_db.store
        assert f"dhcp_lease_by_ip:{IP}" not in fake_db.store
        zm.fw.reconcile_mac_ip_pinning.assert_awaited_once_with()
        on_release.assert_awaited_once_with(MAC, IP)

    async def test_handle_release_expired_with_failures(
        self, handler, fake_db, zm, monkeypatch
    ):
        from api.network.ui.network_map import network_map_service as svc

        monkeypatch.setattr(svc, "on_release", AsyncMock(side_effect=RuntimeError()))
        zm.fw.reconcile_mac_ip_pinning.side_effect = RuntimeError("ipt")
        fake_db.store[f"dhcp_lease:{MAC}"] = {
            "ip_address": IP,
            "last_seen": (datetime.now(UTC) - timedelta(days=1)).isoformat(),
        }
        assert await handler._handle_release(MAC, IP) == "expired"
        assert await handler._handle_release(MAC, IP) == "unknown"

    async def test_release_preserves_indexes_when_marker_is_unconfirmed(
        self, handler, fake_db, zm, monkeypatch
    ):
        from api.network.ui.network_map import network_map_service as svc

        on_release = AsyncMock()
        monkeypatch.setattr(svc, "on_release", on_release)
        monkeypatch.setattr(fake_db, "set_durable", AsyncMock(return_value=False))
        forward = f"dhcp_lease:{MAC}"
        reverse = f"dhcp_lease_by_ip:{IP}"
        fake_db.store[forward] = {"ip_address": IP}
        fake_db.store[reverse] = {"mac_address": MAC}
        with pytest.raises(StorageError, match="release marker was not confirmed"):
            await handler._handle_release(
                MAC, IP, event_stamp="00000000-0000-0000-0000-000000000001:100.00"
            )
        assert fake_db.store[forward] == {"ip_address": IP}
        assert fake_db.store[reverse] == {"mac_address": MAC}
        zm.fw.reconcile_mac_ip_pinning.assert_not_awaited()
        on_release.assert_not_awaited()

    @pytest.mark.parametrize("moved", ["mac", "ip"])
    async def test_delayed_release_preserves_reassigned_index(
        self, handler, fake_db, zm, monkeypatch, moved
    ):
        from api.network.ui.network_map import network_map_service as svc

        on_release = AsyncMock()
        monkeypatch.setattr(svc, "on_release", on_release)
        forward = f"dhcp_lease:{MAC}"
        reverse = f"dhcp_lease_by_ip:{IP}"
        fake_db.store[forward] = {"ip_address": IP}
        fake_db.store[reverse] = {"mac_address": MAC}
        if moved == "mac":
            changed, obsolete = forward, reverse
            current = {"ip_address": "192.168.1.42"}
        else:
            changed, obsolete = reverse, forward
            current = {"mac_address": "aa:bb:cc:dd:ee:02"}
        fake_db.store[changed] = current

        assert await handler._handle_release(MAC, IP) is None
        assert fake_db.store[changed] == current
        assert obsolete not in fake_db.store
        zm.fw.reconcile_mac_ip_pinning.assert_not_awaited()
        on_release.assert_not_awaited()

    async def test_release_stops_if_forward_record_changed_during_delete(
        self, handler, fake_db, zm, monkeypatch
    ):
        from api.network.ui.network_map import network_map_service as svc

        on_release = AsyncMock()
        monkeypatch.setattr(svc, "on_release", on_release)
        forward = f"dhcp_lease:{MAC}"
        reverse = f"dhcp_lease_by_ip:{IP}"
        fake_db.store[forward] = {"ip_address": IP, "last_seen": "old"}
        fake_db.store[reverse] = {"mac_address": MAC}
        delete = fake_db.delete_matching_durable

        async def renew_before_delete(key, expected):
            fake_db.store[key] = {"ip_address": IP, "last_seen": "new"}
            return await delete(key, expected)

        conditional_delete = AsyncMock(side_effect=renew_before_delete)
        monkeypatch.setattr(fake_db, "delete_matching_durable", conditional_delete)
        with pytest.raises(StorageError, match="forward lease removal"):
            await handler._handle_release(MAC, IP)
        assert fake_db.store[forward]["last_seen"] == "new"
        assert fake_db.store[reverse] == {"mac_address": MAC}
        conditional_delete.assert_awaited_once_with(
            forward, {"ip_address": IP, "last_seen": "old"}
        )
        zm.fw.reconcile_mac_ip_pinning.assert_not_awaited()
        on_release.assert_not_awaited()

    async def test_release_rechecks_before_withdrawing_rules(
        self, handler, fake_db, zm, monkeypatch
    ):
        from api.network.ui.network_map import network_map_service as svc

        on_release = AsyncMock()
        monkeypatch.setattr(svc, "on_release", on_release)
        forward = f"dhcp_lease:{MAC}"
        reverse = f"dhcp_lease_by_ip:{IP}"
        fake_db.store[forward] = {
            "ip_address": IP,
            "last_seen": datetime.now(UTC).isoformat(),
        }
        fake_db.store[reverse] = {"mac_address": MAC}

        async def renew_during_rebuild():
            fake_db.store[forward] = {"ip_address": IP, "last_seen": "new"}
            fake_db.store[reverse] = {"mac_address": MAC}
            return (True, "ok")

        zm.fw.reconcile_mac_ip_pinning.side_effect = renew_during_rebuild
        assert await handler._handle_release(MAC, IP) == "released"
        assert fake_db.store[forward]["last_seen"] == "new"
        assert fake_db.store[reverse] == {"mac_address": MAC}
        on_release.assert_not_awaited()


class TestRoutes:
    def _client(self):
        app = FastAPI()
        app.include_router(de.dhcp_events_router)
        return TestClient(app)

    def test_event_rejected_from_lan(self):
        resp = self._client().post(
            "/internal/dhcp/event",
            json={"action": "add", "mac_address": MAC, "ip_address": IP},
        )
        assert resp.status_code == 403
        assert resp.json()["error"] == "Access denied"

    def test_event_accepted_from_localhost(self, monkeypatch, fake_db, handler):
        monkeypatch.setattr(de, "get_client_ip", lambda _r: "127.0.0.1")
        monkeypatch.setattr(de, "dhcp_event_handler", handler)
        spawned = []

        def _spawn(coro, name):
            spawned.append(name)
            coro.close()
            assert fake_db.store[f"dhcp_lease:{MAC}"]["ip_address"] == IP
            assert fake_db.store[f"dhcp_lease_by_ip:{IP}"]["mac_address"] == MAC
            return MagicMock()

        monkeypatch.setattr(de, "_spawn_bg", _spawn)
        resp = self._client().post(
            "/internal/dhcp/event",
            json={"action": "add", "mac_address": MAC, "ip_address": IP},
        )
        assert resp.status_code == 200
        assert resp.json() == {"success": True, "action": "add", "mac": MAC, "ip": IP}
        assert spawned == [f"dhcp_lease_followup:{MAC}", f"dhcp_audit:{MAC}"]

    @pytest.mark.parametrize("action", ["add", "del"])
    def test_event_returns_retryable_status_on_unconfirmed_write(
        self, monkeypatch, fake_db, handler, action
    ):
        monkeypatch.setattr(de, "get_client_ip", lambda _r: "127.0.0.1")
        monkeypatch.setattr(de, "dhcp_event_handler", handler)
        monkeypatch.setattr(
            DHCPEventHandler, "_known_gateways", staticmethod(lambda: {"192.168.1.1"})
        )
        write = AsyncMock(return_value=False)
        monkeypatch.setattr(fake_db, "set_durable", write)
        spawn = MagicMock()
        monkeypatch.setattr(de, "_spawn_bg", spawn)
        resp = self._client().post(
            "/internal/dhcp/event",
            json={
                "action": action,
                "mac_address": MAC,
                "ip_address": IP,
                "server_id": "192.168.1.1",
                "event_stamp": "00000000-0000-0000-0000-000000000001:100.00",
            },
        )
        assert resp.status_code == 503
        assert resp.json()["success"] is False
        write.assert_awaited_once()
        spawn.assert_not_called()

    def test_event_retries_after_partial_lease_write(
        self, monkeypatch, fake_db, handler
    ):
        monkeypatch.setattr(de, "get_client_ip", lambda _r: "127.0.0.1")
        monkeypatch.setattr(de, "dhcp_event_handler", handler)
        write = fake_db.set_durable
        reverse_key = f"dhcp_lease_by_ip:{IP}"
        failed = False

        async def interrupted_write(key, value, expire):
            nonlocal failed
            if key == reverse_key and not failed:
                failed = True
                return False
            return await write(key, value, expire=expire)

        monkeypatch.setattr(fake_db, "set_durable", interrupted_write)
        spawned = []

        def record(coro, name):
            spawned.append(name)
            coro.close()

        monkeypatch.setattr(de, "_spawn_bg", record)
        client = self._client()
        payload = {
            "action": "add",
            "mac_address": MAC,
            "ip_address": IP,
            "event_stamp": "00000000-0000-0000-0000-000000000001:100.00",
        }

        assert client.post("/internal/dhcp/event", json=payload).status_code == 503
        assert f"dhcp_lease:{MAC}" in fake_db.store
        assert reverse_key not in fake_db.store
        assert not spawned
        assert client.post("/internal/dhcp/event", json=payload).status_code == 200
        assert fake_db.store[reverse_key]["mac_address"] == MAC
        assert spawned == [f"dhcp_lease_followup:{MAC}", f"dhcp_audit:{MAC}"]

    def test_leases(self, monkeypatch, fake_db):
        client = self._client()
        assert client.get("/internal/dhcp/leases").status_code == 403
        monkeypatch.setattr(de, "get_client_ip", lambda _r: "::1")
        fake_db.store[f"dhcp_lease:{MAC}"] = {"ip_address": IP}
        fake_db.store["dhcp_lease:empty"] = None
        body = client.get("/internal/dhcp/leases").json()
        assert body["count"] == 1
        assert body["leases"] == [{"mac_address": MAC, "ip_address": IP}]
        monkeypatch.setattr(fake_db, "scan", AsyncMock(side_effect=RuntimeError()))
        assert client.get("/internal/dhcp/leases").status_code == 500


@pytest.mark.parametrize("replace", [False, True])
async def test_stale_fingerprint_match_cannot_restore_pointer(handler, fp_env, replace):
    db = fp_env.db.store
    db[f"device_info:{MAC}"] = {"dhcp_fp": "race"}
    db["device_isolation_fp:race"] = {"mac": MAC, "revision": "old"}

    async def change_during_lookup(_mac):
        if replace:
            db["device_isolation_fp:race"] = {"mac": MAC, "revision": "new"}
        else:
            db.pop("device_isolation_fp:race")
        return "isolation"

    fp_env.zm.mgr.get_device_zone.side_effect = change_during_lookup
    await handler._match_isolation_fingerprint(MAC, IP, "h", None)
    assert "device_isolation_fp_mac:race" not in db
    fp_env.zm.mgr.assign_device_to_zone.assert_not_awaited()
    fp_env.zm.fw.reconcile_isolation_rules.assert_not_awaited()
