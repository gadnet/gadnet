from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_zones_helpers import ScanDb, make_assignment, make_zone

from api.core.exceptions import NetworkError, ValidationError
from api.network.zones.services import device_service as dsvc

MAC = "aa:bb:cc:dd:ee:01"
MAC2 = "aa:bb:cc:dd:ee:02"


@pytest.fixture
def db(monkeypatch):
    fake = ScanDb()
    monkeypatch.setattr(dsvc, "db", fake)
    monkeypatch.setattr(dsvc, "audit_logger", MagicMock(log_security_event=AsyncMock()))
    return fake


@pytest.fixture
def svc(db):
    zones = {z: make_zone(z) for z in ("trusted", "iot", "isolation", "admin")}
    fw = MagicMock(reconcile_isolation_rules=AsyncMock())
    service = dsvc.DeviceService(zones, firewall_svc=fw)
    service.fw = fw
    return service


def _net_cfg(**kw):
    values = {
        "ISOLATION_FINGERPRINT_ENABLED": True,
        "ISOLATION_ACTIVE_EVICTION_ENABLED": True,
        "ZONE_CHANGE_ACTIVE_EVICTION_ENABLED": True,
    }
    values.update(kw)
    return SimpleNamespace(network=SimpleNamespace(**values))


def test_small_helpers(svc):
    assert dsvc._mac_compact(None) == ""
    assert dsvc._mac_compact("AA-BB") == "aabb"
    with pytest.raises(ValidationError):
        svc._get_zone_or_raise("nope")


async def test_adjust_zone_count_clamps_and_noops(svc, db):
    await svc._adjust_zone_count(None, 1)
    await svc._adjust_zone_count("iot", 0)
    assert db.store == {}
    await svc._adjust_zone_count("iot", -1)
    assert db.store["zone:assignment_count:iot"] == 0


async def test_index_self_heal_on_wrong_type(svc, db):
    db.sadd = AsyncMock(return_value=0)
    db.srem = AsyncMock(return_value=0)
    db.delete = AsyncMock()
    db.client = MagicMock(type=AsyncMock(return_value=b"string"))
    await svc._index_assignment("iot", "zone_assignment:x")
    db.delete.assert_awaited_once_with("zone:devices_index:iot")
    assert db.sadd.await_count == 2
    await svc._unindex_assignment("iot", "zone_assignment:x")
    assert db.delete.await_count == 2
    db.client.type = AsyncMock(return_value="set")
    await svc._index_assignment("iot", "zone_assignment:y")
    assert db.delete.await_count == 2
    await svc._index_assignment(None, "k")
    await svc._unindex_assignment("iot", "")


async def test_self_heal_via_redis_backend_client(svc, db):
    db.redis_backend = SimpleNamespace(
        client=MagicMock(type=AsyncMock(side_effect=OSError))
    )
    db.delete = AsyncMock()
    await svc._self_heal_wrongtype_set("k", "m", "SADD")
    db.delete.assert_not_called()


async def test_retire_mac_assignments(svc, db):
    assert await svc.retire_mac_assignments("") == []
    key = "zone_assignment:aabbccddee01_iot"
    db.store[key] = {"zone_id": "iot"}
    db.store["zone_assignment:cert:S1"] = {"zone_id": "iot"}
    db.store["zone_assignment:ffffffffffff_iot"] = {"zone_id": "iot"}
    db.sets["index:zone_assignment"] = {key}
    db.srem = AsyncMock(side_effect=[RuntimeError("x"), 1])
    assert await svc.retire_mac_assignments(MAC) == [key]
    assert key not in db.store
    db.scan = AsyncMock(side_effect=RuntimeError("redis"))
    assert await svc.retire_mac_assignments(MAC) == []


async def test_assign_device_moves_and_carries_flags(svc, db, monkeypatch):
    old_key = "zone_assignment:aabbccddee01_isolation"
    db.store[old_key] = make_assignment(
        MAC, zone_id="isolation", browser_only=True
    ).model_dump(mode="json")
    db.store["zone_assignment:cert:S9"] = {"zone_id": "iot"}
    db.srem = AsyncMock(side_effect=RuntimeError("index"))
    svc.apply_zone_network_effects = AsyncMock()
    reporter = AsyncMock()
    assignment = await svc.assign_device_to_zone(
        MAC, "phone", "trusted", "admin", status_reporter=reporter
    )
    assert assignment.browser_only is True
    assert old_key not in db.store
    kwargs = svc.apply_zone_network_effects.await_args.kwargs
    assert kwargs["old_zone_ids"] == ["isolation"]


async def test_assign_device_failure_wrapped(svc, db):
    with pytest.raises(NetworkError):
        await svc.assign_device_to_zone(MAC, "phone", "missing", "admin")


async def test_real_assignment_can_resume_from_durable_queue(svc, db, monkeypatch):
    from api.network.zones.services import application_recovery as queue

    monkeypatch.setattr(queue, "db", db)
    notify = AsyncMock()
    monkeypatch.setattr(queue, "_notify", notify)
    db.store[f"device_info:{MAC}"] = {"zone": "isolation"}
    await svc.begin_zone_change(MAC, "Printer", "iot", "admin")
    key = next(key for key in db.store if key.startswith(queue.PREFIX))
    db.store[key]["next_attempt_at"] = 0
    svc._apply_zone_network_effects = AsyncMock()
    await queue.recover(svc)
    assert key not in db.store
    assert db.store[f"device_info:{MAC}"]["zone_application"]["state"] == "configured"
    notify.assert_awaited_once()
    record = notify.await_args.args[0]
    assert (record["mac"], record["zone_id"], record["stage"]) == (MAC, "iot", "done")


async def test_reassigning_same_mac_does_not_inflate_count(svc, db):
    db.store[f"device_info:{MAC}"] = {"zone": "iot"}
    for _ in range(2):
        await svc.begin_zone_change(MAC, "Sensor", "iot", "admin")
    assert db.store["zone:assignment_count:iot"] == 1


async def test_static_device_does_not_get_wifi_eviction(svc, db):
    db.store[f"device_info:{MAC}"] = {"zone": "iot"}
    svc._update_flat_mode_dhcp_hosts = AsyncMock()
    svc._apply_isolation_side_effects = AsyncMock()
    await svc.apply_zone_network_effects(
        MAC, "Static printer", "iot", "admin", skip_lease_release=True
    )
    assert all(
        call.kwargs["evict"] is False
        for call in svc._apply_isolation_side_effects.await_args_list
    )


async def test_apply_zone_network_effects_release_and_nudge(svc, db, monkeypatch):
    dhcp = MagicMock(
        reload_dnsmasq_debounced=AsyncMock(return_value=True),
        release_and_remove_lease=AsyncMock(return_value=True),
        nudge_client_redhcp=AsyncMock(side_effect=RuntimeError("arping")),
    )
    monkeypatch.setattr(
        "api.network.zones.services.dhcp_service.DHCPService", lambda: dhcp
    )
    svc._update_flat_mode_dhcp_hosts = AsyncMock()
    svc._apply_isolation_side_effects = AsyncMock()
    db.store[f"device_info:{MAC}"] = {"ip": "10.99.0.5"}
    reporter = AsyncMock(side_effect=RuntimeError("ui gone"))
    await svc.apply_zone_network_effects(
        MAC, "phone", "trusted", "admin", old_zone_ids=["iot"], status_reporter=reporter
    )
    dhcp.release_and_remove_lease.assert_awaited_once_with(
        MAC, lease_ip_hint="10.99.0.5"
    )
    dhcp.nudge_client_redhcp.assert_awaited_once_with(MAC, "10.99.0.5")
    assert svc._apply_isolation_side_effects.await_args.kwargs["evict"] is True
    assert reporter.await_count == 4


async def test_apply_zone_network_effects_lease_in_range(svc, db, monkeypatch):
    dhcp = MagicMock(
        reload_dnsmasq_debounced=AsyncMock(return_value=True),
        release_and_remove_lease=AsyncMock(),
    )
    monkeypatch.setattr(
        "api.network.zones.services.dhcp_service.DHCPService", lambda: dhcp
    )
    svc._update_flat_mode_dhcp_hosts = AsyncMock()
    svc._apply_isolation_side_effects = AsyncMock()
    db.store[f"dhcp_lease:{MAC}"] = {"ip_address": "10.20.0.150"}
    await svc.apply_zone_network_effects(MAC, "phone", "trusted", "admin")
    dhcp.release_and_remove_lease.assert_not_called()
    assert svc._apply_isolation_side_effects.await_args.kwargs["evict"] is False

    dhcp.reload_dnsmasq_debounced.side_effect = RuntimeError("dnsmasq")
    with pytest.raises(RuntimeError, match="dnsmasq"):
        await svc.apply_zone_network_effects(MAC, "phone", "trusted", "admin")
    assert svc._apply_isolation_side_effects.await_count == 3


async def test_lease_range_and_lookup_helpers(svc, db):
    assert svc._lease_already_in_zone_range("10.20.0.150", "nope") is False
    svc._zones["odd"] = SimpleNamespace(
        flat_mode_ip_start=None,
        dhcp_range_start=None,
        dhcp_range_end=None,
        flat_mode_ip_end=None,
    )
    assert svc._lease_already_in_zone_range("10.20.0.150", "odd") is False
    assert await svc._current_lease_ip(MAC) is None
    db.get = AsyncMock(side_effect=RuntimeError("x"))
    assert await svc._current_lease_ip(MAC) is None


async def test_isolation_side_effects_evicts_into_isolation(svc, db, monkeypatch):
    monkeypatch.setattr("api.core.config.get_config", lambda: _net_cfg())
    svc._sync_isolation_fingerprint = AsyncMock(side_effect=RuntimeError("fp"))
    svc.fw.reconcile_isolation_rules.side_effect = RuntimeError("ipt")
    kick = AsyncMock(return_value=True)
    monkeypatch.setattr(
        "api.network.zones.services.dhcp_service.disassociate_station", kick
    )
    with pytest.raises(RuntimeError, match="ipt"):
        await svc._apply_isolation_side_effects(MAC, "phone", "isolation")
    kick.assert_not_awaited()
    svc.fw.reconcile_isolation_rules.side_effect = None
    await svc._apply_isolation_side_effects(MAC, "phone", "isolation")
    kick.assert_awaited_once_with(MAC)
    kick.return_value = False
    await svc._apply_isolation_side_effects(MAC, "phone", "isolation")
    kick.side_effect = RuntimeError("no hostapd")
    await svc._apply_isolation_side_effects(MAC, "phone", "isolation")
    assert kick.await_count == 3


async def test_isolation_side_effects_out_of_isolation(svc, db, monkeypatch):
    from api.network import firewall

    monkeypatch.setattr(
        firewall.firewall_manager, "remove_rule_by_id", AsyncMock(return_value=True)
    )
    monkeypatch.setattr("api.core.config.get_config", lambda: _net_cfg())
    svc._sync_isolation_fingerprint = AsyncMock()
    kick = AsyncMock(return_value=True)
    monkeypatch.setattr(
        "api.network.zones.services.dhcp_service.disassociate_station", kick
    )
    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
    )
    await svc._apply_isolation_side_effects(MAC, "phone", "trusted", zone_changed=True)
    kick.assert_awaited_once()
    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured",
        AsyncMock(side_effect=RuntimeError("redis")),
    )
    await svc._apply_isolation_side_effects(MAC, "phone", "trusted", zone_changed=True)
    await svc._apply_isolation_side_effects(MAC, "phone", "trusted", evict=False)
    await svc._apply_isolation_side_effects(None, "phone", "trusted")
    assert kick.await_count == 1


async def test_sync_isolation_fingerprint(svc, db, monkeypatch):
    monkeypatch.setattr(
        "api.devices.device_fingerprint.compute_dhcp_fingerprint",
        lambda **kw: "FP1",
    )
    await svc._sync_isolation_fingerprint(MAC, True, assigned_by="system-auto")
    assert db.store == {}
    await svc._sync_isolation_fingerprint(MAC, True)
    assert db.store == {}
    db.store[f"device_info:{MAC}"] = {"hostname": "x"}
    await svc._sync_isolation_fingerprint(MAC, True, assigned_by="admin")
    assert db.store["device_isolation_fp:FP1"]["mac"] == MAC
    await svc._sync_isolation_fingerprint(MAC2, False)
    assert "device_isolation_fp:FP1" in db.store
    await svc._sync_isolation_fingerprint(MAC, False)
    assert "device_isolation_fp:FP1" not in db.store
    await svc._sync_isolation_fingerprint(MAC, False)
    assert "device_isolation_fp_mac:FP1" not in db.store


async def test_assign_device_by_certificate(svc, db, monkeypatch):
    binding_mgr = MagicMock(
        bind=AsyncMock(return_value=SimpleNamespace(firewall_rule_id="r1"))
    )
    monkeypatch.setattr(
        "api.certificates.network.ip_binding.cert_ip_binding_manager", binding_mgr
    )
    svc._update_flat_mode_dhcp_hosts = AsyncMock()
    expires = datetime.now(UTC) + timedelta(hours=5)
    result = await svc.assign_device_by_certificate(
        "SERIAL1234567890XYZ", "iot", "tab", "admin", expires, "10.30.0.5"
    )
    assert result["firewall_rule_id"] == "r1"
    assert binding_mgr.bind.await_args.kwargs["duration_hours"] == 4
    assert db.store["zone_certificates:iot"] == ["SERIAL1234567890XYZ"]
    binding_mgr.bind.side_effect = RuntimeError("ipt")
    with pytest.raises(NetworkError):
        await svc.assign_device_by_certificate(
            "SERIAL1234567890XYZ", "iot", "tab", "admin", None, "10.30.0.5"
        )
    assert await svc.get_zone_by_certificate("SERIAL1234567890XYZ") is None
    assert (
        db.store["zone_assignment:cert:SERIAL1234567890XYZ"]["application_state"]
        == "failed"
    )
    with pytest.raises(NetworkError):
        await svc.assign_device_by_certificate("S", "missing", "tab", "admin")


async def test_get_zone_by_certificate(svc, db):
    assert await svc.get_zone_by_certificate("S") is None
    db.store["zone_assignment:cert:S"] = {"is_active": True, "zone_id": "iot"}
    assert await svc.get_zone_by_certificate("S") == "iot"
    db.store["zone_assignment:cert:S"]["expires_at"] = "2000-01-01T00:00:00+00:00"
    assert await svc.get_zone_by_certificate("S") is None
    db.store["zone_assignment:cert:S"]["expires_at"] = "garbage"
    assert await svc.get_zone_by_certificate("S") is None


async def test_certificate_reassignment_cleans_old_indexes_and_counts(svc, db):
    svc._update_flat_mode_dhcp_hosts = AsyncMock()
    for _ in range(2):
        await svc.assign_device_by_certificate(
            "S", "iot", "Phone", "admin", create_firewall_rule=False
        )
    assert db.store["zone:assignment_count:iot"] == 1
    await svc.assign_device_by_certificate(
        "S", "trusted", "Phone", "admin", create_firewall_rule=False
    )
    assert db.store["zone:assignment_count:iot"] == 0
    assert db.store["zone:assignment_count:trusted"] == 1
    assert "S" not in db.store["zone_certificates:iot"]
    assert "zone_assignment:cert:S" not in db.sets["zone:devices_index:iot"]
    assert "zone_assignment:cert:S" in db.sets["zone:devices_index:trusted"]


@pytest.mark.parametrize("failure", ["generate", "reload"])
async def test_certificate_dhcp_retry_keeps_source_zone_without_rebinding(
    svc, db, monkeypatch, failure
):
    from api.auth.services.ip_reconciler import IPReconciler

    key = "zone_assignment:cert:S"
    db.store[key] = {"is_active": True, "zone_id": "trusted"}
    db.store["system:network_topology"] = {"mode": "flat"}
    gen = AsyncMock(return_value=False)
    reload = AsyncMock(side_effect=[False, True] if failure == "reload" else [True])
    dhcp = SimpleNamespace(
        generate_flat_mode_hosts=gen, reload_dnsmasq_debounced=reload
    )
    monkeypatch.setattr(
        "api.network.zones.services.dhcp_service.DHCPService", lambda: dhcp
    )
    monkeypatch.setattr("api.auth.services.ip_reconciler.db", db)
    monkeypatch.setattr(
        "api.network.zones.zone_manager", SimpleNamespace(device_service=svc)
    )
    bind = AsyncMock(return_value="rule")
    svc._create_certificate_zone_binding = bind
    if failure == "generate":
        gen.side_effect = [OSError("write refused"), False, False]

    with pytest.raises(NetworkError):
        await svc.assign_device_by_certificate(
            "S", "iot", "Printer", "admin", current_ip="10.20.0.101"
        )
    assert db.store[key]["pending_dhcp_zones"] == ["trusted", "iot"]
    assert db.store[key]["firewall_rule_id"] == "rule"
    rec = IPReconciler()
    await rec._reconcile_cert_assignments(True, dhcp)
    assert [call.args[0] for call in gen.await_args_list][-2:] == ["trusted", "iot"]
    assert reload.await_count == (2 if failure == "reload" else 1)
    bind.assert_awaited_once()
    assert "pending_dhcp_zones" not in db.store[key]


async def test_get_device_zone(svc, db):
    db.store["zone_assignment:A1"] = {"zone_id": "iot"}
    db.store["zone_assignment:cert:S1"] = {"zone_id": "trusted"}
    db.store["zone_assignment:other"] = {"assignment_id": "X9", "zone_id": "admin"}
    assert await svc.get_device_zone("A1") == "iot"
    assert await svc.get_device_zone("S1") == "trusted"
    assert await svc.get_device_zone("X9") == "admin"
    assert await svc.get_device_zone("none") is None
    db.get = AsyncMock(side_effect=RuntimeError("x"))
    assert await svc.get_device_zone("A1") is None


async def test_get_zone_device_count(svc, db):
    db.store["zone_assignment:a"] = {"zone_id": "iot", "device_mac": MAC}
    db.store["zone_assignment:b"] = {
        "zone_id": "iot",
        "device_mac": MAC2,
        "is_active": False,
    }
    db.store["zone_assignment:c"] = {
        "zone_id": "iot",
        "device_mac": "aa:bb:cc:dd:ee:03",
        "expires_at": "2000-01-01T00:00:00+00:00",
    }
    db.store["zone_assignment:d"] = {
        "zone_id": "iot",
        "device_mac": "aa:bb:cc:dd:ee:04",
        "expires_at": "bad",
    }
    db.store["zone_assignment:e"] = {"zone_id": "trusted", "device_mac": MAC}
    db.store["zone_assignment:cert:S"] = {
        "zone_id": "iot",
        "assignment_type": "certificate",
    }
    assert await svc.get_zone_device_count("iot") == 1
    db.scan = AsyncMock(side_effect=RuntimeError("x"))
    assert await svc.get_zone_device_count("iot") == 0


async def test_get_zone_devices_index_and_scan(svc, db):
    good = make_assignment(MAC, zone_id="iot").model_dump()
    db.store["zone_assignment:a"] = good
    db.store["zone_assignment:moved"] = make_assignment(
        MAC2, zone_id="trusted"
    ).model_dump()
    db.sets["zone:devices_index:iot"] = {
        "zone_assignment:a",
        "zone_assignment:moved",
        "zone_assignment:gone",
    }
    devices = await svc.get_zone_devices("iot")
    assert [d.device_mac for d in devices] == [MAC]
    assert db.sets["zone:devices_index:iot"] == {"zone_assignment:a"}

    db.sets.clear()
    devices = await svc.get_zone_devices("trusted")
    assert [d.device_mac for d in devices] == [MAC2]
    assert "zone_assignment:a" in db.sets["zone:devices_index:iot"]

    db.smembers = AsyncMock(side_effect=RuntimeError("x"))
    assert await svc.get_zone_devices("iot") == []


async def test_get_zone_devices_full_bounded_rehydrate_scan(svc, db):
    assignments = {}
    expected_ids = set()
    for index in range(205):
        zone_id = "iot" if index < 130 else "trusted"
        active = index % 7 != 0
        assignment = make_assignment(
            MAC,
            assignment_id=f"p80-{index}",
            zone_id=zone_id,
            is_active=active,
        ).model_dump()
        key = f"zone_assignment:p80-{index}"
        assignments[key] = assignment
        db.store[key] = assignment
        if zone_id == "iot" and active:
            expected_ids.add(assignment["assignment_id"])

    all_keys = sorted(assignments)
    pages = iter(
        [
            (7, all_keys[:120]),
            (11, []),
            (0, all_keys[120:]),
        ]
    )
    scan_calls = []

    async def scripted_scan(cursor=0, match="*", count=100):
        scan_calls.append((cursor, match, count))
        return next(pages)

    mget_sizes = []
    real_mget = db.mget

    async def bounded_mget(keys):
        mget_sizes.append(len(keys))
        return await real_mget(keys)

    db.scan = scripted_scan
    db.mget = bounded_mget

    devices = await svc.get_zone_devices("iot")

    assert {device.assignment_id for device in devices} == expected_ids
    assert scan_calls == [
        (0, "zone_assignment:*", 500),
        (7, "zone_assignment:*", 500),
        (11, "zone_assignment:*", 500),
    ]
    assert mget_sizes == [100, 20, 85]
    assert max(mget_sizes) <= 100
    marker = {dsvc._ZONE_DEVICES_INDEX_READY}
    assert len(db.sets["zone:devices_index:iot"] - marker) == 130
    assert len(db.sets["zone:devices_index:trusted"] - marker) == 75
    assert db.sets["zone:devices_index:isolation"] == marker


async def test_save_zone_device(svc, db):
    assignment = make_assignment(MAC, zone_id="iot")
    with pytest.raises(ValidationError):
        await svc.save_zone_device("trusted", assignment)
    await svc.save_zone_device("iot", assignment)
    key = f"zone_assignment:{assignment.assignment_id}"
    assert db.store[key]["device_mac"] == MAC
    assert key in db.sets["zone:devices_index:iot"]


async def test_migrate_zone_devices(svc):
    svc.assign_device_by_certificate = AsyncMock()
    svc.assign_device_to_zone = AsyncMock()
    await svc.migrate_zone_devices([], "iot", "admin")
    devices = [
        make_assignment(None, certificate_serial="S1", assignment_type="certificate"),
        make_assignment(MAC),
        make_assignment(None, assignment_id="x"),
    ]
    await svc.migrate_zone_devices(devices, "iot", "admin")
    svc.assign_device_by_certificate.assert_awaited_once()
    svc.assign_device_to_zone.assert_awaited_once()
    with pytest.raises(NetworkError):
        await svc.migrate_zone_devices(devices, "nowhere", "admin")


async def test_move_device_by_certificate(svc, db, monkeypatch):
    binding_mgr = MagicMock(unbind=AsyncMock(side_effect=RuntimeError("fw")))
    monkeypatch.setattr(
        "api.certificates.network.ip_binding.cert_ip_binding_manager", binding_mgr
    )
    db.store["zone_assignment:cert:S1"] = {
        "zone_id": "iot",
        "assignment_type": "certificate",
        "certificate_serial": "S1",
        "current_ip": "10.30.0.5",
        "expires_at": "2099-01-01T00:00:00+00:00",
    }
    db.store["zone_certificates:iot"] = ["S1"]
    svc._create_certificate_zone_binding = AsyncMock(return_value="new-rule")
    svc._after_zone_move = AsyncMock()
    svc._update_flat_mode_dhcp_hosts = AsyncMock()
    result = await svc.move_device_to_zone("S1", "trusted", "admin")
    assert result["source_zone"] == "iot" and result["target_zone"] == "trusted"
    assert db.store["zone_certificates:iot"] == []
    binding_mgr.unbind.assert_not_awaited()


async def test_move_device_by_mac_and_errors(svc, db):
    key = "zone_assignment:aabbccddee01_iot"
    db.store[key] = make_assignment(MAC, zone_id="iot").model_dump(mode="json")
    new_obj = make_assignment(
        MAC, zone_id="trusted", assignment_id="aabbccddee01_trusted"
    )
    svc.assign_device_to_zone = AsyncMock(return_value=new_obj)
    svc._update_flat_mode_dhcp_hosts = AsyncMock()
    db.srem = AsyncMock(side_effect=RuntimeError("index"))
    result = await svc.move_device_to_zone(MAC.upper(), "trusted", "admin")
    assert result["assignment"]["zone_id"] == "trusted"
    assert key not in db.store

    with pytest.raises(ValidationError, match="not found"):
        await svc.move_device_to_zone("ghost", "trusted", "admin")
    db.store["zone_assignment:same"] = {"zone_id": "trusted"}
    with pytest.raises(ValidationError, match="already"):
        await svc.move_device_to_zone("same", "trusted", "admin")
    db.store["zone_assignment:bare"] = {"zone_id": "iot"}
    with pytest.raises(NetworkError, match="neither"):
        await svc.move_device_to_zone("bare", "trusted", "admin")


async def test_resolve_assignment_scan_paths(svc, db):
    db.store["zone_assignment:weird"] = {"assignment_id": "ID7", "zone_id": "iot"}
    db.store["zone_assignment:odd"] = {"device_mac": MAC2.upper(), "zone_id": "iot"}
    db.store["zone_assignment:empty"] = None
    assert (await svc._resolve_assignment("ID7"))[1] == "zone_assignment:weird"
    assert (await svc._resolve_assignment(MAC2))[1] == "zone_assignment:odd"
    assert await svc._resolve_assignment("nothing") == (None, None)


async def test_update_flat_mode_dhcp_hosts(svc, db, monkeypatch):
    gen = MagicMock(generate_flat_mode_hosts=AsyncMock())
    monkeypatch.setattr(
        "api.network.zones.services.dhcp_service.DHCPService", lambda: gen
    )
    await svc._update_flat_mode_dhcp_hosts("iot")
    gen.generate_flat_mode_hosts.assert_not_called()
    db.store["system:network_topology"] = {"mode": "flat"}
    await svc._update_flat_mode_dhcp_hosts("iot")
    gen.generate_flat_mode_hosts.assert_awaited_once_with("iot", raise_on_error=False)
    gen.generate_flat_mode_hosts.return_value = False
    await svc._update_flat_mode_dhcp_hosts("iot", strict=True)
    gen.generate_flat_mode_hosts.assert_awaited_with("iot", raise_on_error=True)
    gen.generate_flat_mode_hosts.side_effect = RuntimeError("x")
    await svc._update_flat_mode_dhcp_hosts("iot")


async def test_migrate_certificate_assignments(svc, db):
    db.store["zone_assignment:cert:S1"] = {"zone_id": "iot"}
    db.store["zone_assignment:cert:S2"] = {"zone_id": "iot", "device_mac": None}
    await svc.migrate_certificate_assignments()
    assert db.store["zone_assignment:cert:S1"]["assignment_type"] == "certificate"
    assert "assignment_type" not in db.store["zone_assignment:cert:S2"]
    db.scan = AsyncMock(side_effect=RuntimeError("x"))
    await svc.migrate_certificate_assignments()


@pytest.mark.parametrize("public", [False, True])
async def test_failed_fingerprint_clear_stops_isolation_release(
    svc, db, monkeypatch, public
):
    from api.core.config import get_config

    monkeypatch.setattr(get_config().network, "ISOLATION_FINGERPRINT_ENABLED", True)
    db.store[f"device_info:{MAC}"] = {"zone": "trusted"}
    svc._sync_isolation_fingerprint = AsyncMock(
        side_effect=OSError("fingerprint storage unavailable")
    )
    monkeypatch.setattr(
        "api.network.zones.mac_assignment.clear_discovery_isolation", AsyncMock()
    )
    kick = AsyncMock(return_value=True)
    monkeypatch.setattr(
        "api.network.zones.services.dhcp_service.disassociate_station", kick
    )
    with pytest.raises(OSError, match="fingerprint storage unavailable"):
        if public:
            await svc.apply_zone_network_effects(MAC, "phone", "trusted", "admin")
        else:
            await svc._apply_isolation_side_effects(MAC, "phone", "trusted")
    if public:
        outcome = db.store[f"device_info:{MAC}"]["zone_application"]
        assert outcome["state"] == "failed"
        assert "fingerprint storage unavailable" in outcome["error"]
    svc.fw.reconcile_isolation_rules.assert_not_awaited()
    kick.assert_not_awaited()


@pytest.mark.parametrize("refusal", [False, None])
@pytest.mark.parametrize("stage", ["pending", "configured", "failed"])
async def test_certificate_assignment_requires_confirmed_state_write(
    svc, db, monkeypatch, refusal, stage
):
    from copy import deepcopy

    serial = "REJECTED-CERT"
    key = f"zone_assignment:cert:{serial}"
    previous = {"zone_id": "trusted", "is_active": True}
    db.store[key] = deepcopy(previous)
    write = db.set

    async def reject_state(candidate, value, *args, **kwargs):
        if candidate == key and value.get("application_state") == stage:
            return refusal
        return await write(candidate, deepcopy(value), *args, **kwargs)

    db.set = AsyncMock(side_effect=reject_state)
    bind = AsyncMock(return_value=SimpleNamespace(firewall_rule_id="new-rule"))
    if stage == "failed":
        bind.side_effect = OSError("firewall unavailable")
    monkeypatch.setattr(
        "api.certificates.network.ip_binding.cert_ip_binding_manager",
        SimpleNamespace(bind=bind),
    )
    svc._update_flat_mode_dhcp_hosts = AsyncMock()
    with pytest.raises(NetworkError, match="assignment write unconfirmed"):
        await svc.assign_device_by_certificate(
            serial, "iot", "Printer", "admin", current_ip="10.20.0.101"
        )
    svc._update_flat_mode_dhcp_hosts.assert_not_awaited()
    assert db.store.get("zone:assignment_count:iot", 0) == 0
    if stage == "pending":
        bind.assert_not_awaited()
        assert db.store[key] == previous
    else:
        assert db.store[key]["application_state"] == "pending"
        assert db.store[key]["is_active"] is False


@pytest.mark.parametrize("change", ["copies", "active", "pending", "identity"])
async def test_certificate_zone_read_rejects_unconfirmed_authority(svc, db, change):
    record = {
        "is_active": True,
        "zone_id": "iot",
        "application_state": "configured",
        "certificate_serial": "S",
    }
    db.store["zone_assignment:cert:S"] = record
    if change == "copies":
        db.confirm_durable_value = AsyncMock(return_value=False)
    elif change == "active":
        record["is_active"] = "true"
    elif change == "pending":
        record["application_state"] = "pending"
    else:
        record["certificate_serial"] = "OTHER"
    assert await svc.get_zone_by_certificate("S") is None


async def test_certificate_assignments_cannot_overwrite_a_newer_request(svc, db):
    import asyncio

    started, resume = asyncio.Event(), asyncio.Event()
    calls = []

    async def binding(serial, ip, zone, actor, name, expiry):
        calls.append(zone)
        if zone == "iot":
            started.set()
            await resume.wait()
        return f"rule-{zone}"

    svc._create_certificate_zone_binding = AsyncMock(side_effect=binding)
    svc._update_flat_mode_dhcp_hosts = AsyncMock()
    first = asyncio.create_task(
        svc.assign_device_by_certificate(
            "RACE", "iot", "Phone", "admin", current_ip="10.20.0.101"
        )
    )
    second = None
    try:
        async with asyncio.timeout(5):
            await started.wait()
            second = asyncio.create_task(
                svc.assign_device_by_certificate(
                    "RACE", "trusted", "Phone", "admin", current_ip="10.20.0.101"
                )
            )
            await asyncio.sleep(0)
            assert calls == ["iot"]
            resume.set()
            await asyncio.gather(first, second)
        assert db.store["zone_assignment:cert:RACE"]["zone_id"] == "trusted"
    finally:
        resume.set()
        await asyncio.gather(
            first, *([second] if second else []), return_exceptions=True
        )


def _seed_move_source(db, kind):
    serial = "MOVE-CERT"
    clean = MAC.replace(":", "")
    key = f"zone_assignment:{clean}_trusted"
    row = make_assignment(
        MAC, assignment_id=f"{clean}_trusted", zone_id="trusted"
    ).model_dump(mode="json")
    if kind in ("certificate", "inactive_certificate"):
        key = f"zone_assignment:cert:{serial}"
        row.update(
            assignment_type="certificate",
            certificate_serial=serial,
            device_mac=None,
            current_ip=None,
            ip_address=None,
        )
        row["is_active"] = kind != "inactive_certificate"
        device_id = serial
        db.store["zone_certificates:trusted"] = [serial]
    elif kind in ("legacy", "inactive_legacy"):
        key = "zone_assignment:legacy-move"
        row["assignment_id"] = "legacy-move"
        row["is_active"] = kind != "inactive_legacy"
        device_id = "legacy-move"
    else:
        row["is_active"] = kind != "inactive_mac"
        device_id = MAC
    other = make_assignment(
        MAC2, assignment_id=f"{MAC2.replace(':', '')}_trusted", zone_id="trusted"
    ).model_dump(mode="json")
    other_key = f"zone_assignment:{other['assignment_id']}"
    db.store[key] = row
    db.store[other_key] = other
    db.store["zone:assignment_count:trusted"] = 1 + int(row["is_active"])
    db.sets["index:zone_assignment"] = {key, other_key}
    db.sets["zone:devices_index:trusted"] = {key, other_key}
    return device_id, key


@pytest.mark.parametrize(
    "kind",
    [
        "mac",
        "certificate",
        "legacy",
        "inactive_legacy",
        "inactive_mac",
        "inactive_certificate",
    ],
)
async def test_move_decrements_source_count_only_once(svc, db, kind):
    device_id, key = _seed_move_source(db, kind)
    svc._update_flat_mode_dhcp_hosts = AsyncMock()
    svc._apply_zone_network_effects = AsyncMock()
    svc._after_zone_move = AsyncMock()
    result = await svc.move_device_to_zone(device_id, "iot", "admin")
    assert result["target_zone"] == "iot"
    assert db.store["zone:assignment_count:trusted"] == 1
    assert db.store["zone:assignment_count:iot"] == 1
    assert svc._zones["trusted"].device_count == 1
    expected_physical = 0 if kind in ("certificate", "inactive_certificate") else 1
    assert svc._zones["iot"].device_count == expected_physical
    assert key not in db.sets["zone:devices_index:trusted"]


async def test_certificate_move_keeps_the_new_binding(svc, db, monkeypatch):
    device_id, key = _seed_move_source(db, "certificate")
    db.store[key]["current_ip"] = "10.20.0.101"
    svc._create_certificate_zone_binding = AsyncMock(return_value="new-rule")
    svc._update_flat_mode_dhcp_hosts = AsyncMock()
    svc._after_zone_move = AsyncMock()
    unbind = AsyncMock(return_value=True)
    monkeypatch.setattr(
        "api.certificates.network.ip_binding.cert_ip_binding_manager",
        SimpleNamespace(unbind=unbind),
    )
    result = await svc.move_device_to_zone(device_id, "iot", "admin")
    assert result["assignment"]["firewall_rule_id"] == "new-rule"
    unbind.assert_not_awaited()


async def test_move_cleanup_cannot_retire_a_newer_certificate_destination(svc, db):
    import asyncio

    device_id, key = _seed_move_source(db, "certificate")
    svc._update_flat_mode_dhcp_hosts = AsyncMock()
    svc._after_zone_move = AsyncMock()
    assign = svc.assign_device_by_certificate
    created, resume = asyncio.Event(), asyncio.Event()

    async def pause_after_assignment(**kwargs):
        result = await assign(**kwargs)
        if kwargs["zone_id"] == "iot":
            created.set()
            await resume.wait()
        return result

    svc.assign_device_by_certificate = AsyncMock(side_effect=pause_after_assignment)
    first = asyncio.create_task(svc.move_device_to_zone(device_id, "iot", "admin"))
    second = None
    try:
        async with asyncio.timeout(5):
            await created.wait()
            second = asyncio.create_task(
                svc.move_device_to_zone(device_id, "trusted", "admin")
            )
            await asyncio.sleep(0)
            assert not second.done()
            resume.set()
            await asyncio.gather(first, second)
        assert db.store[key]["zone_id"] == "trusted"
        assert key in db.sets["zone:devices_index:trusted"]
        assert db.store["zone:assignment_count:trusted"] == 2
    finally:
        resume.set()
        await asyncio.gather(
            first, *([second] if second else []), return_exceptions=True
        )


async def test_move_snapshot_failure_does_not_abort_applied_target(svc, db):
    svc._update_flat_mode_dhcp_hosts = AsyncMock()
    svc.get_zone_device_count = AsyncMock(side_effect=[1, 2])
    db.set = AsyncMock(side_effect=OSError("snapshot offline"))
    await svc._refresh_move_zones("trusted", "iot")
    assert svc._zones["trusted"].device_count == 1
    assert svc._zones["iot"].device_count == 2


async def test_move_preserves_a_source_changed_before_cleanup(svc, db):
    from copy import deepcopy

    _, key = _seed_move_source(db, "legacy")
    snapshot = deepcopy(db.store[key])
    db.store[key] = {**snapshot, "assigned_by": "new_admin"}
    db.delete_durable = AsyncMock(wraps=db.delete_durable)
    await svc._retire_move_source(key, snapshot, "zone_assignment:new_target", "iot")
    assert db.store[key]["assigned_by"] == "new_admin"
    db.delete_durable.assert_not_awaited()
