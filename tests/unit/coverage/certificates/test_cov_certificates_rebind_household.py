from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_certificates_helpers import (  # noqa: F401
    FakeDb,
    cov_audit,
    cov_ca,
    cov_ready_ca,
    key_pem,
    make_ca,
    make_ec_key,
    make_leaf,
    pem,
)

from api.certificates import household_cert as hc
from api.certificates.network import rebind_cleanup as rc

OLD = "aa:aa:aa:aa:aa:01"
NEW = "b2:bb:bb:bb:bb:02"

@pytest.fixture
def rdb(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(rc, "_db", lambda: db)
    import api.network.firewall as fwmod

    fw = MagicMock()
    fw.remove_rule_by_id = AsyncMock(return_value=True)
    fw.compact_certificate_rule_index = AsyncMock()
    monkeypatch.setattr(fwmod, "firewall_manager", fw)
    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: db)
    db.fw = fw
    return db


@pytest.fixture
def dhcp(monkeypatch):
    from api.network.zones.services import dhcp_service

    svc = MagicMock()
    svc.generate_flat_mode_hosts = AsyncMock()
    svc.reload_dnsmasq_debounced = AsyncMock()
    monkeypatch.setattr(dhcp_service, "DHCPService", lambda: svc)
    return svc


async def test_purge_full_flow(rdb, dhcp, monkeypatch):
    from api.core.database_keys import DatabaseKeys
    from api.network.ui import network_map
    from api.network.zones import manager as zmgr

    serial = "S1"
    rdb.store["admin_static_ip:S1"] = {"ip_address": "192.168.1.9"}
    rdb.store["ip_cert_binding:192.168.1.216"] = {"certificate_serial": serial}
    rdb.store["ip_cert_binding:192.168.1.9"] = {"certificate_serial": serial}
    rdb.store["ip_cert_binding:192.168.1.50"] = {"certificate_serial": "other"}
    rdb.store[f"mac_cert_binding:{OLD.upper()}"] = {"certificate_serial": serial}
    rdb.store[f"mac_cert_binding:{OLD}"] = {"certificate_serial": serial}
    rdb.store[f"mac_cert_binding:{NEW}"] = {"certificate_serial": serial}
    rdb.store["mac_cert_binding:cid:01:" + NEW] = {"certificate_serial": serial}
    rdb.store["mac_cert_binding:cid:01:" + OLD] = {"certificate_serial": serial}
    rdb.store["mac_cert_binding:cc:cc:cc:cc:cc:03"] = "junk"
    rdb.store[f"dhcp_reservation:{OLD}"] = {"ip_address": "192.168.1.9"}
    rdb.store["firewall_rule:r1"] = {"source_mac": OLD.upper()}
    rdb.store["firewall_rule:r2"] = {"source_mac": "dd:dd:dd:dd:dd:dd"}
    rdb.store["firewall_rule:r3"] = "junk"
    rdb.store[DatabaseKeys.device_info_key(OLD)] = {
        "hostname": "phone",
        "first_seen": "2026-01-01",
        "ip_address": "192.168.1.216",
        "previous_macs": "not-a-list",
    }
    rdb.store[DatabaseKeys.device_info_key(NEW)] = {
        "hostname": "unknown",
        "first_seen": "2026-05-01",
        "previous_macs": ["ee:ee:ee:ee:ee:ee"],
    }
    rdb.store[DatabaseKeys.device_key(OLD)] = {"name": "Admin phone", "tags": ["a"]}
    rdb.store["dhcp_lease_by_ip:192.168.1.216"] = {"mac_address": OLD}

    monkeypatch.setattr(
        network_map.network_map_service, "_rule_ids_in", AsyncMock(return_value={"c1"})
    )
    move = AsyncMock()
    monkeypatch.setattr(network_map.network_map_service, "move_rules_to_mac", move)
    retire = AsyncMock()
    monkeypatch.setattr(
        zmgr,
        "zone_manager",
        SimpleNamespace(device_service=SimpleNamespace(retire_mac_assignments=retire)),
    )
    from api.devices import manager as devmgr

    monkeypatch.setattr(
        devmgr.device_manager,
        "invalidate_devices_cache",
        MagicMock(side_effect=RuntimeError("cache")),
    )

    out = await rc.purge_stale_certificate_artifacts(
        serial, current_ip="192.168.1.20", current_mac=NEW
    )
    assert out["ip_bindings"] == ["192.168.1.216"]
    assert out["macs"] == [OLD]
    assert out["reservations"] == [OLD]
    assert out["firewall_rules"] == ["r1"]
    assert out["devices"] == [OLD]
    assert "ip_cert_binding:192.168.1.9" in rdb.store
    assert "mac_cert_binding:cid:01:" + NEW in rdb.store
    assert "mac_cert_binding:cid:01:" + OLD not in rdb.store
    new_info = rdb.store[DatabaseKeys.device_info_key(NEW)]
    assert new_info["hostname"] == "phone" and new_info["first_seen"] == "2026-01-01"
    assert new_info["previous_macs"] == ["ee:ee:ee:ee:ee:ee", OLD]
    assert rdb.store[DatabaseKeys.device_key(NEW)] == {
        "name": "Admin phone",
        "tags": ["a"],
    }
    assert DatabaseKeys.device_info_key(OLD) not in rdb.store
    assert "dhcp_lease_by_ip:192.168.1.216" not in rdb.store
    move.assert_awaited_once()
    retire.assert_awaited_once_with(OLD)
    dhcp.generate_flat_mode_hosts.assert_awaited_once_with("admin")
    rdb.fw.compact_certificate_rule_index.assert_awaited_once_with(serial)


async def test_purge_tolerates_partial_failures(rdb, monkeypatch):
    from api.network.ui import network_map
    from api.network.zones import manager as zmgr
    from api.network.zones.services import dhcp_service

    rdb.store[f"mac_cert_binding:{OLD}"] = {"certificate_serial": "S2"}
    monkeypatch.setattr(
        network_map.network_map_service,
        "_rule_ids_in",
        AsyncMock(side_effect=RuntimeError("map")),
    )
    monkeypatch.setattr(zmgr, "zone_manager", None)
    monkeypatch.setattr(
        dhcp_service, "DHCPService", MagicMock(side_effect=RuntimeError("dhcp"))
    )
    out = await rc.purge_stale_certificate_artifacts(
        "S2", current_ip=None, current_mac=NEW
    )
    assert out["macs"] == [OLD] and out["devices"] == [OLD]

    monkeypatch.setattr(rc, "_fold_device_rows", AsyncMock(side_effect=RuntimeError()))
    rdb.store[f"mac_cert_binding:{OLD}"] = {"certificate_serial": "S2"}
    out = await rc.purge_stale_certificate_artifacts(
        "S2", current_ip=None, current_mac=NEW
    )
    assert out["devices"] == []


async def test_purge_edge_cases(rdb, monkeypatch):
    assert await rc.purge_stale_certificate_artifacts(
        "", current_ip="1.2.3.4", current_mac=None
    ) == {
        "ip_bindings": [],
        "macs": [],
        "reservations": [],
        "firewall_rules": [],
        "devices": [],
    }
    monkeypatch.setattr(rc, "_purge_ip_bindings", AsyncMock(side_effect=RuntimeError()))
    out = await rc.purge_stale_certificate_artifacts(
        "S", current_ip=None, current_mac=None
    )
    assert out["ip_bindings"] == []
    assert rc._as_mac_list("x") == [] and rc._as_mac_list(["AA", None]) == ["aa"]
    assert await rc._purge_mac_rules([]) == []
    assert await rc._fold_device_rows(OLD, NEW) is False


async def test_purge_for_caller(monkeypatch):
    from api.network import utilities
    from api.network.infrastructure import lease_lookup

    purge = AsyncMock()
    monkeypatch.setattr(rc, "purge_stale_certificate_artifacts", purge)
    monkeypatch.setattr(
        lease_lookup, "resolve_mac_from_ip", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(utilities, "get_mac_from_ip", AsyncMock(return_value=NEW))
    await rc.purge_for_caller("S", "192.168.1.5")
    purge.assert_awaited_with("S", current_ip="192.168.1.5", current_mac=NEW)
    monkeypatch.setattr(
        lease_lookup, "resolve_mac_from_ip", AsyncMock(side_effect=RuntimeError())
    )
    await rc.purge_for_caller("S", "192.168.1.6")
    purge.assert_awaited_with("S", current_ip="192.168.1.6", current_mac=None)


def test_household_paths(monkeypatch):
    assert hc.household_cert_paths()[0].endswith("household-server.pem")
    monkeypatch.setattr(hc, "IS_WINDOWS", False)
    monkeypatch.setattr(hc, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(hc, "_get_system_value", lambda k, d=None: f"/x/{k}")
    assert hc.household_cert_paths() == (
        "/x/HOUSEHOLD_SERVER_CERT_PATH",
        "/x/HOUSEHOLD_SERVER_KEY_PATH",
    )


def test_household_tls_files_fallback(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    fake_mgr = SimpleNamespace(cert_path="server.pem", key_path="server.key")
    monkeypatch.setattr(hc, "certificate_manager", fake_mgr)
    assert hc.household_tls_files() == ("server.pem", "server.key")
    cert, key = hc.household_cert_paths()
    Path(cert).parent.mkdir(parents=True)
    Path(cert).write_text("c")
    Path(key).write_text("k")
    assert hc.household_tls_files() == (cert, key)


async def test_reissue_reasons_and_issue(cov_ready_ca, tmp_path, monkeypatch):
    cert, key = hc.household_cert_paths()
    assert hc.reissue_reason(cert, key) == "missing"
    assert await hc.ensure_household_server_certificate() == "issued"
    assert hc.reissue_reason(cert, key) is None
    assert await hc.ensure_household_server_certificate() == "ok"

    Path(key).write_bytes(key_pem(make_ec_key()))
    assert hc.reissue_reason(cert, key) == "key does not match the certificate"
    Path(key).write_text("junk")
    assert hc.reissue_reason(cert, key).startswith("unreadable")

    res = await cov_ready_ca.generate_server_certificate(common_name="gadnet.lan")
    Path(cert).write_text(res["certificate"])
    Path(key).write_text(res["private_key"])
    assert hc.reissue_reason(cert, key).startswith("carries IP SAN")

    foreign_ca, foreign_key = make_ca()
    leaf, leaf_key = make_leaf(foreign_ca, foreign_key, client=False)
    Path(cert).write_bytes(pem(leaf))
    Path(key).write_bytes(key_pem(leaf_key))
    assert hc.reissue_reason(cert, key).startswith("does not chain")

    plain = await cov_ready_ca.generate_server_certificate(
        common_name="nas.lan", include_default_sans=False
    )
    Path(cert).write_text(plain["certificate"])
    Path(key).write_text(plain["private_key"])
    assert hc.reissue_reason(cert, key).startswith("lacks SAN")

    from api.certificates.manager import router_server_san_domains

    soon = await cov_ready_ca.generate_server_certificate(
        common_name="gadnet.lan",
        san_domains=router_server_san_domains(),
        include_default_sans=False,
        validity_days=3,
    )
    Path(cert).write_text(soon["certificate"])
    Path(key).write_text(soon["private_key"])
    assert hc.reissue_reason(cert, key).startswith("expires")

    monkeypatch.setattr(
        cov_ready_ca,
        "generate_server_certificate",
        AsyncMock(return_value={"success": False, "errors": ["x"]}),
    )
    assert await hc.ensure_household_server_certificate() == "failed"


@pytest.mark.parametrize("ack", [None, False, 1])
async def test_ip_cleanup_reports_only_confirmed_deletions(rdb, monkeypatch, ack):
    key = "ip_cert_binding:192.168.1.216"
    rdb.store[key] = {"certificate_serial": "S1"}
    monkeypatch.setattr(rdb, "delete", AsyncMock(return_value=ack))
    monkeypatch.setattr(rdb, "delete_matching_durable", AsyncMock(return_value=ack))
    assert await rc._purge_ip_bindings("S1", set()) == []
    assert key in rdb.store


async def test_ip_cleanup_preserves_index_reassigned_after_lookup(rdb, monkeypatch):
    key = "ip_cert_binding:192.168.1.216"
    old = {"certificate_serial": "S1", "device_uuid": "old"}
    foreign = {"certificate_serial": "OTHER", "device_uuid": "new"}
    rdb.store[key] = old
    get = rdb.get

    async def replace_after_read(candidate, *args, **kwargs):
        value = await get(candidate, *args, **kwargs)
        if candidate == key:
            await rdb.set(key, foreign)
        return value

    monkeypatch.setattr(rdb, "get", replace_after_read)
    assert await rc._purge_ip_bindings("S1", set()) == []
    assert rdb.store[key] == foreign


@pytest.mark.parametrize("invalid", [{}, "corrupt", False])
async def test_ip_cleanup_preserves_indexes_when_primary_cannot_be_validated(
    rdb, monkeypatch, invalid
):
    key = "ip_cert_binding:192.168.1.216"
    rdb.store["cert_ip_binding:S1"] = invalid
    rdb.store[key] = {"certificate_serial": "S1"}
    out = await rc.purge_stale_certificate_artifacts(
        "S1", current_ip=None, current_mac=None
    )
    assert out["ip_bindings"] == []
    assert key in rdb.store


async def test_ip_cleanup_keeps_snapshot_and_purge_serialized_with_ip_move(
    rdb, monkeypatch, tmp_path
):
    import asyncio

    from api.auth import security_lock as lock_module
    from api.certificates.network.ip_binding import CertificateIPBindingManager

    monkeypatch.setattr(lock_module, "_lock_directory", lambda: tmp_path)
    mgr = CertificateIPBindingManager()
    await mgr.bind("S1", "192.168.1.216", create_firewall_rule=False)
    captured, release = asyncio.Event(), asyncio.Event()
    keep_ips = rc._keep_ips

    async def capture_keep(*args, **kwargs):
        keep = await keep_ips(*args, **kwargs)
        captured.set()
        await release.wait()
        return keep

    monkeypatch.setattr(rc, "_keep_ips", capture_keep)
    cleanup = asyncio.create_task(
        rc.purge_stale_certificate_artifacts("S1", current_ip=None, current_mac=None)
    )
    moving = None
    try:
        await asyncio.wait_for(captured.wait(), 2)
        moving = asyncio.create_task(mgr.update_ip("S1", "192.168.1.217"))
        await asyncio.sleep(0)
        move_waited = not moving.done()
    finally:
        release.set()
        await cleanup
        if moving is not None:
            assert await moving is True
    assert move_waited
    assert rdb.store["ip_cert_binding:192.168.1.217"]["certificate_serial"] == "S1"


async def test_ip_cleanup_partial_failure_retries_only_remaining_owned_entries(
    rdb, monkeypatch
):
    first = "ip_cert_binding:192.168.1.216"
    second = "ip_cert_binding:192.168.1.217"
    for key in (first, second):
        rdb.store[key] = {"certificate_serial": "S1"}
    delete = rdb.delete_matching_durable

    async def fail_second(key, expected):
        if key == second:
            return False
        return await delete(key, expected)

    monkeypatch.setattr(rdb, "delete_matching_durable", fail_second)
    assert await rc._purge_ip_bindings("S1", set()) == ["192.168.1.216"]
    assert first not in rdb.store and second in rdb.store
    monkeypatch.setattr(rdb, "delete_matching_durable", delete)
    assert await rc._purge_ip_bindings("S1", set()) == ["192.168.1.217"]
    assert await rc._purge_ip_bindings("S1", set()) == []


@pytest.mark.parametrize("reservation", [None, {"ip_address": "192.168.1.9"}])
@pytest.mark.parametrize("ack", [None, False, 1])
async def test_reserved_ip_cleanup_requires_confirmed_record_or_absence(
    rdb, monkeypatch, reservation, ack
):
    from api.certificates.network.ip_binding import CertificateIPBindingManager

    await CertificateIPBindingManager().bind(
        "S1", "192.168.1.216", create_firewall_rule=False
    )
    if reservation is not None:
        rdb.store["admin_static_ip:S1"] = reservation
    stale = "ip_cert_binding:192.168.1.217"
    rdb.store[stale] = {"certificate_serial": "S1"}
    confirm = rdb.confirm_durable_value

    async def unknown_reservation(key, expected):
        if key == "admin_static_ip:S1":
            return ack
        return await confirm(key, expected)

    monkeypatch.setattr(rdb, "confirm_durable_value", unknown_reservation)
    out = await rc.purge_stale_certificate_artifacts(
        "S1", current_ip=None, current_mac=None
    )
    assert out["ip_bindings"] == []
    assert stale in rdb.store


@pytest.mark.parametrize(
    "reservation",
    [
        {},
        False,
        {"ip_address": None},
        {"ip_address": "not-an-ip"},
        {"ip_address": 123},
        {"ip_address": "192.168.1.9", "certificate_serial": "OTHER"},
    ],
)
async def test_reserved_ip_cleanup_rejects_unusable_or_mismatched_record(
    rdb, reservation
):
    from api.certificates.network.ip_binding import CertificateIPBindingManager

    await CertificateIPBindingManager().bind(
        "S1", "192.168.1.216", create_firewall_rule=False
    )
    rdb.store["admin_static_ip:S1"] = reservation
    stale = "ip_cert_binding:192.168.1.217"
    rdb.store[stale] = {"certificate_serial": "S1"}
    out = await rc.purge_stale_certificate_artifacts(
        "S1", current_ip=None, current_mac=None
    )
    assert out["ip_bindings"] == []
    assert stale in rdb.store


@pytest.mark.parametrize(
    "reservation", [None, {"ip_address": "192.168.1.9", "legacy_metadata": "retained"}]
)
async def test_reserved_ip_cleanup_retries_after_confirmation_recovers(
    rdb, monkeypatch, reservation
):
    from api.certificates.network.ip_binding import CertificateIPBindingManager

    await CertificateIPBindingManager().bind(
        "S1", "192.168.1.216", create_firewall_rule=False
    )
    if reservation is not None:
        rdb.store["admin_static_ip:S1"] = reservation
    reserved_reverse = "ip_cert_binding:192.168.1.9"
    stale = "ip_cert_binding:192.168.1.217"
    for key in (reserved_reverse, stale):
        rdb.store[key] = {"certificate_serial": "S1"}
    confirm = rdb.confirm_durable_value

    async def unavailable(key, expected):
        return False if key == "admin_static_ip:S1" else await confirm(key, expected)

    monkeypatch.setattr(rdb, "confirm_durable_value", unavailable)
    out = await rc.purge_stale_certificate_artifacts(
        "S1", current_ip=None, current_mac=None
    )
    assert out["ip_bindings"] == [] and stale in rdb.store
    monkeypatch.setattr(rdb, "confirm_durable_value", confirm)
    out = await rc.purge_stale_certificate_artifacts(
        "S1", current_ip=None, current_mac=None
    )
    assert "192.168.1.217" in out["ip_bindings"]
    assert (reserved_reverse in rdb.store) is (reservation is not None)
    assert rdb.store["ip_cert_binding:192.168.1.216"]["certificate_serial"] == "S1"
    if reservation is not None:
        assert rdb.store["admin_static_ip:S1"] == reservation
