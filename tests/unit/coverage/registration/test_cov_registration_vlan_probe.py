from __future__ import annotations

import ssl
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_registration_helpers import FakeDb, install_db
from starlette.testclient import TestClient

from api.network.captive_portal.server_manager import (
    HTTPServerManager,
    HTTPServerStatus,
)
from api.registration.certificate import tls_probe
from api.registration.certificate._helpers import vlan_transition as vt

@pytest.fixture
def zones(monkeypatch):
    from api.network.zones.manager import zone_manager

    table: dict = {}
    monkeypatch.setattr(zone_manager, "zones", table)
    return table


def test_zone_field_reads_models_and_mappings():
    assert vt._zone_field(SimpleNamespace(a="1.1.1.1"), "a") == "1.1.1.1"
    assert vt._zone_field({"a": "2.2.2.2"}, "a") == "2.2.2.2"
    assert vt._zone_field({"a": ""}, "a") is None


def test_admin_range_bounds_variants(zones):
    assert vt._admin_range_bounds() is None
    zones["admin"] = SimpleNamespace(
        flat_mode_ip_start="192.168.1.2", flat_mode_ip_end="192.168.1.10"
    )
    assert vt._get_admin_ip_range() == "192.168.1.2-192.168.1.10"
    assert vt._client_ip_in_admin_range("192.168.1.5") is True
    assert vt._client_ip_in_admin_range("192.168.1.50") is False

    zones["admin"] = {"dhcp_range_start": "10.0.5.2", "dhcp_range_end": "10.0.5.9"}
    assert vt._admin_range_bounds() == ("10.0.5.2", "10.0.5.9")
    zones["admin"] = {"dhcp_range_start": "10.0.5.2"}
    assert vt._admin_range_bounds() is None
    assert vt._client_ip_in_admin_range("10.0.5.3") is False


def test_admin_range_bounds_swallows_errors(monkeypatch):
    from api.network.zones.manager import zone_manager

    class _Boom:
        def get(self, _name):
            raise RuntimeError("zones not loaded")

    monkeypatch.setattr(zone_manager, "zones", _Boom())
    assert vt._admin_range_bounds() is None


@pytest.mark.asyncio
async def test_lookup_reserved_static_ip(monkeypatch):
    from api.certificates.network import cert_ip_binding_manager

    monkeypatch.setattr(
        cert_ip_binding_manager,
        "get_reserved_static_ip",
        AsyncMock(return_value="192.168.1.8"),
    )
    assert await vt._lookup_reserved_static_ip("77", "T") == "192.168.1.8"
    cert_ip_binding_manager.get_reserved_static_ip.side_effect = RuntimeError("x")
    assert await vt._lookup_reserved_static_ip("77", "T") is None


@pytest.mark.asyncio
async def test_build_admin_migration_descriptor(zones):
    descriptor = await vt.build_admin_migration_descriptor("T")
    assert descriptor["admin_migration_pending"] is True
    assert descriptor["admin_hostname"].startswith("admin.")
    assert "admin_ip_range" not in descriptor
    zones["admin"] = {
        "flat_mode_ip_start": "192.168.1.2",
        "flat_mode_ip_end": "192.168.1.9",
    }
    descriptor = await vt.build_admin_migration_descriptor("T")
    assert descriptor["admin_ip_range"] == "192.168.1.2-192.168.1.9"


@pytest.fixture
def dhcp(monkeypatch, zones):
    from api.infrastructure.system.command_executor import CommandExecutor
    from api.network.zones.services.dhcp_service import DHCPService

    fake = install_db(monkeypatch, FakeDb())
    execute = AsyncMock(return_value=(True, "", ""))
    monkeypatch.setattr(CommandExecutor, "execute_validated_command", execute)
    nudge = AsyncMock(return_value="nudged")
    monkeypatch.setattr(DHCPService, "nudge_client_redhcp", nudge)
    import importlib

    za_mod = importlib.import_module("api.auth.services.zone_assigner")
    mac_lookup = AsyncMock(return_value=None)
    monkeypatch.setattr(za_mod.zone_assigner, "_get_mac_from_ip", mac_lookup)
    return SimpleNamespace(
        db=fake, execute=execute, nudge=nudge, mac_lookup=mac_lookup, zones=zones
    )


def _argv(execute):
    return [c.kwargs["cmd"] for c in execute.await_args_list]


@pytest.mark.asyncio
async def test_side_effects_noop_cases(dhcp):
    await vt.execute_vlan_transition_side_effects("1.1.1.1", None, "T")
    await vt.execute_vlan_transition_side_effects("1.1.1.1", "1.1.1.1", "T")
    dhcp.zones["admin"] = {
        "flat_mode_ip_start": "1.1.1.1",
        "flat_mode_ip_end": "1.1.1.9",
    }
    await vt.execute_vlan_transition_side_effects("1.1.1.5", "1.1.1.2", "T")
    dhcp.execute.assert_not_awaited()


@pytest.mark.asyncio
async def test_side_effects_with_lease_releases_and_nudges(dhcp):
    dhcp.db.store["dhcp_lease:aa:bb:cc:dd:ee:ff"] = {"ip_address": "192.168.1.77"}
    dhcp.db.store["dhcp_lease:11:22:33:44:55:66"] = {"ip_address": "192.168.1.99"}
    await vt.execute_vlan_transition_side_effects("192.168.1.77", "192.168.1.8", "T")
    assert _argv(dhcp.execute) == [
        ["killall", "-HUP", "dnsmasq"],
        ["dhcp_release", "br-lan", "192.168.1.77", "aa:bb:cc:dd:ee:ff"],
    ]
    dhcp.nudge.assert_awaited_once_with("aa:bb:cc:dd:ee:ff", "192.168.1.77")


@pytest.mark.asyncio
async def test_side_effects_resolve_mac_without_lease(dhcp):
    dhcp.mac_lookup.return_value = "de:ad:be:ef:00:01"
    dhcp.nudge.side_effect = RuntimeError("no arp")
    await vt.execute_vlan_transition_side_effects("192.168.1.77", "192.168.1.8", "T")
    assert _argv(dhcp.execute) == [["killall", "-HUP", "dnsmasq"]]
    dhcp.nudge.assert_awaited_once_with("de:ad:be:ef:00:01", "192.168.1.77")


@pytest.mark.asyncio
async def test_side_effects_without_any_mac(dhcp):
    dhcp.mac_lookup.side_effect = RuntimeError("neigh failed")
    await vt.execute_vlan_transition_side_effects("192.168.1.77", "192.168.1.8", "T")
    dhcp.nudge.assert_not_awaited()

    dhcp.execute.side_effect = RuntimeError("doas denied")
    await vt.execute_vlan_transition_side_effects("192.168.1.77", "192.168.1.8", "T")
    dhcp.nudge.assert_not_awaited()


@pytest.fixture
def transition(monkeypatch, dhcp):
    from api.network.infrastructure import vlan_transition as vt_infra

    initiate = AsyncMock()
    monkeypatch.setattr(
        vt_infra.vlan_transition_manager, "initiate_transition", initiate
    )
    monkeypatch.setattr(
        "api.core.config.is_setup_ap_ip", lambda ip: ip.startswith("10.")
    )
    reserved = AsyncMock(return_value=None)
    monkeypatch.setattr(vt, "_lookup_reserved_static_ip", reserved)
    side = AsyncMock()
    monkeypatch.setattr(vt, "execute_vlan_transition_side_effects", side)
    dhcp.initiate = initiate
    dhcp.reserved = reserved
    dhcp.side = side
    return dhcp


@pytest.mark.asyncio
async def test_handle_transition_on_setup_ap(transition):
    transition.initiate.return_value = SimpleNamespace(
        success=True,
        token_id="tok",
        target_zone="admin",
        target_ssid="GADNET",
        reserved_ip="192.168.5.8",
        instructions=["join"],
        expires_in_seconds=600,
    )
    data = await vt.handle_vlan_transition("10.0.0.5", "77", "chief", "T")
    assert data["required"] is True and data["token_id"] == "tok"
    assert data["reserved_ip"] == "192.168.5.8"
    assert transition.initiate.await_args.kwargs == {
        "certificate_serial": "77",
        "username": "chief",
        "current_ip": "10.0.0.5",
        "target_zone": "admin",
    }

    transition.initiate.return_value = SimpleNamespace(success=False)
    assert await vt.handle_vlan_transition("10.0.0.5", "77", "chief", "T") is None
    transition.initiate.side_effect = RuntimeError("x")
    assert await vt.handle_vlan_transition("10.0.0.5", "77", "chief", "T") is None


@pytest.mark.asyncio
async def test_handle_transition_on_main_network(transition):
    data = await vt.handle_vlan_transition("192.168.1.50", "77", "chief", "T")
    assert data["required"] is False and "reserved_ip" not in data
    transition.side.assert_not_awaited()

    transition.reserved.return_value = "192.168.1.8"
    data = await vt.handle_vlan_transition("192.168.1.50", "77", "chief", "T")
    assert data["reserved_ip"] == "192.168.1.8"
    assert data["dhcp_renewal_required"] is True
    transition.side.assert_awaited_once_with("192.168.1.50", "192.168.1.8", "T")

    data = await vt.handle_vlan_transition("192.168.1.8", "77", "chief", "T")
    assert "dhcp_renewal_required" not in data


def test_probe_app_attests_absent_certificate():
    client = TestClient(
        tls_probe.tls_probe_app, base_url="https://setup.gadnet.lan:8444"
    )
    response = client.get(
        tls_probe.PROBE_PATH,
        params={"token": "tok-1"},
        headers={"origin": "https://setup.gadnet.lan:8443"},
    )
    body = response.json()
    assert body["presented"] is False and body["cert_pem"] is None
    assert tls_probe.attestation_matches("tok-1", None, body["attestation"])
    assert (
        response.headers["access-control-allow-origin"]
        == "https://setup.gadnet.lan:8443"
    )
    assert response.headers["cache-control"] == "no-store"

    assert client.get(tls_probe.PROBE_PATH).status_code == 400
    too_long = client.get(tls_probe.PROBE_PATH, params={"token": "x" * 300})
    assert too_long.status_code == 400


def test_probe_preflight_cors_only_for_same_host():
    client = TestClient(
        tls_probe.tls_probe_app, base_url="https://setup.gadnet.lan:8444"
    )
    same = client.options(
        tls_probe.PROBE_PATH, headers={"origin": "https://SETUP.gadnet.lan"}
    )
    assert same.status_code == 204
    assert same.headers["access-control-allow-credentials"] == "true"
    foreign = client.options(
        tls_probe.PROBE_PATH, headers={"origin": "https://evil.example"}
    )
    assert "access-control-allow-origin" not in foreign.headers
    plain = client.options(
        tls_probe.PROBE_PATH, headers={"origin": "http://setup.gadnet.lan"}
    )
    assert "access-control-allow-origin" not in plain.headers
    none = client.options(tls_probe.PROBE_PATH)
    assert "access-control-allow-origin" not in none.headers


def test_attestation_matches_rejects_bad_input():
    assert tls_probe.attestation_matches("", None, "x") is False
    assert tls_probe.attestation_matches("t", None, None) is False  # type: ignore[arg-type]
    assert (
        tls_probe.attestation_matches("t", "pem", tls_probe.attest("t", "other"))
        is False
    )


def test_build_config_requests_optional_client_cert():
    manager = tls_probe.TLSProbeServerManager()
    config = manager._build_config()
    assert config.port == tls_probe.probe_port()
    assert config.ssl_cert_reqs == int(ssl.CERT_OPTIONAL)
    assert config.app is tls_probe.tls_probe_app


@pytest.mark.asyncio
async def test_probe_manager_start_checks_tls_files(monkeypatch):
    manager = tls_probe.TLSProbeServerManager()
    monkeypatch.setattr(manager, "_missing_tls_files", lambda: ["/x/key.pem"])
    assert await manager.start() is False

    base_start = AsyncMock(return_value=True)
    monkeypatch.setattr(HTTPServerManager, "start", base_start)
    monkeypatch.setattr(manager, "_missing_tls_files", list)
    assert await manager.start(host="127.0.0.1", port=9444) is True
    assert base_start.await_args.kwargs == {
        "host": "127.0.0.1",
        "port": 9444,
        "app": None,
    }


def test_missing_tls_files_writes_bundle_first(monkeypatch, tmp_path):
    from api.certificates import ca_bundle, certificate_manager

    bundle = tmp_path / "ca-bundle.pem"
    key = tmp_path / "server.key"
    key.write_text("key")
    monkeypatch.setattr(
        tls_probe,
        "get_config",
        lambda: SimpleNamespace(security=SimpleNamespace(CA_BUNDLE_PATH=bundle)),
    )
    monkeypatch.setattr(certificate_manager, "key_path", str(key))
    monkeypatch.setattr(certificate_manager, "cert_path", str(tmp_path / "server.pem"))
    calls: list = []
    monkeypatch.setattr(ca_bundle, "ensure_ca_bundle_sync", lambda: calls.append(1))
    missing = tls_probe.TLSProbeServerManager._missing_tls_files()
    assert calls == [1]
    assert missing == [str(tmp_path / "server.pem"), str(bundle)]

    bundle.write_text("ca")
    (tmp_path / "server.pem").write_text("cert")
    assert tls_probe.TLSProbeServerManager._missing_tls_files() == []
    assert calls == [1]


@pytest.mark.asyncio
async def test_start_tls_probe_for_setup(monkeypatch):
    import api.core.config as core_config
    from api.core import admin_state

    assert await tls_probe.start_tls_probe_for_setup() is False

    monkeypatch.setattr(core_config, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(core_config, "IS_WINDOWS", False)
    start = AsyncMock(return_value=True)
    monkeypatch.setattr(tls_probe.tls_probe_server_manager, "start", start)
    monkeypatch.setattr(
        admin_state, "is_admin_configured", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(
        tls_probe, "keystore_pending_record", AsyncMock(return_value=None)
    )
    assert await tls_probe.start_tls_probe_for_setup() is False
    start.assert_not_awaited()

    tls_probe.keystore_pending_record.return_value = {"serial": "1"}
    assert await tls_probe.start_tls_probe_for_setup() is True

    admin_state.is_admin_configured.side_effect = RuntimeError("redis")
    assert await tls_probe.start_tls_probe_for_setup() is False


@pytest.mark.asyncio
async def test_stop_tls_probe(monkeypatch):
    manager = tls_probe.tls_probe_server_manager
    assert await tls_probe.stop_tls_probe() is True
    monkeypatch.setattr(manager, "_status", HTTPServerStatus.RUNNING)
    stop = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "stop", stop)
    assert await tls_probe.stop_tls_probe() is True
    stop.assert_awaited_once()


@pytest.fixture
def records(monkeypatch):
    fake = install_db(monkeypatch, FakeDb())
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: False)
    return fake


@pytest.mark.asyncio
async def test_pending_marker_lifecycle(records):
    await tls_probe.mark_keystore_pending("55", "chief", "dev", "user")
    record = records.store[tls_probe.KEYSTORE_PENDING_KEY]
    assert record["serial"] == "55" and record["username"] == "chief"
    assert (await tls_probe.keystore_pending_for_user("chief"))["serial"] == "55"
    assert await tls_probe.keystore_pending_for_user("other") is None

    await tls_probe.clear_keystore_pending("99")
    assert tls_probe.KEYSTORE_PENDING_KEY in records.store
    await tls_probe.mark_keystore_verified("55", "1.1.1.1", "UA" * 200)
    assert tls_probe.KEYSTORE_PENDING_KEY not in records.store
    verdict = records.store[tls_probe.keystore_verified_key("55")]
    assert len(verdict["user_agent"]) == 200
    assert await tls_probe.is_keystore_verified("55") is True
    assert await tls_probe.keystore_pending_for_user("chief") is None


@pytest.mark.asyncio
async def test_pending_lookup_failures_fail_closed(records):
    records.fail_get.add(tls_probe.KEYSTORE_PENDING_KEY)
    record = await tls_probe.keystore_pending_record()
    assert record["lookup_failed"] is True
    assert (await tls_probe.keystore_pending_for_user("anyone"))[
        "lookup_failed"
    ] is True
    await tls_probe.clear_keystore_pending("1")
    records.fail_get.add(tls_probe.keystore_verified_key("1"))
    assert await tls_probe.is_keystore_verified("1") is False


@pytest.mark.asyncio
async def test_pending_marker_waived(monkeypatch):
    fake = install_db(monkeypatch, FakeDb())
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: True)
    await tls_probe.mark_keystore_pending("1", "u", "d", "x")
    assert fake.store == {}
    assert await tls_probe.keystore_pending_record() is None
