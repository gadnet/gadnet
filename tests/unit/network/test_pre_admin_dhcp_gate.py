#!/usr/bin/env python3

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.zones.services.dhcp_service import DHCPService

_DEFAULTS = {
    "FLAT_ISOLATION_IP_START": "192.168.1.151",
    "FLAT_ISOLATION_IP_END": "192.168.1.250",
    "FLAT_TRUSTED_IP_START": "192.168.1.11",
    "FLAT_TRUSTED_IP_END": "192.168.1.50",
    "BRIDGE_LAN": "br-lan",
}


def _make_system_value(conf_path: str):
    def _fn(name: str, default: str = "") -> str:
        if name == "DNSMASQ_CONFIG":
            return conf_path
        return _DEFAULTS.get(name, default)

    return _fn


async def _fake_cp_exec(cmd, ignore_errors=False):
    if cmd[0] == "cp" and len(cmd) == 3:
        with open(cmd[1]) as src, open(cmd[2], "w") as dst:
            dst.write(src.read())
    return (0, "", "")


def _build_svc():
    svc = DHCPService()
    svc._calculate_flat_mode_aggregate_limit = AsyncMock(return_value=200)
    svc.reload_dnsmasq = AsyncMock(return_value=True)
    svc.restart_dnsmasq = AsyncMock(return_value=True)
    return svc


@pytest.fixture(autouse=True)
def local_config_writer(monkeypatch):
    async def write(path, data, **kwargs):
        from pathlib import Path

        Path(path).write_bytes(data if isinstance(data, bytes) else data.encode())

    monkeypatch.setattr(
        "api.network.zones.services.dhcp_service.priv_write_async", write
    )


@pytest.fixture
def fake_conf(tmp_path):
    path = tmp_path / "dnsmasq.conf"
    path.write_text(
        "dhcp-range=192.168.1.151,192.168.1.250,255.255.255.0,10m\n"
        "dhcp-lease-max=200\n"
        "dhcp-authoritative\n"
        "dhcp-hostsdir=/etc/dhcp/hosts\n"
    )
    return path


@pytest.mark.asyncio
async def test_pre_admin_writes_trusted_pool(fake_conf):
    svc = _build_svc()
    with patch(
        "api.core.config._get_system_value",
        side_effect=_make_system_value(str(fake_conf)),
    ), patch(
        "api.network.zones.services.dhcp_service._execute_validated_command",
        side_effect=_fake_cp_exec,
    ):
        ok = await svc.update_base_dnsmasq_for_flat_mode(admin_configured=False)
    assert ok is True
    content = fake_conf.read_text()
    assert "dhcp-range=192.168.1.11,192.168.1.50,255.255.255.0,2m" in content
    assert "tag:zone_trusted" not in content
    assert "tag:zone_isolation" not in content


@pytest.mark.asyncio
async def test_lease_times_read_from_system_conf(fake_conf):
    overrides = dict(_DEFAULTS)
    overrides["DHCP_LEASE_TIME"] = "6h"
    overrides["DHCP_LEASE_TIME_PREADMIN"] = "90s"

    def _sv(name: str, default: str = "") -> str:
        if name == "DNSMASQ_CONFIG":
            return str(fake_conf)
        return overrides.get(name, default)

    svc = _build_svc()
    with patch("api.core.config._get_system_value", side_effect=_sv), patch(
        "api.network.zones.services.dhcp_service._execute_validated_command",
        side_effect=_fake_cp_exec,
    ):
        ok = await svc.update_base_dnsmasq_for_flat_mode(admin_configured=True)
    assert ok is True
    assert "255.255.255.0,6h" in fake_conf.read_text()

    fake_conf.write_text(
        "dhcp-range=192.168.1.151,192.168.1.250,255.255.255.0,6h\n"
        "dhcp-lease-max=200\ndhcp-authoritative\ndhcp-hostsdir=/etc/dhcp/hosts\n"
    )
    with patch("api.core.config._get_system_value", side_effect=_sv), patch(
        "api.network.zones.services.dhcp_service._execute_validated_command",
        side_effect=_fake_cp_exec,
    ):
        ok = await svc.update_base_dnsmasq_for_flat_mode(admin_configured=False)
    assert ok is True
    assert "255.255.255.0,90s" in fake_conf.read_text()


@pytest.mark.asyncio
async def test_post_admin_writes_isolation_pool(fake_conf):
    fake_conf.write_text(
        "dhcp-range=192.168.1.11,192.168.1.50,255.255.255.0,2m\n"
        "dhcp-lease-max=200\n"
        "dhcp-authoritative\n"
        "dhcp-hostsdir=/etc/dhcp/hosts\n"
    )
    svc = _build_svc()
    with patch(
        "api.core.config._get_system_value",
        side_effect=_make_system_value(str(fake_conf)),
    ), patch(
        "api.network.zones.services.dhcp_service._execute_validated_command",
        side_effect=_fake_cp_exec,
    ):
        ok = await svc.update_base_dnsmasq_for_flat_mode(admin_configured=True)
    assert ok is True
    content = fake_conf.read_text()
    assert (
        "dhcp-range=tag:zone_isolation,192.168.1.151,192.168.1.250,255.255.255.0,12h"
        in content
    )
    assert "tag:zone_trusted" not in content


@pytest.mark.asyncio
async def test_pre_admin_heals_bad_zone_trusted_tag(fake_conf):
    fake_conf.write_text(
        "dhcp-range=tag:zone_trusted,192.168.1.11,192.168.1.50,255.255.255.0,2m\n"
        "dhcp-lease-max=200\n"
        "dhcp-authoritative\n"
        "dhcp-hostsdir=/etc/dhcp/hosts\n"
    )
    svc = _build_svc()
    with patch(
        "api.core.config._get_system_value",
        side_effect=_make_system_value(str(fake_conf)),
    ), patch(
        "api.network.zones.services.dhcp_service._execute_validated_command",
        side_effect=_fake_cp_exec,
    ):
        ok = await svc.update_base_dnsmasq_for_flat_mode(admin_configured=False)
    assert ok is True
    content = fake_conf.read_text()
    assert "tag:zone_trusted" not in content
    assert "dhcp-range=192.168.1.11,192.168.1.50,255.255.255.0,2m" in content


@pytest.mark.asyncio
async def test_admin_lookup_failure_fails_closed(fake_conf):
    svc = _build_svc()
    mock_mgr = MagicMock()
    mock_mgr.is_admin_configured = AsyncMock(side_effect=RuntimeError("redis down"))
    with patch(
        "api.core.config._get_system_value",
        side_effect=_make_system_value(str(fake_conf)),
    ), patch(
        "api.network.zones.services.dhcp_service._execute_validated_command",
        side_effect=_fake_cp_exec,
    ), patch(
        "api.network.wireless.setup_ap.setup_ap_manager", mock_mgr
    ):
        ok = await svc.update_base_dnsmasq_for_flat_mode()
    assert ok is True
    assert "tag:zone_isolation" in fake_conf.read_text()


@pytest.mark.asyncio
async def test_pinning_fallback_uses_trusted_pre_admin():
    from api.network.infrastructure import dhcp_events as dhcp_events_mod
    from api.network.infrastructure.dhcp_events import DHCPEventHandler

    handler = DHCPEventHandler()
    handler._find_zone_for_mac = AsyncMock(return_value=None)

    mock_db = MagicMock()

    async def fake_db_get(key):
        if key == "system:network_topology":
            return {"mode": "flat"}
        return None

    mock_db.get = AsyncMock(side_effect=fake_db_get)

    mock_mgr = MagicMock()
    mock_mgr.pre_admin_access_confirmed = AsyncMock(return_value=True)

    firewall_svc = MagicMock()
    firewall_svc.reconcile_mac_ip_pinning = AsyncMock(return_value=(True, "ok"))
    zone_mgr = MagicMock()
    zone_mgr._firewall_svc = firewall_svc

    with patch.object(dhcp_events_mod, "db", mock_db), patch(
        "api.network.wireless.setup_ap.setup_ap_manager", mock_mgr
    ), patch(
        "api.core.admin_state.pre_admin_access_confirmed",
        mock_mgr.pre_admin_access_confirmed,
    ), patch(
        "api.network.zones.manager.zone_manager", zone_mgr
    ):
        await handler._apply_mac_ip_pinning("aa:bb:cc:dd:ee:ff", "192.168.1.26")

    firewall_svc.reconcile_mac_ip_pinning.assert_awaited_once()
    call_args = firewall_svc.reconcile_mac_ip_pinning.await_args
    assert call_args.kwargs["dhcp_lease"][2] == "trusted"


@pytest.mark.asyncio
async def test_pinning_pre_admin_overrides_stale_isolation_device_info():
    from api.network.infrastructure import dhcp_events as dhcp_events_mod
    from api.network.infrastructure.dhcp_events import DHCPEventHandler

    handler = DHCPEventHandler()
    handler._find_zone_for_mac = AsyncMock(return_value=None)

    mock_db = MagicMock()

    async def fake_db_get(key):
        if key == "system:network_topology":
            return {"mode": "flat"}
        if key.startswith("device_info:"):
            return {"zone": "isolation", "ip_address": "192.168.1.45"}
        return None

    mock_db.get = AsyncMock(side_effect=fake_db_get)

    mock_mgr = MagicMock()
    mock_mgr.pre_admin_access_confirmed = AsyncMock(return_value=True)

    firewall_svc = MagicMock()
    firewall_svc.reconcile_mac_ip_pinning = AsyncMock(return_value=(True, "ok"))
    zone_mgr = MagicMock()
    zone_mgr._firewall_svc = firewall_svc

    with patch.object(dhcp_events_mod, "db", mock_db), patch(
        "api.network.wireless.setup_ap.setup_ap_manager", mock_mgr
    ), patch(
        "api.core.admin_state.pre_admin_access_confirmed",
        mock_mgr.pre_admin_access_confirmed,
    ), patch(
        "api.network.zones.manager.zone_manager", zone_mgr
    ):
        await handler._apply_mac_ip_pinning("aa:bb:cc:dd:ee:ff", "192.168.1.45")

    call_args = firewall_svc.reconcile_mac_ip_pinning.await_args
    assert call_args.kwargs["dhcp_lease"][2] == "trusted"


def _make_isolation_zone():
    from datetime import UTC, datetime

    from api.network.zones.models import NetworkZone, ZoneStatus, ZoneType

    now = datetime.now(UTC)
    return NetworkZone(
        zone_id="isolation",
        zone_name="Isolation/Quarantine",
        zone_type=ZoneType.ISOLATED,
        vlan_id=99,
        subnet="192.168.1.0/24",
        interface_name="br-lan",
        bridge_name="br-lan",
        dhcp_range_start="192.168.1.151",
        dhcp_range_end="192.168.1.250",
        internet_access=False,
        flat_mode_ip_start="192.168.1.151",
        flat_mode_ip_end="192.168.1.250",
        status=ZoneStatus.ACTIVE,
        created_at=now,
        last_modified=now,
    )


def test_pre_admin_isolation_conf_has_no_tag_if():
    svc = DHCPService()
    config = svc._generate_flat_dhcp_config(
        _make_isolation_zone(), admin_configured=False
    )
    assert "tag-if=set:zone_isolation" not in config
    assert "114,http" not in config
    assert "option:114" not in config
    assert "deferred until an admin user exists" in config


@patch.object(DHCPService, "_captive_api_trusted", return_value=True)
def test_post_admin_isolation_conf_has_tag_if(_trusted):
    svc = DHCPService()
    config = svc._generate_flat_dhcp_config(
        _make_isolation_zone(), admin_configured=True
    )
    assert (
        "tag-if=set:zone_isolation,tag:!zone_admin,tag:!zone_trusted,"
        "tag:!zone_guest,tag:!zone_iot" in config
    )
    captive_url = DHCPService._captive_portal_url()
    assert captive_url.startswith("https://admin."), captive_url
    assert captive_url.endswith("/.well-known/captive-portal"), captive_url
    assert f"dhcp-option-force=tag:zone_isolation,114,{captive_url}" in config
    assert "114,http://" not in config


@pytest.mark.asyncio
async def test_pinning_fallback_uses_isolation_post_admin():
    from api.core import admin_state
    from api.network.infrastructure import dhcp_events as dhcp_events_mod
    from api.network.infrastructure.dhcp_events import DHCPEventHandler

    handler = DHCPEventHandler()
    handler._find_zone_for_mac = AsyncMock(return_value=None)

    mock_db = MagicMock()

    async def fake_db_get(key):
        if key == "system:network_topology":
            return {"mode": "flat"}
        if key == admin_state.ADMIN_CONFIGURED_KEY:
            return {"configured": True}
        return None

    mock_db.get = AsyncMock(side_effect=fake_db_get)

    firewall_svc = MagicMock()
    firewall_svc.reconcile_mac_ip_pinning = AsyncMock(return_value=(True, "ok"))
    zone_mgr = MagicMock()
    zone_mgr._firewall_svc = firewall_svc

    with patch.object(dhcp_events_mod, "db", mock_db), patch.object(
        admin_state, "_setup_complete_marker_present", return_value=False
    ), patch("api.network.zones.manager.zone_manager", zone_mgr):
        await handler._apply_mac_ip_pinning("aa:bb:cc:dd:ee:ff", "192.168.1.201")

    assert any(
        c.args == (admin_state.ADMIN_CONFIGURED_KEY,)
        for c in mock_db.get.await_args_list
    ), mock_db.get.await_args_list
    call_args = firewall_svc.reconcile_mac_ip_pinning.await_args
    assert call_args.kwargs["dhcp_lease"][2] == "isolation"
