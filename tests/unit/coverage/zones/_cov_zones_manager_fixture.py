from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_zones_helpers import FakeDb

from api.network.zones import manager as manager_mod
from api.network.zones.models import NetworkTopology


def make_network_config(**overrides):
    values = {
        "TRUSTED_VLAN": 10,
        "IOT_VLAN": 30,
        "ISOLATED_VLAN": 99,
        "GUEST_VLAN": 20,
        "ADMIN_VLAN": 5,
        "ZONE_JUMP_RECONCILE_INTERVAL_MINUTES": 0,
        "IPV6_MODE": "ula-nat",
        "SETUP_LAN_DHCP_START": "192.168.1.11",
        "SETUP_LAN_DHCP_END": "192.168.1.199",
        "get_zone_ipv6_subnet": lambda zone_id: f"fd00:0:0:{len(zone_id)}::/64",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.fixture
def mgr(monkeypatch, tmp_path):
    fake_db = FakeDb()
    conf: dict[str, str] = {}
    net = make_network_config()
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
        manager_mod,
        "security_logger",
        MagicMock(log_admin_action=AsyncMock()),
    )
    monkeypatch.setattr(
        manager_mod,
        "_get_system_value",
        lambda key, default=None: conf.get(key, default),
    )
    monkeypatch.setattr(manager_mod, "get_config", lambda: SimpleNamespace(network=net))
    set_value = MagicMock()
    monkeypatch.setattr(manager_mod, "_set_system_value", set_value)

    m = manager_mod.ZoneManager()
    m.base_interface = "br-lan"
    m.vlan_base_interface = "eth1"
    m.router_ip = "192.168.1.1"
    m._persistence_svc = AsyncMock()
    m._persistence_svc.topology_recovery_pending.return_value = False
    m._dhcp_svc = AsyncMock()
    m._dhcp_svc.snapshot_base_dnsmasq.return_value = SimpleNamespace(prepared=None)
    m._dhcp_svc.update_base_dnsmasq_for_flat_mode.return_value = True
    m._dhcp_svc.prepare_base_dnsmasq_for_vlan_mode = AsyncMock()
    m._dhcp_svc.restart_dnsmasq.return_value = True
    m._qos_svc = AsyncMock()
    m._interface_svc = AsyncMock()
    m._firewall_svc = AsyncMock()
    m._firewall_svc.reconcile_mac_ip_pinning = AsyncMock(return_value=(True, "ok"))
    m._firewall_svc.reconcile_portscan_chain = AsyncMock(return_value=(True, "ok"))
    m._device_svc = AsyncMock()
    m._backup_svc = AsyncMock()
    m._invalidate_firewall_zone_cache = MagicMock()
    m._notify_zone_change = AsyncMock()
    m._initialized = True
    m._topology = NetworkTopology.VLAN_MANAGED
    m.fake_db = fake_db
    m.conf = conf
    m.net = net
    m.set_system_value = set_value
    return m


def fake_dns_filter(initialized: bool = True):
    return SimpleNamespace(
        _initialized=initialized,
        initialize_zone=AsyncMock(),
        cleanup_zone=AsyncMock(),
        sync_zones=AsyncMock(),
    )


def fake_switch(managed: bool = True):
    return SimpleNamespace(
        has_managed_switch=managed,
        _initialized=False,
        initialize=AsyncMock(),
        on_zone_created=AsyncMock(),
        on_zone_deleted=AsyncMock(),
        sync_zones_to_switch=AsyncMock(return_value={"trusted": True}),
        get_managed_switch=AsyncMock(return_value=None),
    )
