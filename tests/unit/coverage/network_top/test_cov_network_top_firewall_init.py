from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.network import firewall as fwmod
from api.network.firewall import (
    FirewallAction,
    FirewallChain,
    FirewallManager,
    FirewallRule,
    ZoneConfig,
)

MAC = "aa:bb:cc:dd:ee:01"


@pytest.fixture
def fm(monkeypatch):
    monkeypatch.setattr(FirewallManager, "enabled", property(lambda self: True))

    monkeypatch.setattr(fwmod.audit_logger, "log_security_event", AsyncMock())
    return FirewallManager()


@pytest.fixture
def no_mode_cache(monkeypatch, tmp_path):
    monkeypatch.setitem(fwmod._topology_verdict_cache, "mode", None)
    monkeypatch.setattr(fwmod, "TOPOLOGY_RUNTIME_FILE", str(tmp_path / "network_mode"))


def _rule(rule_id, **kw):
    base = {
        "rule_id": rule_id,
        "chain": FirewallChain.FORWARD,
        "action": FirewallAction.DROP,
        "source_mac": MAC,
        "created_at": datetime.now(UTC),
        "created_by": "t",
    }
    base.update(kw)
    return FirewallRule(**base).model_dump()


class TestNetworkMode:
    def test_explicit(self, monkeypatch):
        monkeypatch.setattr(fwmod, "_get_system_value", lambda *a, **k: " VLAN ")
        assert fwmod._explicit_network_mode() == "vlan"
        monkeypatch.setattr(fwmod, "_get_system_value", lambda *a, **k: "auto")
        assert fwmod._explicit_network_mode() is None

    def test_persisted_verdict(self, tmp_path, no_mode_cache, monkeypatch):
        f = tmp_path / "mode"
        assert fwmod.read_persisted_topology_verdict(str(f)) is None
        f.write_text("FLAT\n")
        assert fwmod.read_persisted_topology_verdict(str(f)) == "flat"
        f.write_text("weird")
        assert fwmod.read_persisted_topology_verdict(str(f)) is None
        monkeypatch.setitem(fwmod._topology_verdict_cache, "mode", "vlan")
        assert fwmod.read_persisted_topology_verdict(str(f)) == "vlan"

    def test_probe(self, monkeypatch):
        fake_os = SimpleNamespace(
            path=SimpleNamespace(exists=lambda p: p.endswith("br-lan"))
        )
        monkeypatch.setattr(fwmod, "os", fake_os)
        assert fwmod._probe_network_mode_from_bridges() == "flat"

    async def test_resolve(self, fake_db, no_mode_cache, monkeypatch):
        monkeypatch.setattr(fwmod, "_explicit_network_mode", lambda: "flat")
        assert await fwmod.resolve_network_mode() == "flat"
        monkeypatch.setattr(fwmod, "_explicit_network_mode", lambda: None)
        fake_db.store[fwmod.TOPOLOGY_REDIS_KEY] = {"mode": "VLAN"}
        assert await fwmod.resolve_network_mode() == "vlan"
        assert fwmod._topology_verdict_cache["mode"] == "vlan"
        monkeypatch.setitem(fwmod._topology_verdict_cache, "mode", None)
        fake_db.fail.add("get")
        monkeypatch.setattr(fwmod, "read_persisted_topology_verdict", lambda: "flat")
        assert await fwmod.resolve_network_mode() == "flat"
        monkeypatch.setattr(fwmod, "read_persisted_topology_verdict", lambda: None)
        monkeypatch.setattr(fwmod, "_probe_network_mode_from_bridges", lambda: "vlan")
        assert await fwmod.resolve_network_mode() == "vlan"

    def test_is_flat_mode(self, fm, monkeypatch):
        monkeypatch.setattr(fwmod, "_explicit_network_mode", lambda: "vlan")
        assert fm._is_flat_mode() is False
        monkeypatch.setattr(fwmod, "_explicit_network_mode", lambda: None)
        monkeypatch.setattr(fwmod, "read_persisted_topology_verdict", lambda: "flat")
        assert fm._is_flat_mode() is True
        monkeypatch.setattr(fwmod, "read_persisted_topology_verdict", lambda: None)
        monkeypatch.setattr(fwmod, "_probe_network_mode_from_bridges", lambda: "vlan")
        assert fm._is_flat_mode() is False


class TestUnzonedHelpers:
    def test_exempt_rule(self):
        rule = fwmod.unzoned_source_exempt_rule("192.168.1.50", MAC)
        assert rule[:2] == ["-s", "192.168.1.50"] and rule[-1] == "RETURN"
        assert fwmod.unzoned_source_exempt_rule("192.168.1.50", "") is None
        assert fwmod.unzoned_source_exempt_rule("nope", MAC) is None

    def test_compute_ranges(self):
        gaps = fwmod.compute_unzoned_ranges(
            "192.168.1.0/24",
            "192.168.1.1",
            [
                ("192.168.1.100", "192.168.1.150"),
                ("192.168.1.20", "192.168.1.2"),
                ("x", "y"),
            ],
            ("192.168.1.200", "192.168.1.254"),
        )
        assert gaps == [
            ("192.168.1.21", "192.168.1.99"),
            ("192.168.1.151", "192.168.1.199"),
        ]
        assert fwmod.compute_unzoned_ranges("bad", "1.1.1.1", [], None) == []
        assert fwmod.compute_unzoned_ranges("10.0.0.0/31", "10.0.0.1", [], None) == []
        assert fwmod.compute_unzoned_ranges(
            "10.0.0.0/29", "10.0.0.1", [("10.0.0.1", "10.0.0.3")], None
        ) == [("10.0.0.4", "10.0.0.6")]


class TestProperties:
    def test_real_config_properties(self, monkeypatch):
        mgr = FirewallManager()
        assert isinstance(mgr.enabled, bool)
        monkeypatch.setattr(fwmod, "get_config", MagicMock(side_effect=RuntimeError()))
        assert mgr.enabled is False

    def test_init_without_config(self, monkeypatch):
        monkeypatch.setattr(fwmod, "get_config", MagicMock(side_effect=RuntimeError()))
        mgr = FirewallManager()
        assert mgr.enabled is False

    async def test_rule_lock_reuse(self, fm):
        lock = await fm._get_rule_lock("a")
        assert await fm._get_rule_lock("a") is lock


class TestZoneInit:
    def test_from_zone_manager(self, fm, monkeypatch):
        from api.network.zones.manager import zone_manager

        zone = SimpleNamespace(
            to_firewall_zone_config=lambda flat_mode, router_subnet: {
                "zone_name": "trusted",
                "interface": "br-lan" if flat_mode else "br-trusted",
                "subnet": router_subnet or "192.168.20.0/24",
                "default_action": "ACCEPT",
            }
        )
        monkeypatch.setattr(zone_manager, "zones", {"trusted": zone})
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: True)
        zones = fm._init_zones()
        assert zones["trusted"].interface == "br-lan"
        assert zones["trusted"].default_action == FirewallAction.ACCEPT
        fm.refresh_zones()
        assert fm._zones is None
        assert set(fm.zones) == {"trusted"}

    def test_bootstrap_fallback(self, fm, monkeypatch):
        from api.network.zones.manager import zone_manager

        monkeypatch.setattr(zone_manager, "zones", {})
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: False)
        zones = fm._init_zones()
        assert set(zones) == {"trusted", "guest", "iot", "isolation", "admin"}
        assert zones["guest"].interface.startswith("br-")
        assert zones["admin"].flat_mode_ip_start is None
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: True)
        flat = fm._init_zones()
        assert all(z.interface == "br-lan" for z in flat.values())
        monkeypatch.setattr(fwmod, "get_config", MagicMock(side_effect=RuntimeError()))
        assert fm._init_zones() == {}

    def test_symmetry(self, fm):
        fm.zones = {
            "a": ZoneConfig(
                zone_name="a",
                interface="br-a",
                subnet="10.0.0.0/24",
                inter_zone_access={"b": True},
            ),
            "b": ZoneConfig(zone_name="b", interface="br-b", subnet="10.0.1.0/24"),
        }
        with pytest.raises(RuntimeError, match="'b'"):
            fm.assert_inter_zone_symmetry()
        fm.zones["b"].inter_zone_access = {"a": False}
        fm.assert_inter_zone_symmetry()


class TestReplay:
    async def test_netmap_replay(self, fm, fake_db, monkeypatch):
        fake_db.store["firewall_rule:netmap_a"] = _rule("netmap_a")
        fake_db.store["firewall_rule:netmap_b"] = _rule(
            "netmap_b", action=FirewallAction.ACCEPT
        )
        fake_db.store["firewall_rule:netmap_c"] = _rule(
            "netmap_c", action=FirewallAction.ACCEPT, dest_ip="192.168.1.9"
        )
        fake_db.store["firewall_rule:netmap_d"] = "garbage"
        fake_db.store["firewall_rule:netmap_e"] = {"rule_id": "broken"}
        fake_db.store["firewall_rule:netmap_f"] = _rule("netmap_f")
        apply = AsyncMock(side_effect=lambda r: r.rule_id != "netmap_f")
        monkeypatch.setattr(fm, "_apply_rule", apply)
        assert await fm._replay_netmap_rules() == 2
        details = fwmod.audit_logger.log_security_event.await_args.kwargs["details"]
        assert details == {"scanned": 6, "replayed": 2}
        fwmod.audit_logger.log_security_event.reset_mock()
        assert await fm._replay_netmap_rules(quiet=True) == 2
        fwmod.audit_logger.log_security_event.assert_not_awaited()
        monkeypatch.setattr(fake_db, "scan", AsyncMock(side_effect=RuntimeError()))
        assert await fm._replay_netmap_rules() == 0

    async def test_persisted_replay(self, fm, fake_db, monkeypatch):
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: True)
        fake_db.store["firewall_rule:netmap_x"] = _rule("netmap_x")
        fake_db.store["firewall_rule:cert_admin_AB_1"] = _rule(
            "cert_admin_AB_1",
            chain=FirewallChain.INPUT,
            action=FirewallAction.ACCEPT,
            source_mac=None,
            source_ip="192.168.1.5",
        )
        fake_db.store["firewall_rule:device_flat"] = _rule(
            "device_flat", action=FirewallAction.ACCEPT, interface_out="br-lan"
        )
        fake_db.store["firewall_rule:junk"] = 5
        fake_db.store["firewall_rule:bad"] = {"x": 1}
        apply = AsyncMock(return_value=True)
        monkeypatch.setattr(fm, "_apply_rule", apply)
        remove = AsyncMock(side_effect=RuntimeError("absent"))
        monkeypatch.setattr(fm, "_remove_rule", remove)
        assert await fm._replay_persisted_rules() == 1
        assert "firewall_rule:device_flat" not in fake_db.store
        assert fake_db.store["firewall_ref:cert_admin_input_AB"] == ["cert_admin_AB_1"]
        monkeypatch.setattr(fake_db, "scan", AsyncMock(side_effect=RuntimeError()))
        assert await fm._replay_persisted_rules() == 0


class TestInitialize:

    async def test_disabled_and_nft(self, fm, monkeypatch):
        nft_init = AsyncMock()
        monkeypatch.setattr(fm, "_nft_initialize_firewall", nft_init)

        await fm.initialize_firewall()
        nft_init.assert_awaited_once()
        monkeypatch.setattr(FirewallManager, "enabled", property(lambda s: False))
        await fm.initialize_firewall()
        assert nft_init.await_count == 1
