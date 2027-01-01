from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_network_ui_helpers import (  # noqa: F401
    fake_db,
    no_infra,
    put_device,
    rule,
    service,
    store_rule,
)

from api.certificates.network import ip_binding
from api.core.database_keys import DatabaseKeys
from api.network import gateway_detector as gd
from api.network.ui import network_map as nm

MAC_A = "aa:00:00:00:00:01"
MAC_B = "aa:00:00:00:00:02"
MAC_C = "aa:00:00:00:00:03"
GW_MAC = "10:22:33:44:55:66"
GN_MAC = "de:ad:be:ef:00:01"


def _gateway(monkeypatch, gw=None, gadnet_mac=GN_MAC):
    monkeypatch.setattr(
        gd,
        "gateway_detector",
        SimpleNamespace(get_cached_gateway=AsyncMock(return_value=gw)),
    )
    monkeypatch.setattr(gd, "get_gadnet_mac", AsyncMock(return_value=gadnet_mac))


def _bindings(monkeypatch, bindings):
    monkeypatch.setattr(
        ip_binding,
        "cert_ip_binding_manager",
        SimpleNamespace(get_all_bindings=AsyncMock(return_value=(bindings, 0))),
    )


def _by_mac(devices):
    return {d.mac_address.lower(): d for d in devices}


class TestTransform:
    def test_defaults_and_type_mapping(self):
        out = service()._transform_device_info_to_network_map(
            {"mac_address": MAC_A, "device_type": "Phone", "is_online": True}
        )
        assert out["device_type"] == "mobile"
        assert out["online"] is True
        assert out["zone"] == "isolation"
        assert out["position"] == {"x": 0, "y": 0}
        assert isinstance(out["tags"], list)
        assert out["name"]

    def test_locked_position_kept_and_unknown_type(self):
        out = service()._transform_device_info_to_network_map(
            {
                "mac_address": MAC_A,
                "zone": "trusted",
                "device_type": "spaceship",
                "position": {"x": 5, "y": 7},
                "position_locked": True,
            },
            custom={"name": "Kitchen tablet", "tags": ["family"]},
        )
        assert out["device_type"] == "unknown"
        assert out["position"] == {"x": 5, "y": 7}
        assert out["name"] == "Kitchen tablet"
        assert out["tags"] == ["family"]
        assert out["online"] is False

    def test_correlate_pending_ip_change_folds_twin(self):
        current = {"ip_address": "10.0.0.5", "target_ip": "10.0.1.5", "online": False}
        twin = {"ip_address": "10.0.1.5", "online": True}
        other = {"ip_address": "10.0.0.9"}
        folded = nm.NetworkMapService._correlate_pending_ip_change(
            [current, twin, other]
        )
        assert folded == {id(twin)}
        assert current["pending_ip_change"] is True
        assert current["online"] is True
        assert "pending_ip_change" not in other


class TestFilteredDevices:
    async def test_index_rebuilt_from_scan_and_filters(
        self, fake_db, no_infra
    ):  # noqa: F811
        put_device(fake_db, MAC_A, index=False, zone="trusted", is_online=True)
        put_device(fake_db, MAC_B, index=False, zone="guest", device_type="printer")
        devices = await service()._get_filtered_devices()
        assert {d.mac_address for d in devices} == {MAC_A, MAC_B}
        assert fake_db.sets["index:device_info"] == {
            f"device_info:{MAC_A}",
            f"device_info:{MAC_B}",
        }

        only_trusted = await service()._get_filtered_devices(zone_filter="trusted")
        assert [d.mac_address for d in only_trusted] == [MAC_A]
        printers = await service()._get_filtered_devices(device_type_filter="printer")
        assert [d.mac_address for d in printers] == [MAC_B]
        online = await service()._get_filtered_devices(include_offline=False)
        assert [d.mac_address for d in online] == [MAC_A]

    async def test_custom_name_and_bytes_keys(self, fake_db, no_infra):  # noqa: F811
        put_device(fake_db, MAC_A, zone="trusted")
        fake_db.sets["index:device_info"] = {f"device_info:{MAC_A}".encode()}
        fake_db.store[DatabaseKeys.device_key(MAC_A)] = {"name": "Office NAS"}
        devices = await service()._get_filtered_devices()
        assert devices[0].name == "Office NAS"

    async def test_bad_records_skipped(self, fake_db, no_infra):  # noqa: F811
        put_device(fake_db, MAC_A, zone="trusted")
        put_device(fake_db, MAC_B, zone="trusted", ip_address="not-an-ip")
        fake_db.store["device_info:empty"] = None
        fake_db.sets["index:device_info"].add("device_info:empty")
        devices = await service()._get_filtered_devices()
        assert [d.mac_address for d in devices] == [MAC_A]

    async def test_isolation_zone_healed_from_assignment(
        self, fake_db, no_infra
    ):  # noqa: F811
        key = put_device(fake_db, MAC_A, zone="isolation")
        put_device(fake_db, MAC_B, zone="isolation")
        fake_db.store["zone_assignment:aa0000000001_x"] = {"zone_id": "trusted"}
        fake_db.store["zone_assignment:aa0000000002_x"] = {"no_zone": True}
        devices = await service()._get_filtered_devices()
        by_mac = _by_mac(devices)
        assert by_mac[MAC_A].zone == "trusted"
        assert by_mac[MAC_B].zone == "isolation"
        assert fake_db.store[key]["zone"] == "trusted"
        assert "zone_assignment:aa0000000001_x" in fake_db.sets["index:zone_assignment"]

    async def test_assignment_index_used_and_failure_tolerated(
        self,
        fake_db,
        no_infra,  # noqa: F811
    ):
        put_device(fake_db, MAC_A, zone="isolation")
        fake_db.sets["index:zone_assignment"] = {b"zone_assignment:aa0000000001_y"}
        fake_db.store["zone_assignment:aa0000000001_y"] = {"zone_id": "iot"}
        devices = await service()._get_filtered_devices()
        assert devices[0].zone == "iot"

    async def test_pending_ip_twin_dropped(self, fake_db, no_infra):  # noqa: F811
        put_device(
            fake_db,
            MAC_A,
            zone="trusted",
            ip_address="10.0.0.5",
            target_ip="10.0.1.5",
        )
        put_device(fake_db, MAC_B, zone="trusted", ip_address="10.0.1.5")
        devices = await service()._get_filtered_devices()
        assert [d.mac_address for d in devices] == [MAC_A]
        assert devices[0].pending_ip_change is True

    async def test_scan_failure_propagates(self, fake_db, no_infra):  # noqa: F811
        fake_db.fail.add("smembers")
        with pytest.raises(RuntimeError):
            await service()._get_filtered_devices()


class TestInfrastructureNodes:
    async def test_synthetic_gateway_and_router_persisted(
        self, fake_db, monkeypatch
    ):  # noqa: F811
        gw = SimpleNamespace(
            gateway_mac=GW_MAC, gateway_ip="192.0.2.1", gadnet_lan_ip="10.0.0.1"
        )
        _gateway(monkeypatch, gw)
        _bindings(monkeypatch, [])
        put_device(fake_db, MAC_A, zone="trusted", ip_address="192.0.2.50")
        put_device(fake_db, MAC_B, zone="trusted", ip_address="10.0.0.20")
        devices = await service()._get_filtered_devices()
        by_mac = _by_mac(devices)
        assert by_mac[GW_MAC].device_type == nm.DeviceType.ROUTER
        assert by_mac[GW_MAC].connected_to is None
        assert by_mac[GN_MAC].connected_to == GW_MAC
        assert by_mac[GN_MAC].ip_address == "10.0.0.1"
        assert by_mac[MAC_A].connected_to == GW_MAC
        assert by_mac[MAC_B].connected_to == GN_MAC
        stored = fake_db.store[DatabaseKeys.device_info_key(GW_MAC)]
        assert stored["zone"] == "infrastructure" and stored["is_online"] is True
        assert fake_db.store[DatabaseKeys.device_info_key(GN_MAC)]["connected_to"] == (
            GW_MAC
        )
        cx, cy = nm.NetworkMapService._LAYOUT_CENTER
        assert (by_mac[GN_MAC].position.x, by_mac[GN_MAC].position.y) == (cx, cy)
        assert by_mac[GW_MAC].position.y == cy - 200

    async def test_existing_records_promoted_and_refreshed(
        self, fake_db, monkeypatch
    ):  # noqa: F811
        gw = SimpleNamespace(
            gateway_mac=GW_MAC, gateway_ip="192.0.2.1", gadnet_lan_ip="10.0.0.1"
        )
        _gateway(monkeypatch, gw)
        _bindings(monkeypatch, [])
        put_device(fake_db, GW_MAC, zone="trusted", ip_address="192.0.2.1")
        put_device(fake_db, GN_MAC, zone="trusted", ip_address="10.0.0.1")
        devices = await service()._get_filtered_devices()
        by_mac = _by_mac(devices)
        assert by_mac[GW_MAC].zone == "infrastructure"
        assert by_mac[GN_MAC].device_type == nm.DeviceType.ROUTER
        assert by_mac[GN_MAC].connected_to == GW_MAC
        stored = fake_db.store[DatabaseKeys.device_info_key(GN_MAC)]
        assert stored["zone"] == "infrastructure"
        assert stored["device_type"] == "router"

    async def test_unchanged_infra_record_throttled(
        self, fake_db, monkeypatch
    ):  # noqa: F811
        _gateway(monkeypatch, None)
        _bindings(monkeypatch, [])
        monkeypatch.setattr(
            nm._infra_persist_throttle, "should_persist", lambda *a, **k: False
        )
        record = {
            "mac_address": GN_MAC,
            "ip_address": "0.0.0.0",
            "zone": "infrastructure",
            "device_type": "router",
            "is_online": True,
            "last_seen": "old",
        }
        fake_db.store[DatabaseKeys.device_info_key(GN_MAC)] = dict(record)
        monkeypatch.setattr(
            "api.core.config.get_config",
            lambda: (_ for _ in ()).throw(RuntimeError("no config")),
        )
        await service()._get_filtered_devices()
        assert fake_db.store[DatabaseKeys.device_info_key(GN_MAC)]["last_seen"] == "old"

    async def test_router_ip_from_config_and_filters(
        self, fake_db, monkeypatch
    ):  # noqa: F811
        _gateway(monkeypatch, None)
        _bindings(monkeypatch, [])
        monkeypatch.setattr(
            "api.core.config.get_config",
            lambda: SimpleNamespace(network=SimpleNamespace(ROUTER_IP="10.9.9.1")),
        )
        devices = await service()._get_filtered_devices()
        assert devices[0].ip_address == "10.9.9.1"
        filtered = await service()._get_filtered_devices(zone_filter="trusted")
        assert filtered == []

    async def test_gateway_failure_is_tolerated(
        self, fake_db, monkeypatch
    ):  # noqa: F811
        monkeypatch.setattr(
            gd,
            "gateway_detector",
            SimpleNamespace(
                get_cached_gateway=AsyncMock(side_effect=RuntimeError("down"))
            ),
        )
        monkeypatch.setattr(gd, "get_gadnet_mac", AsyncMock(return_value=GN_MAC))
        _bindings(monkeypatch, [])
        put_device(fake_db, MAC_A, zone="trusted")
        devices = await service()._get_filtered_devices()
        assert [d.mac_address for d in devices] == [MAC_A]


class TestAdminBindings:
    def _binding(self, **kw):
        base = {
            "mac_address": None,
            "ip_address": None,
            "hostname": None,
            "device_name": None,
            "expires_at": None,
        }
        base.update(kw)
        return SimpleNamespace(**base)

    async def test_bindings_promote_add_and_skip(
        self, fake_db, monkeypatch
    ):  # noqa: F811
        _gateway(monkeypatch, None)
        put_device(
            fake_db, MAC_A, zone="trusted", ip_address="10.0.0.2", is_online=True
        )
        put_device(
            fake_db, MAC_B, zone="trusted", ip_address="10.0.0.3", is_online=True
        )
        put_device(
            fake_db,
            "aa:00:00:00:00:09",
            zone="trusted",
            ip_address="10.0.0.9",
            hostname="laptop-9",
        )
        monkeypatch.setattr(
            "api.network.utilities.get_mac_from_ip",
            AsyncMock(side_effect=RuntimeError("no arp")),
        )
        bindings = [
            self._binding(
                ip_address="10.0.0.2", expires_at=datetime.now(UTC) + timedelta(1)
            ),
            self._binding(
                ip_address="10.0.0.99",
                mac_address=MAC_B,
                hostname="admin-phone",
            ),
            self._binding(ip_address="10.0.0.9"),
            self._binding(ip_address="10.0.0.77"),
            self._binding(
                ip_address="10.0.0.50",
                mac_address=MAC_C,
                expires_at=datetime.now(UTC) - timedelta(hours=1),
            ),
            self._binding(ip_address="10.0.0.60", mac_address=MAC_C, device_name="pc"),
        ]
        _bindings(monkeypatch, bindings)
        devices = await service()._get_filtered_devices(include_offline=False)
        by_mac = _by_mac(devices)
        assert by_mac[MAC_A].zone == "admin"
        assert by_mac[MAC_B].zone == "admin"
        assert by_mac["aa:00:00:00:00:09"].name == "laptop-9"
        assert by_mac[MAC_C].ip_address == "10.0.0.60"
        assert by_mac[MAC_C].name == "pc"
        assert all(d.connected_to == GN_MAC for d in devices if d.zone == "admin")
        stored = fake_db.store[DatabaseKeys.device_info_key(MAC_C)]
        assert stored["zone"] == "admin" and stored["auth_method"] == "certificate"
        refreshed = fake_db.store["device_info:aa:00:00:00:00:09"]
        assert refreshed["zone"] == "admin" and refreshed["is_online"] is True

    async def test_binding_filtered_out_by_zone(
        self, fake_db, monkeypatch
    ):  # noqa: F811
        _gateway(monkeypatch, None)
        _bindings(
            monkeypatch,
            [self._binding(ip_address="10.0.0.60", mac_address=MAC_C)],
        )
        devices = await service()._get_filtered_devices(zone_filter="trusted")
        assert devices == []
        devices = await service()._get_filtered_devices(device_type_filter="mobile")
        assert devices == []

    async def test_binding_manager_failure_and_missing_gadnet_mac(
        self,
        fake_db,
        monkeypatch,  # noqa: F811
    ):
        monkeypatch.setattr(
            gd,
            "gateway_detector",
            SimpleNamespace(get_cached_gateway=AsyncMock(return_value=None)),
        )
        monkeypatch.setattr(
            gd, "get_gadnet_mac", AsyncMock(side_effect=RuntimeError("no mac"))
        )
        monkeypatch.setattr(
            ip_binding,
            "cert_ip_binding_manager",
            SimpleNamespace(
                get_all_bindings=AsyncMock(
                    return_value=(
                        [self._binding(ip_address="10.0.0.60", mac_address=MAC_C)],
                        0,
                    )
                )
            ),
        )
        devices = await service()._get_filtered_devices()
        assert devices[0].connected_to == "00:00:00:00:00:01"

        monkeypatch.setattr(
            ip_binding,
            "cert_ip_binding_manager",
            SimpleNamespace(get_all_bindings=AsyncMock(side_effect=RuntimeError("x"))),
        )
        put_device(fake_db, MAC_A, zone="trusted")
        devices = await service()._get_filtered_devices()
        assert MAC_A in {d.mac_address for d in devices}


class TestLayoutHelpers:
    def _dev(self, mac, **kw):
        data = {"mac_address": mac, "name": mac, "zone": "trusted"}
        data.update(kw)
        return nm.NetworkMapDevice(**data)

    def test_dedupe_prefers_positioned(self):
        first = self._dev(MAC_A)
        second = self._dev(MAC_A.upper(), position=nm.Position(x=3, y=4))
        third = self._dev(MAC_A)
        out = nm.NetworkMapService._dedupe_devices_by_mac([first, second, third])
        assert out == [second]

    def test_mark_browser_only(self, monkeypatch):
        from api.network.browser import mode_manager

        devices = [self._dev(MAC_A), self._dev(MAC_B)]
        monkeypatch.setattr(
            mode_manager,
            "get_browser_only_manager",
            lambda: SimpleNamespace(enforced_macs=lambda: [MAC_A.upper()]),
        )
        nm.NetworkMapService._mark_browser_only(devices)
        assert [d.browser_only for d in devices] == [True, False]

        monkeypatch.setattr(mode_manager, "get_browser_only_manager", lambda: None)
        devices[0].browser_only = False
        nm.NetworkMapService._mark_browser_only(devices)
        assert devices[0].browser_only is False

        def boom():
            raise RuntimeError("x")

        monkeypatch.setattr(mode_manager, "get_browser_only_manager", boom)
        nm.NetworkMapService._mark_browser_only(devices)
        assert devices[0].browser_only is False

    def test_layout_locked_router_moves_centre(self):
        router = self._dev(
            GN_MAC,
            device_type="router",
            zone="infrastructure",
            position=nm.Position(x=500, y=600),
        )
        member = self._dev(MAC_A)
        out = service()._apply_auto_layout([router, member], {GN_MAC})
        assert (out[0].position.x, out[0].position.y) == (500, 600)
        assert out[1].position.x > 500

    def test_layout_many_zones_and_shift(self):
        zones = [f"zone{i}" for i in range(9)]
        devices = [
            self._dev(f"aa:00:00:00:01:{i:02x}", zone=z) for i, z in enumerate(zones)
        ]
        devices += [
            self._dev(f"aa:00:00:00:02:{i:02x}", zone="trusted") for i in range(60)
        ]
        out = service()._apply_auto_layout(devices, set())
        assert all(d.position.x >= 0 and d.position.y >= 0 for d in out)
        assert len({(d.position.x, d.position.y) for d in out}) == len(out)


class TestRulesAndTopology:
    async def test_active_rules_skip_inactive_and_bad(self, fake_db):  # noqa: F811
        store_rule(fake_db, rule(rule_id="r_live"))
        store_rule(fake_db, rule(rule_id="r_off", active=False))
        fake_db.store["connection_rule:r_bad"] = {"rule_id": "r_bad"}
        fake_db.store["connection_rule:r_none"] = None
        svc = service()
        rules = await svc._get_active_connection_rules()
        assert [r.rule_id for r in rules] == ["r_live"]
        assert await svc.prune_expired_rules() == 1
        assert [r.rule_id for r in await svc.get_active_connection_rules()] == [
            "r_live"
        ]

    async def test_expired_rule_is_pruned(self, fake_db, monkeypatch):  # noqa: F811
        expired = rule(
            rule_id="r_old", temporary=True, expires_at=datetime.now(UTC) + timedelta(1)
        )
        raw = expired.model_dump()
        raw["expires_at"] = datetime.now(UTC) - timedelta(hours=1)
        store_rule(fake_db, expired, raw=raw)
        cleaned = []

        async def _cleanup(self, r):
            cleaned.append(r.rule_id)
            await fake_db.delete(f"connection_rule:{r.rule_id}")

        monkeypatch.setattr(nm.NetworkMapService, "_cleanup_expired_rule", _cleanup)
        assert await service().prune_expired_rules() == 0
        assert cleaned == ["r_old"]
        assert "connection_rule:r_old" not in fake_db.store

    async def test_active_rules_empty_and_error(self, fake_db):  # noqa: F811
        assert await service()._get_active_connection_rules() == []
        fake_db.fail.add("scan_iter")
        assert await service()._get_active_connection_rules() == []

    async def test_filter_connections(self, fake_db):  # noqa: F811
        devs = [
            nm.NetworkMapDevice(mac_address=m, name=m, zone="trusted")
            for m in (MAC_A, MAC_B, MAC_C)
        ]
        fake_db.store[f"device_block:{MAC_C.upper()}"] = {"x": 1}
        keep = rule(rule_id="a")
        missing = rule(rule_id="b", to_device="aa:00:00:00:00:99")
        blocked_allow = rule(rule_id="c", to_device=MAC_C)
        blocked_block = rule(
            rule_id="d",
            to_device=MAC_C,
            rule_type=nm.ConnectionType.BLOCK_COMMUNICATION,
        )
        out = await service()._filter_connections_by_zone(
            [keep, missing, blocked_allow, blocked_block], devs
        )
        assert [r.rule_id for r in out] == ["a", "d"]
        fake_db.fail.add("scan_iter")
        out = await service()._filter_connections_by_zone([blocked_allow], devs)
        assert [r.rule_id for r in out] == ["c"]

    async def test_deactivate_device_connections(self, fake_db):  # noqa: F811
        r1 = rule(rule_id="r1")
        store_rule(fake_db, r1)
        fake_db.sets[DatabaseKeys.connection_rule_by_device_key(MAC_A)].add("ghost")
        svc = service()
        assert await svc.deactivate_device_connections(MAC_A.upper()) == 1
        assert fake_db.store["connection_rule:r1"]["active"] is False
        assert await svc.deactivate_device_connections("aa:00:00:00:00:77") == 0

    async def test_topology_discovery_and_cache(self, fake_db, no_infra):  # noqa: F811
        put_device(fake_db, MAC_A, zone="trusted", connected_to=MAC_B)
        put_device(fake_db, MAC_B, zone="lab", device_type="switch")
        fake_db.store["network_zone:lab"] = {
            "zone_id": "lab",
            "zone_name": "Lab",
            "subnet": "10.5.0.0/24",
            "interface_name": "br-lab",
        }
        svc = service()
        topo = await svc._get_network_topology()
        assert topo.zones["lab"].subnet == "10.5.0.0/24"
        assert topo.zones["lab"].device_count == 1
        assert topo.zones["guest"].interface == "br-guest"
        assert MAC_B in topo.switches
        assert any(c.from_device == MAC_A for c in topo.connections)
        assert "network_topology" in fake_db.store
        fake_db.store["network_topology"]["confidence"] = 0.3
        assert (await svc.get_network_topology_data()).confidence == 0.3

    async def test_topology_zone_index_and_errors(
        self, fake_db, monkeypatch
    ):  # noqa: F811
        fake_db.sets["index:network_zone"] = {b"network_zone:dmz"}
        fake_db.store["network_zone:dmz"] = {"zone_id": "dmz", "subnet": "10.7.0.0/24"}
        topo = await service()._discover_network_topology(devices=[])
        assert topo.zones["dmz"].subnet == "10.7.0.0/24"

        async def boom(*a, **k):
            raise RuntimeError("x")

        monkeypatch.setattr(nm.NetworkMapService, "_get_filtered_devices", boom)
        assert (await service()._discover_network_topology()).zones == {}
        fake_db.fail.add("get")
        assert (await service()._get_network_topology()).zones == {}

    async def test_topology_zone_load_failure(self, fake_db):  # noqa: F811
        fake_db.fail.add("smembers")
        topo = await service()._discover_network_topology(devices=[])
        assert set(topo.zones) == {"trusted", "guest", "iot", "isolation"}


class TestMapEndToEnd:
    async def test_get_network_map_builds_and_caches(
        self, fake_db, no_infra
    ):  # noqa: F811
        put_device(fake_db, MAC_A, zone="trusted")
        put_device(fake_db, MAC_B, zone="trusted")
        store_rule(fake_db, rule(rule_id="r1"))
        svc = service()
        result = await svc.get_network_map()
        assert len(result.devices) == 2
        assert [c.rule_id for c in result.connections] == ["r1"]
        key = "network_map:None:None:True"
        assert key in fake_db.store
        assert key in fake_db.sets["index:network_map_cache"]
        put_device(fake_db, MAC_C, zone="trusted")
        assert len((await svc.get_network_map()).devices) == 2
        assert len((await svc.get_network_map(force_refresh=True)).devices) == 3
        filtered = await svc.get_network_map(zone_filter="guest")
        assert filtered.devices == []

    async def test_get_filtered_devices_cache(self, fake_db, no_infra):  # noqa: F811
        put_device(fake_db, MAC_A, zone="trusted")
        svc = service()
        first = await svc.get_filtered_devices()
        assert [d.mac_address for d in first] == [MAC_A]
        put_device(fake_db, MAC_B, zone="trusted")
        assert len(await svc.get_filtered_devices()) == 1
        fake_db.store["network_map:devices:None:None:True"] = [{"bad": 1}]
        assert len(await svc.get_filtered_devices()) == 2
        await svc.invalidate_cache()
        assert "network_map:devices:None:None:True" not in fake_db.store
        assert "index:network_map_cache" not in fake_db.store

    async def test_stats_search_and_force_discovery(
        self,
        fake_db,
        no_infra,
        monkeypatch,  # noqa: F811
    ):
        from api.infrastructure.logging import audit_logger as audit_module

        audit = AsyncMock()
        monkeypatch.setattr(audit_module, "audit_logger", audit)
        put_device(
            fake_db, MAC_A, zone="trusted", device_type="laptop", ip_address="10.0.0.4"
        )
        put_device(fake_db, MAC_B, zone="iot", description="Hallway cam")
        store_rule(fake_db, rule(rule_id="r1"))
        fake_db.store["device_discovery:last_ts"] = {"ts": "2026-10-01T10:00:00+00:00"}
        svc = service()
        stats = await svc.get_network_map_stats()
        assert stats.total_devices == 2
        assert stats.devices_by_zone == {"trusted": 1, "iot": 1}
        assert stats.active_connections == 1
        assert stats.last_discovery == datetime(2026, 10, 1, 10, tzinfo=UTC)
        assert "network_map:stats" in fake_db.store
        assert (await svc.get_network_map_stats()).total_devices == 2
        fake_db.store["network_map:stats"] = {"garbage": True}
        fake_db.store["device_discovery:last_ts"] = "not-a-date"
        assert (await svc.get_network_map_stats()).last_discovery is None

        assert [d.mac_address for d in await svc.search_devices("hallway")] == [MAC_B]
        assert [d.mac_address for d in await svc.search_devices("10.0.0.4")] == [MAC_A]
        assert [d.mac_address for d in await svc.search_devices(zone_id="IOT")] == [
            MAC_B
        ]
        assert [
            d.mac_address for d in await svc.search_devices(device_type="laptop")
        ] == [MAC_A]
        assert len(await svc.search_devices(limit=1)) == 1

        fake_db.store["network_topology"] = {"confidence": 0.1}
        topo = await svc.force_topology_discovery("admin1")
        assert topo.confidence == 0.8
        assert audit.log_security_event.call_args.kwargs["event_type"] == (
            "topology_discovery_forced"
        )


@pytest.mark.parametrize("filter_kind", ["zone", "type"])
async def test_filters_apply_after_router_promotion(
    fake_db, monkeypatch, filter_kind
):  # noqa: F811
    put_device(fake_db, GN_MAC, zone="trusted", device_type="laptop", is_online=True)
    _gateway(monkeypatch, None)
    _bindings(monkeypatch, [])
    options = (
        {"zone_filter": "trusted"}
        if filter_kind == "zone"
        else {"device_type_filter": "laptop"}
    )
    devices = await service()._get_filtered_devices(**options)
    assert devices == []


async def test_zone_filter_applies_after_admin_promotion(
    fake_db, monkeypatch
):  # noqa: F811
    put_device(fake_db, MAC_A, zone="trusted", ip_address="10.0.0.2", is_online=True)
    _gateway(monkeypatch, None)
    _bindings(
        monkeypatch,
        [SimpleNamespace(ip_address="10.0.0.2", mac_address=MAC_A, expires_at=None)],
    )
    devices = await service()._get_filtered_devices(zone_filter="trusted")
    assert devices == []


async def test_every_binding_page_is_included(fake_db, monkeypatch):  # noqa: F811
    _gateway(monkeypatch, None)
    first = SimpleNamespace(ip_address="10.0.0.2", mac_address=MAC_A, expires_at=None)
    second = SimpleNamespace(ip_address="10.0.0.3", mac_address=MAC_B, expires_at=None)
    read = AsyncMock(side_effect=[([first], 17), ([second], 0)])
    monkeypatch.setattr(
        ip_binding, "cert_ip_binding_manager", SimpleNamespace(get_all_bindings=read)
    )
    devices = await service()._get_filtered_devices(zone_filter="admin")
    assert {device.mac_address for device in devices} == {MAC_A, MAC_B}
    assert read.await_count == 2


async def test_locked_router_at_origin_stays_at_origin(
    fake_db, monkeypatch
):  # noqa: F811
    put_device(
        fake_db,
        GN_MAC,
        zone="infrastructure",
        device_type="router",
        is_online=True,
        position={"x": 0, "y": 0},
        position_locked=True,
    )
    _gateway(monkeypatch, None)
    _bindings(monkeypatch, [])
    devices = await service()._get_filtered_devices()
    router = _by_mac(devices)[GN_MAC]
    assert (router.position.x, router.position.y) == (0, 0)


async def test_offline_identity_is_preserved_without_arp_or_scan(
    fake_db, monkeypatch
):  # noqa: F811
    bindings = []
    for index in range(1, 21):
        mac = f"aa:00:00:01:00:{index:02x}"
        ip = f"10.0.0.{index}"
        put_device(
            fake_db,
            mac,
            zone="trusted",
            device_type="Phone",
            hostname=f"phone-{index}",
            ip_address=ip,
            is_online=False,
        )
        bindings.append(
            SimpleNamespace(ip_address=ip, mac_address=None, expires_at=None)
        )
    fake_db.fail.add("keys")
    _gateway(monkeypatch, None)
    _bindings(monkeypatch, bindings)
    arp = AsyncMock(
        side_effect=AssertionError("loaded identities must not trigger ARP")
    )
    monkeypatch.setattr("api.network.utilities.get_mac_from_ip", arp)
    devices = await service()._get_filtered_devices(
        device_type_filter="mobile", include_offline=False
    )
    assert len(devices) == 20
    assert all(device.zone == "admin" and device.online for device in devices)
    assert {device.name for device in devices} == {
        f"phone-{index}" for index in range(1, 21)
    }
    arp.assert_not_awaited()


async def test_later_binding_page_failure_keeps_loaded_devices(
    fake_db, monkeypatch
):  # noqa: F811
    _gateway(monkeypatch, None)
    binding = SimpleNamespace(ip_address="10.0.0.2", mac_address=MAC_A, expires_at=None)
    read = AsyncMock(
        side_effect=[([binding], 17), RuntimeError("next page unavailable")]
    )
    monkeypatch.setattr(
        ip_binding, "cert_ip_binding_manager", SimpleNamespace(get_all_bindings=read)
    )
    devices = await service()._get_filtered_devices(zone_filter="admin")
    assert [device.mac_address for device in devices] == [MAC_A]
    assert read.await_count == 2


async def test_empty_and_duplicate_binding_pages_are_handled(
    fake_db, monkeypatch
):  # noqa: F811
    _gateway(monkeypatch, None)
    first = SimpleNamespace(ip_address="10.0.0.2", mac_address=MAC_A, expires_at=None)
    second = SimpleNamespace(ip_address="10.0.0.3", mac_address=MAC_B, expires_at=None)
    read = AsyncMock(side_effect=[([], 17), ([first], 33), ([first, second], 0)])
    monkeypatch.setattr(
        ip_binding, "cert_ip_binding_manager", SimpleNamespace(get_all_bindings=read)
    )
    devices = await service()._get_filtered_devices(zone_filter="admin")
    assert {device.mac_address for device in devices} == {MAC_A, MAC_B}
    assert len(devices) == 2
    assert [call.kwargs["cursor"] for call in read.await_args_list] == [0, 17, 33]


async def test_admin_promotion_applies_to_returned_duplicate_identity(
    fake_db, monkeypatch
):  # noqa: F811
    key = put_device(
        fake_db, MAC_A, zone="guest", ip_address="10.0.0.2", is_online=True
    )
    duplicate = dict(
        fake_db.store[key],
        ip_address="10.0.0.3",
        position={"x": 733, "y": 412},
        position_locked=True,
    )
    fake_db.store["device_info:legacy-duplicate"] = duplicate
    fake_db.sets["index:device_info"].add("device_info:legacy-duplicate")
    _gateway(monkeypatch, None)
    _bindings(
        monkeypatch,
        [SimpleNamespace(ip_address="10.0.0.2", mac_address=MAC_A, expires_at=None)],
    )
    devices = await service()._get_filtered_devices(zone_filter="admin")
    assert [device.mac_address for device in devices] == [MAC_A]
    assert devices[0].zone == "admin"
    assert (devices[0].position.x, devices[0].position.y) == (733, 412)
