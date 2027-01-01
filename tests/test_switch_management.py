#!/usr/bin/env python3

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.switch.models import (
    PortSpeed,
    PortState,
    PortStatus,
    SwitchCapability,
    SwitchCredentials,
    SwitchInfo,
    SwitchStatus,
    SwitchVlan,
    VlanAssignment,
)

class TestSwitchModels:

    def test_switch_info_defaults(self):
        info = SwitchInfo(ip="192.168.0.1", mac="A0:57:E3:00:53:C3")
        assert info.ports == 5
        assert info.uplink_port is None
        assert info.managed is False
        assert info.capabilities == []

    def test_switch_info_full(self):
        info = SwitchInfo(
            ip="192.168.0.1",
            mac="A0:57:E3:00:53:C3",
            manufacturer="TP-Link",
            model="TL-SG105E",
            firmware="1.0.0",
            ports=5,
            uplink_port=1,
            capabilities=[SwitchCapability.VLAN_802_1Q],
            driver_id="tplink_easy_smart",
            managed=True,
            discovered_at="2026-04-15T08:00:00",
            last_seen="2026-04-15T08:00:00",
        )
        assert info.manufacturer == "TP-Link"
        assert info.model == "TL-SG105E"
        assert SwitchCapability.VLAN_802_1Q in info.capabilities

    def test_switch_vlan(self):
        vlan = SwitchVlan(
            vlan_id=10,
            name="Trusted",
            ports=[
                VlanAssignment(port=1, tagged=True),
                VlanAssignment(port=2, tagged=False),
            ],
        )
        assert vlan.vlan_id == 10
        assert len(vlan.ports) == 2
        assert vlan.ports[0].tagged is True
        assert vlan.ports[1].tagged is False

    def test_port_status(self):
        port = PortStatus(
            port=1,
            state=PortState.UP,
            speed=PortSpeed.SPEED_1G,
            duplex="full",
        )
        assert port.state == PortState.UP
        assert port.speed == PortSpeed.SPEED_1G

    def test_switch_status_serialization(self):
        status = SwitchStatus(
            switch=SwitchInfo(ip="192.168.0.1", mac="AA:BB:CC:DD:EE:FF"),
            vlans=[SwitchVlan(vlan_id=10, name="Test")],
            connected=True,
        )
        data = status.model_dump()
        assert data["connected"] is True
        assert len(data["vlans"]) == 1

    def test_switch_credentials(self):
        creds = SwitchCredentials(ip="192.168.0.1", username="admin", password="secret")
        assert creds.username == "admin"

    def test_switch_capability_enum(self):
        assert SwitchCapability.VLAN_802_1Q.value == "vlan_802_1q"
        assert SwitchCapability.PORT_MIRROR.value == "port_mirror"


class TestFingerprintDatabase:

    def test_load_fingerprint_db(self):
        from api.network.switch.discovery import _load_fingerprint_db

        db = _load_fingerprint_db()
        assert "drivers" in db
        assert "switch_oui_prefixes" in db
        assert "tplink_easy_smart" in db["drivers"]

    def test_tplink_driver_config(self):
        from api.network.switch.discovery import _load_fingerprint_db

        db = _load_fingerprint_db()
        tplink = db["drivers"]["tplink_easy_smart"]
        assert tplink["manufacturer"] == "TP-Link"
        assert "A0:57:E3" in tplink["mac_oui"]
        assert "TL-SG105E" in tplink["http_fingerprints"]
        assert "vlan_802_1q" in tplink["capabilities"]

    def test_oui_matching(self):
        from api.network.switch.discovery import _mac_matches_switch_oui

        assert _mac_matches_switch_oui("A0:57:E3:00:53:C3") == "TP-Link"
        assert _mac_matches_switch_oui("a0:57:e3:00:53:c3") == "TP-Link"

        assert _mac_matches_switch_oui("08:BE:AC:00:53:87") is None

        assert _mac_matches_switch_oui("28:84:FA:11:22:33") == "Netgear"

    def test_model_info(self):
        from api.network.switch.discovery import _load_fingerprint_db

        db = _load_fingerprint_db()
        models = db["drivers"]["tplink_easy_smart"]["models"]
        assert models["TL-SG105E"]["ports"] == 5
        assert models["TL-SG108E"]["ports"] == 8
        assert models["TL-SG105PE"]["poe"] is True
        assert models["TL-SG105E"]["poe"] is False


class TestTPLinkDriverParsing:

    def test_parse_js_vlan_data(self):
        from api.network.switch.drivers.tplink_easy_smart import (
            TPLinkEasySmartDriver,
        )

        driver = TPLinkEasySmartDriver()
        driver._ports = 5

        js_text = """vlanData = [[1, "Default", 2, 2, 2, 2, 2], [10, "Trusted", 2, 1, 0, 0, 0]]"""
        vlans = driver._parse_js_vlan_data(js_text)

        assert len(vlans) == 2

        assert vlans[0].vlan_id == 1
        assert vlans[0].name == "Default"
        assert all(p.tagged for p in vlans[0].ports)

        assert vlans[1].vlan_id == 10
        assert vlans[1].name == "Trusted"
        assert vlans[1].ports[0].tagged is True
        assert vlans[1].ports[1].tagged is False

    def test_tp_link_firmware_fingerprint_without_product_title(self):
        from api.network.switch.discovery import (
            _load_fingerprint_db,
            _match_http_fingerprint,
        )

        page = (
            "<script>var logonInfo = new Array(0,0,0);</script>"
            '<form action="/logon.cgi">TP-Link Corporation Limited.</form>'
        )
        match = _match_http_fingerprint(page, _load_fingerprint_db())
        assert match is not None
        assert match["driver_id"] == "tplink_easy_smart"
        assert (
            _match_http_fingerprint(
                '<form action="/logon.cgi">', _load_fingerprint_db()
            )
            is None
        )

    def test_parse_ports_from_negotiated_speed_array(self):
        from api.network.switch.drivers.tplink_easy_smart import TPLinkEasySmartDriver

        html = """
        var max_port_num = 5;
        var all_info = {state:[1,1,1,1,1,0,0], trunk_info:[0,0,0,0,0,0,0],
                        spd_cfg:[1,1,1,1,1,0,0], spd_act:[5,6,0,0,0,0,0],
                        fc_cfg:[0,1,0,0,0,0,0], fc_act:[0,0,0,0,0,0,0]};
        """
        ports = TPLinkEasySmartDriver()._parse_port_status(html)
        assert [p.port for p in ports] == [1, 2, 3, 4, 5]
        assert [p.state for p in ports] == [
            PortState.UP,
            PortState.UP,
            *([PortState.DOWN] * 3),
        ]
        assert [p.speed for p in ports[:2]] == [
            PortSpeed.SPEED_100M,
            PortSpeed.SPEED_1G,
        ]

    @pytest.mark.asyncio
    async def test_port_details_merge_settings_and_counters(self):
        from api.network.switch.drivers.tplink_easy_smart import TPLinkEasySmartDriver

        driver = TPLinkEasySmartDriver()
        settings = """
        var max_port_num = 2;
        var all_info = {state:[1,1], spd_cfg:[1,5], spd_act:[5,6],
                        fc_cfg:[0,1], fc_act:[0,0], trunk_info:[0,2]};
        """
        statistics = """
        var max_port_num = 2;
        var all_info = {state:[1,1],link_status:[5,6],pkts:[10,0,20,7,30,2,40,11]};
        """
        with (
            patch.object(driver, "_session", MagicMock()),
            patch.object(
                driver, "_fetch", AsyncMock(side_effect=[settings, statistics])
            ),
        ):
            first, second = await driver.get_port_details()
        assert first.enabled is True and first.autonegotiation is True
        assert first.lag_group == 0
        assert first.packets is not None and first.packets.tx_bad == 0
        assert second.configured_speed == PortSpeed.SPEED_100M
        assert second.configured_duplex == "full"
        assert second.autonegotiation is False
        assert (second.flow_control_configured, second.flow_control_active) == (
            True,
            False,
        )
        assert second.lag_group == 2
        assert second.speed == PortSpeed.SPEED_1G
        assert second.packets is not None
        assert second.packets.model_dump() == {
            "tx_good": 30,
            "tx_bad": 2,
            "rx_good": 40,
            "rx_bad": 11,
        }

    @pytest.mark.asyncio
    async def test_missing_statistics_keep_link_settings(self):
        from api.network.switch.base_driver import SwitchReadError
        from api.network.switch.drivers.tplink_easy_smart import TPLinkEasySmartDriver

        driver = TPLinkEasySmartDriver()
        settings = "var max_port_num = 1; var all_info = {state:[0], spd_act:[0]};"
        with (
            patch.object(driver, "_session", MagicMock()),
            patch.object(
                driver,
                "_fetch",
                AsyncMock(side_effect=[settings, SwitchReadError("unsupported")]),
            ),
        ):
            (port,) = await driver.get_port_details()
        assert port.enabled is False
        assert port.state == PortState.DOWN
        assert port.packets is None

    def test_parse_port_status_default(self):
        from api.network.switch.drivers.tplink_easy_smart import (
            TPLinkEasySmartDriver,
        )

        driver = TPLinkEasySmartDriver()
        driver._ports = 5

        ports = driver._parse_port_status("<html>no data here</html>")
        assert len(ports) == 5
        assert all(p.state == PortState.UNKNOWN for p in ports)

    @pytest.mark.asyncio
    async def test_bitmap_vlan_firmware_reads_and_verifies_vendor_forms(self):
        from urllib.parse import parse_qs, urlsplit

        from api.network.switch.drivers.tplink_easy_smart import TPLinkEasySmartDriver

        driver = TPLinkEasySmartDriver()
        driver._session = MagicMock()
        vlans = {1: ("Default", 0, 0x1F)}
        pvids = [1] * 5
        changes = []

        async def fetch(path, **kwargs):
            request = urlsplit(path)
            params = parse_qs(request.query)
            if request.path == "Vlan8021QRpm.htm":
                return (
                    "var qvlan_ds = {state:1,portNum:5,count:"
                    f"{len(vlans)},vids:{list(vlans)},"
                    f"names:{[v[0] for v in vlans.values()]},"
                    f"tagMbrs:{[v[1] for v in vlans.values()]},"
                    f"untagMbrs:{[v[2] for v in vlans.values()]},lagIds:[0,0,0,0,0]}};"
                )
            if request.path == "Vlan8021QPvidRpm.htm":
                return f"var pvid_ds = {{state:1,portNum:5,pvids:{pvids}}};"
            changes.append((request.path, params))
            if request.path == "vlanPvidSet.cgi":
                pvids[int(params["pbm"][0]).bit_length() - 1] = int(params["pvid"][0])
                return ""
            assert request.path == "qvlanSet.cgi"
            if "qvlan_del" in params:
                del vlans[int(params["selVlans"][0])]
                return ""
            vlan_id = int(params["vid"][0])
            tags = sum(
                1 << index
                for index in range(5)
                if params[f"selType_{index + 1}"] == ["1"]
            )
            untags = sum(
                1 << index
                for index in range(5)
                if params[f"selType_{index + 1}"] == ["0"]
            )
            vlans[vlan_id] = (params["vname"][0], tags, untags)
            return ""

        with patch.object(driver, "_fetch", new=fetch):
            (management,) = await driver.get_vlans()
            assert [port.port for port in management.ports if not port.tagged] == [
                1,
                2,
                3,
                4,
                5,
            ]
            assert await driver.create_vlan(20, "Trusted network", tagged_ports=[1])
            assert await driver.set_port_vlan(2, 20, tagged=False)
            assert await driver.set_port_pvid(2, 20)
            assert await driver.apply_config()
            assert vlans[1] == ("Default", 0, 0x1F)
            assert vlans[20] == ("Trusted_ne", 0x01, 0x02)
            assert changes[0][1]["qvlan_add"] == ["Add/Modify"]
            assert changes[0][1]["selType_2"] == ["2"]
            assert changes[1][1]["selType_2"] == ["0"]
            assert changes[2] == ("vlanPvidSet.cgi", {"pbm": ["2"], "pvid": ["20"]})
            assert not any(path == "SystemSaveRpm.htm" for path, _ in changes)

    def test_bitmap_vlan_rejects_disabled_or_inconsistent_state(self):
        from api.network.switch.drivers.tplink_easy_smart import TPLinkEasySmartDriver

        driver = TPLinkEasySmartDriver()
        page = "var qvlan_ds = {state:1,portNum:5,count:1,vids:[1],names:['Default'],tagMbrs:[0x1],untagMbrs:[0x1F]};"
        assert driver._parse_vlan_config(page) == []
        assert driver._parse_vlan_config(page.replace("state:1", "state:0")) == []
        assert driver._ports is None

    def test_parse_vlan_config_html_table(self):
        from api.network.switch.drivers.tplink_easy_smart import (
            TPLinkEasySmartDriver,
        )

        driver = TPLinkEasySmartDriver()
        driver._ports = 5

        html = """
        <table>
        <tr><td>10</td><td>Trusted</td><td>tagged</td><td>untagged</td><td></td><td></td><td></td></tr>
        <tr><td>20</td><td>Guest</td><td>tagged</td><td></td><td>untagged</td><td></td><td></td></tr>
        </table>
        """
        vlans = driver._parse_vlan_config(html)

        assert len(vlans) == 2
        assert vlans[0].vlan_id == 10
        assert vlans[0].ports[0].tagged is True
        assert vlans[0].ports[1].tagged is False


class TestDiscoveryFingerprint:

    def test_extract_model_from_html(self):
        from api.network.switch.discovery import _extract_model_from_html

        known = ["TL-SG105E", "TL-SG108E"]

        html = "<title>TP-LINK TL-SG105E Easy Smart Switch</title>"
        assert _extract_model_from_html(html, known) == "TL-SG105E"

        html = "<title>TP-LINK TL-SG108E</title>"
        assert _extract_model_from_html(html, known) == "TL-SG108E"

        html = "<title>TP-LINK TL-SG116E</title>"
        assert _extract_model_from_html(html, known) == "TL-SG116E"

        html = "<title>Some Router</title>"
        assert _extract_model_from_html(html, known) is None


class TestSwitchOrchestrator:

    def test_has_managed_switch_empty(self):
        from api.network.switch.orchestrator import SwitchOrchestrator

        orch = SwitchOrchestrator()
        assert orch.has_managed_switch is False

    def test_has_managed_switch_with_vlan(self):
        from api.network.switch.orchestrator import SwitchOrchestrator

        orch = SwitchOrchestrator()
        orch._switches["AA:BB:CC:DD:EE:FF"] = SwitchInfo(
            ip="192.168.0.1",
            mac="AA:BB:CC:DD:EE:FF",
            capabilities=[SwitchCapability.VLAN_802_1Q],
        )
        assert orch.has_managed_switch is True

    def test_has_managed_switch_without_vlan(self):
        from api.network.switch.orchestrator import SwitchOrchestrator

        orch = SwitchOrchestrator()
        orch._switches["AA:BB:CC:DD:EE:FF"] = SwitchInfo(
            ip="192.168.0.1",
            mac="AA:BB:CC:DD:EE:FF",
            capabilities=[SwitchCapability.QOS],
        )
        assert orch.has_managed_switch is False

    @pytest.mark.asyncio
    async def test_get_managed_switch(self):
        from api.network.switch.orchestrator import SwitchOrchestrator

        orch = SwitchOrchestrator()
        orch._switches["AA:BB:CC:DD:EE:FF"] = SwitchInfo(
            ip="192.168.0.1",
            mac="AA:BB:CC:DD:EE:FF",
            managed=True,
            capabilities=[SwitchCapability.VLAN_802_1Q],
        )

        switch = await orch.get_managed_switch()
        assert switch is not None
        assert switch.ip == "192.168.0.1"

    @pytest.mark.asyncio
    async def test_get_managed_switch_none(self):
        from api.network.switch.orchestrator import SwitchOrchestrator

        orch = SwitchOrchestrator()
        switch = await orch.get_managed_switch()
        assert switch is None

    def test_driver_registry(self):
        from api.network.switch.orchestrator import DRIVER_REGISTRY

        assert "tplink_easy_smart" in DRIVER_REGISTRY

    def test_zone_vlan_map_follows_the_zone_manager(self, monkeypatch):
        from types import SimpleNamespace

        from api.network.switch import orchestrator
        from api.network.zones.manager import zone_manager

        monkeypatch.setattr(
            zone_manager,
            "zones",
            {
                "trusted": SimpleNamespace(vlan_id=11, zone_name="Trusted"),
                "cameras": SimpleNamespace(vlan_id=40, zone_name="Cameras"),
                "flat": SimpleNamespace(vlan_id=None, zone_name="Flat"),
            },
        )
        assert orchestrator.zone_vlan_map() == {
            "trusted": {"vlan_id": 11, "name": "Trusted"},
            "cameras": {"vlan_id": 40, "name": "Cameras"},
        }

    @pytest.mark.asyncio
    async def test_sync_without_known_zones_writes_nothing(self, monkeypatch):
        from api.network.switch import orchestrator

        orch = orchestrator.SwitchOrchestrator()
        driver = AsyncMock()
        orch._drivers = {"aa:bb:cc:dd:ee:ff": driver}
        orch._switches = {"aa:bb:cc:dd:ee:ff": MagicMock(uplink_port=1)}
        monkeypatch.setattr(orchestrator, "zone_vlan_map", dict)
        assert await orch.sync_zones_to_switch() == {}
        driver.create_vlan.assert_not_called()
        driver.apply_config.assert_not_called()

    @pytest.mark.parametrize(
        ("auto", "flat", "allowed"),
        [("false", False, False), ("true", True, False), ("true", False, True)],
    )
    def test_automatic_writes_need_vlan_mode_and_opt_in(
        self, monkeypatch, auto, flat, allowed
    ):
        from api.core import config
        from api.network.switch import orchestrator
        from api.network.zones.manager import zone_manager

        monkeypatch.setattr(
            config,
            "_get_system_value",
            lambda key, default=None: auto if key == "SWITCH_AUTO_SYNC" else default,
        )
        monkeypatch.setattr(zone_manager, "_is_flat_mode", lambda: flat)
        assert orchestrator.auto_sync_allowed() is allowed

    @pytest.mark.asyncio
    async def test_zone_hooks_do_not_touch_a_switch_without_opt_in(self, monkeypatch):
        from api.network.switch import orchestrator

        orch = orchestrator.SwitchOrchestrator()
        driver = AsyncMock()
        orch._drivers = {"aa:bb:cc:dd:ee:ff": driver}
        orch._switches = {"aa:bb:cc:dd:ee:ff": MagicMock(uplink_port=1)}
        monkeypatch.setattr(orchestrator, "auto_sync_allowed", lambda: False)
        assert await orch.on_zone_created("cameras", 40, "Cameras") is False
        assert await orch.on_zone_deleted("cameras", 40) is False
        driver.create_vlan.assert_not_called()
        driver.delete_vlan.assert_not_called()

    def test_switch_credentials_are_encrypted_at_rest(self):
        from api.core.db_utils.constants import SENSITIVE_KEY_PREFIXES
        from api.network.switch.orchestrator import SWITCH_CREDENTIALS_KEY

        key = SWITCH_CREDENTIALS_KEY.format(mac="aa:bb:cc:dd:ee:ff")
        assert any(key.startswith(p) for p in SENSITIVE_KEY_PREFIXES)


class TestBaseDriverContract:

    def test_tplink_implements_all_methods(self):
        from api.network.switch.base_driver import SwitchDriver
        from api.network.switch.drivers.tplink_easy_smart import (
            TPLinkEasySmartDriver,
        )

        driver = TPLinkEasySmartDriver()
        assert isinstance(driver, SwitchDriver)

    def test_driver_id(self):
        from api.network.switch.drivers.tplink_easy_smart import (
            TPLinkEasySmartDriver,
        )

        assert TPLinkEasySmartDriver.DRIVER_ID == "tplink_easy_smart"
