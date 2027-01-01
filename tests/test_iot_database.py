#!/usr/bin/env python3

import json
import re
from pathlib import Path

import pytest

from api.devices.iot_database import iot_database


@pytest.mark.unit
class TestIoTDatabase:

    @pytest.mark.parametrize(
        "hostname,mac,expected",
        [
            ("echo-dot-kitchen", "FC:A1:83:12:34:56", "Amazon Echo"),
            ("Philips-hue-bridge", "00:17:88:AB:CD:EF", "Philips Hue Bridge"),
            ("nest-thermostat", "18:B4:30:11:22:33", "Nest"),
            ("ring-doorbell-front", "B0:09:DA:44:55:66", "Ring Video Doorbell"),
            ("roomba-980", "80:A5:89:77:88:99", "iRobot Roomba"),
            ("samsung-tv-living", "00:7C:2D:AA:BB:CC", "Samsung Smart TV"),
            ("raspberrypi", "B8:27:EB:12:34:56", "Raspberry Pi"),
            ("ESP8266-sensor", "2C:3A:E8:11:22:33", "ESP8266"),
        ],
        ids=[
            "echo-dot",
            "hue-bridge",
            "nest-thermostat",
            "ring-doorbell",
            "roomba",
            "samsung-tv",
            "raspberry-pi",
            "esp8266",
        ],
    )
    def test_device_identification(self, hostname, mac, expected):
        match = iot_database.identify_device(hostname=hostname, mac_address=mac)

        assert match is not None, f"Should identify device: {hostname} ({mac})"
        assert (
            expected.lower() in f"{match.device.brand} {match.device.model}".lower()
        ), f"Expected '{expected}' in '{match.device.brand} {match.device.model}'"
        assert match.confidence > 0, "Confidence should be positive"
        assert match.device.category, "Category should not be empty"
        assert match.device.risk_level, "Risk level should not be empty"

    @pytest.mark.parametrize(
        "mac,expected_vendor",
        [
            ("FC:A1:83:12:34:56", "amazon"),
            ("30:FD:38:AA:BB:CC", "google"),
            ("D0:03:4B:11:22:33", "apple"),
            ("B8:27:EB:44:55:66", "raspberry"),
            ("50:C7:BF:77:88:99", "tp-link"),
        ],
        ids=["amazon", "google", "apple", "raspberry-pi", "tp-link"],
    )
    def test_mac_vendor_lookup(self, mac, expected_vendor):
        vendor = iot_database.get_vendor_by_mac(mac)

        assert vendor is not None, f"Should find vendor for MAC {mac}"
        assert (
            expected_vendor.lower() in vendor.lower()
        ), f"Expected '{expected_vendor}' in vendor '{vendor}'"

    def test_database_statistics(self):
        stats = iot_database.get_statistics()

        assert stats["total_devices"] > 0, "Database should have devices"
        assert stats["categories"] > 0, "Database should have categories"
        assert stats["brands"] > 0, "Database should have brands"
        assert stats["mac_vendors"] > 0, "Database should have MAC vendors"
        assert len(stats["devices_by_risk"]) > 0, "Should have risk level breakdown"
        assert len(stats["devices_by_category"]) > 0, "Should have category breakdown"


@pytest.mark.unit
class TestIoTDatabaseConsistency:

    @pytest.fixture(scope="class")
    def raw_data(self):
        db_path = (
            Path(__file__).parent.parent
            / "router"
            / "api"
            / "data"
            / "iot_devices.json"
        )
        with open(db_path, encoding="utf-8") as f:
            return json.load(f)

    def test_mac_oui_format(self, raw_data):
        oui_re = re.compile(r"^[0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2}$")
        invalid = []
        for cat_key, cat_data in raw_data["categories"].items():
            for dev in cat_data["devices"]:
                for oui in dev.get("mac_oui", []):
                    if not oui_re.match(oui):
                        invalid.append(f"{dev['brand']} {dev['model']}: {oui}")
        assert not invalid, f"Invalid MAC OUI format: {invalid}"

    def test_device_mac_oui_in_vendors(self, raw_data):
        vendor_ouis = {k for k in raw_data["mac_vendors"] if not k.startswith("_")}
        missing = []
        for cat_key, cat_data in raw_data["categories"].items():
            for dev in cat_data["devices"]:
                for oui in dev.get("mac_oui", []):
                    if oui not in vendor_ouis:
                        missing.append(f"{dev['brand']} {dev['model']}: {oui}")
        assert not missing, f"MAC OUIs not in mac_vendors: {missing}"

    def test_risk_levels_valid(self, raw_data):
        valid_levels = {"low", "medium", "high"}
        for cat_key, cat_data in raw_data["categories"].items():
            level = cat_data.get("risk_level")
            assert (
                level in valid_levels
            ), f"Category '{cat_key}' has invalid risk_level: {level}"

    def test_no_comment_keys_in_mac_vendors_loaded(self):
        for key in iot_database.mac_vendors:
            assert not key.startswith(
                "_"
            ), f"_comment key loaded into mac_vendors: {key}"

    def test_no_description_key_in_overrides_loaded(self):
        assert "_description" not in iot_database.vendor_type_overrides

    def test_required_device_fields(self, raw_data):
        for cat_key, cat_data in raw_data["categories"].items():
            for i, dev in enumerate(cat_data["devices"]):
                assert "brand" in dev, f"{cat_key}[{i}] missing 'brand'"
                assert "model" in dev, f"{cat_key}[{i}] missing 'model'"
                assert "patterns" in dev, f"{cat_key}[{i}] missing 'patterns'"
                assert "mac_oui" in dev, f"{cat_key}[{i}] missing 'mac_oui'"

    def test_metadata_has_schema_version(self, raw_data):
        assert "schema_version" in raw_data["metadata"]
