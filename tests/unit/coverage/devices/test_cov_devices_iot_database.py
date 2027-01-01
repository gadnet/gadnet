from __future__ import annotations

import io

import pytest

from api.devices import iot_database as iot_module
from api.devices.iot_database import (
    IoTDatabase,
    IoTDevice,
    _is_locally_administered,
    keyword_names_hostname,
)


@pytest.fixture
def isolated_cache(monkeypatch):
    monkeypatch.setattr(iot_module, "_pattern_cache", iot_module._pattern_cache)
    monkeypatch.setattr(
        iot_module, "_pattern_cache_hash", iot_module._pattern_cache_hash
    )


def _dev(brand, model, category, patterns=(), ouis=(), risk="medium"):
    return IoTDevice(
        brand=brand,
        model=model,
        category=category,
        patterns=list(patterns),
        mac_oui=list(ouis),
        risk_level=risk,
    )


def _bare_db(devices=None, **attrs):
    db = IoTDatabase.__new__(IoTDatabase)
    db.devices = devices or {}
    db.mac_vendors = {}
    db.oui_vendors = {}
    db.security_profiles = {}
    db.vendor_type_overrides = {}
    db.hostname_brand_patterns = {}
    db.nic_is_device_vendor = set()
    db.external_nic_vendors = set()
    db.os_brand_keywords = {}
    db.compiled_patterns = {}
    db._compiled_patterns_by_device = {}
    db._oui_index = {}
    db._brand_index = {}
    for key, value in attrs.items():
        setattr(db, key, value)
    return db


class TestModuleHelpers:
    def test_empty_keyword_names_nothing(self):
        assert keyword_names_hostname("", ["shelly"]) is False
        assert keyword_names_hostname("shelly", ["shellyplus1pm", "a1"]) is True

    def test_locally_administered_bit(self):
        assert _is_locally_administered("02AABBCCDDEE") is True
        assert _is_locally_administered("00AABBCCDDEE") is False
        assert _is_locally_administered("ZZAABB") is False


class TestLoadFailures:
    @pytest.mark.parametrize(
        "opener",
        [
            "missing",
            "malformed",
            "schema",
        ],
    )
    def test_bad_catalogue_leaves_empty_database(
        self, monkeypatch, isolated_cache, opener
    ):
        def _open(path, *args, **kwargs):
            if opener == "missing":
                raise FileNotFoundError(path)
            return io.StringIO("{" if opener == "malformed" else "{}")

        monkeypatch.setattr(iot_module, "open", _open, raising=False)
        db = IoTDatabase()
        assert db.devices == {}
        assert db.mac_vendors == {}
        assert db.compiled_patterns == {}
        assert db.identify_device(hostname="shelly-1") is None


class TestPatternCache:
    def test_second_compile_reuses_module_cache(self, isolated_cache):
        devices = {"smart_plugs_switches": [_dev("Shelly", "Plug", "x", ["shelly"])]}
        first = _bare_db(devices)
        first._compile_patterns()
        second = _bare_db(devices)
        second._compile_patterns()
        assert second.compiled_patterns is first.compiled_patterns
        assert len(first.compiled_patterns) == 1


class TestMatching:
    def _db(self):
        roku = _dev("Roku", "Ultra", "entertainment", ["roku"])
        tv = _dev("Samsung", "Smart TV", "entertainment")
        plug = _dev("Acme", "Plug Mini", "smart_plugs_switches", ["acmeplug"])
        db = _bare_db({"entertainment": [roku, tv], "smart_plugs_switches": [plug]})
        db.compiled_patterns = {}
        db._compiled_patterns_by_device = {}
        return db, roku, tv, plug

    def test_user_agent_match(self):
        db, roku, tv, _ = self._db()
        match = db.identify_device(user_agent="Mozilla/5.0 (SMART-TV; Tizen 6.0)")
        assert match.device is tv
        assert match.match_type == "user_agent"
        assert match.confidence == 0.6
        assert db._match_user_agent("Roku/DVP-9.10")[0].device is roku
        assert db._match_user_agent("curl/8") == []

    def test_short_mac_has_no_oui_match(self):
        db, *_ = self._db()
        assert db._match_mac_oui("aa:bb") == []
        assert db.get_vendor_by_mac("aa:bb") is None

    def test_confidence_falls_back_to_raw_patterns(self):
        db, *_ = self._db()
        plug = _dev("Zeta", "Plug Mini", "x", ["acmeplug", "plug-mini"])
        hostname = "acmeplug-plug-mini-1234"
        confidence = db._calculate_hostname_confidence(hostname, None, plug)
        assert confidence == pytest.approx(0.5 + 0.15 + 0.1 + 0.05)


class TestVendorHelpers:
    def test_brand_from_os(self):
        db = _bare_db(os_brand_keywords={"apple": "Apple", "android": "Google"})
        assert db.get_brand_from_os("") is None
        assert db.get_brand_from_os("Apple iOS 17") == "Apple"
        assert db.get_brand_from_os("Linux 6.1") is None

    def test_vendor_type_overrides(self):
        db = _bare_db(
            vendor_type_overrides={"Hewlett Packard": "printer", "Ring": "camera"}
        )
        assert db.get_vendor_device_type("") is None
        assert db.get_vendor_device_type("Ring") == "camera"
        assert db.get_vendor_device_type("ring") == "camera"
        assert db.get_vendor_device_type("Hewlett Packard Enterprise") == "printer"
        assert db.get_vendor_device_type("Manufacturing") is None

    def test_category_inference(self):
        devices = {
            "security_cameras": [
                _dev("Reolink", "E1", "security_cameras"),
                _dev("Wyze", "Cam", "security_cameras"),
            ],
            "unmapped_category": [_dev("Reolink", "Other", "unmapped_category")],
            "smart_speakers": [_dev("Sonos", "One", "smart_speakers")],
            "entertainment": [_dev("Sonos", "Arc", "entertainment")],
        }
        db = _bare_db(devices)
        assert db.get_vendor_device_type("Reolink") == "camera"
        assert db.get_vendor_device_type("Wyze Labs") == "camera"
        assert db.get_vendor_device_type("Sonos") is None
        assert db.get_vendor_device_type("Zzz") is None

    def test_search_and_statistics(self):
        devices = {
            "sensors": [
                _dev("Aqara", "Door Sensor", "sensors", risk="low"),
                _dev("Xiaomi", "Motion", "sensors", risk="high"),
            ],
            "smart_locks": [_dev("Nuki", "Smart Lock", "smart_locks")],
        }
        db = _bare_db(devices, mac_vendors={"AA:BB:CC": "Aqara"})
        assert [d.model for d in db.search_devices("sensor")] == [
            "Door Sensor",
            "Motion",
        ]
        assert [d.brand for d in db.search_devices("nuki")] == ["Nuki"]
        stats = db.get_statistics()
        assert stats["total_devices"] == 3
        assert stats["brands"] == 3
        assert stats["mac_vendors"] == 1
        assert stats["devices_by_risk"] == {"low": 1, "medium": 1, "high": 1}
        assert stats["devices_by_category"] == {"sensors": 2, "smart_locks": 1}
