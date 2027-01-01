from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_devices_helpers import FakeDb

from api.devices import manager
from api.devices.manager import (
    DeviceInfo,
    DeviceManager,
    _bridge_port_for_mac,
    _keep_identity_while_offline,
    _newest_first,
    hostname_device_type,
    hostname_matches_keywords,
    normalize_connection_type,
)

MAC1 = "aa:bb:cc:dd:ee:01"


@pytest.fixture
def fdb(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(manager, "db", db)
    return db


class FakeIot:

    def __init__(self, **answers):
        self.answers = answers

    def get_vendor_by_mac(self, mac):
        return self.answers.get("vendor_by_mac")

    def is_external_nic_vendor(self, vendor):
        return vendor in self.answers.get("external", ())

    def identify_device(self, hostname=None, mac_address=None, mdns_name=None):
        self.answers.setdefault("identify_calls", []).append(mac_address)
        return self.answers.get("match")

    def get_brand_from_hostname(self, hostname):
        return self.answers.get("brand_from_hostname")

    def is_nic_device_vendor(self, vendor):
        return vendor in self.answers.get("device_vendors", ())

    def get_vendor_device_type(self, vendor):
        return self.answers.get("vendor_types", {}).get(vendor)

    def get_brand_from_os(self, os_name):
        return self.answers.get("brand_from_os")


@pytest.fixture
def iot(monkeypatch):
    fake = FakeIot()
    monkeypatch.setattr("api.devices.iot_database.iot_database", fake)
    return fake


def _match(category, brand, confidence=0.9, match_type="hostname"):
    return SimpleNamespace(
        device=SimpleNamespace(category=category, brand=brand, model="M1"),
        confidence=confidence,
        match_type=match_type,
    )


class TestModuleHelpers:
    def test_newest_first_orders_by_created_at(self):
        pairs = _newest_first(["a", "b", "c"], [{"created_at": "1"}, None, "x"])
        assert [k for k, _ in pairs][0] == "a"

    def test_keep_identity_restores_stored_fields(self):
        device = DeviceInfo(mac_address=MAC1, hostname="unknown", is_online=False)
        _keep_identity_while_offline(
            device,
            {
                "hostname": "nas",
                "vendor": "",
                "device_type": "server",
                "last_seen": "2026-01-01T00:00:00Z",
            },
        )
        assert device.hostname == "nas"
        assert device.device_type == "server"
        assert device.last_seen == datetime(2026, 1, 1, tzinfo=UTC)
        before = device.last_seen
        _keep_identity_while_offline(device, {"last_seen": "garbage"})
        assert device.last_seen == before

    @pytest.mark.parametrize(
        ("ctype", "iface", "expected"),
        [
            ("ethernet", "br-lan", "unknown"),
            ("wifi", None, "wifi"),
            ("certificate", "wlan0", "wifi"),
            ("certificate", "eth1", "ethernet"),
            ("certificate", "enp3s0", "ethernet"),
            (None, None, "unknown"),
        ],
    )
    def test_normalize_connection_type(self, ctype, iface, expected):
        assert normalize_connection_type(ctype, iface) == expected

    @pytest.mark.parametrize(
        ("hostname", "expected"),
        [
            ("BRW0123456789AB", "printer"),
            ("living-room-appletv", "media"),
            ("apple-tv", "media"),
            ("michals-macbook", "laptop"),
            ("ap", "router"),
            ("github-runner", None),
            (None, None),
        ],
    )
    def test_hostname_device_type(self, hostname, expected):
        assert hostname_device_type(hostname) == expected

    def test_keyword_short_tokens_need_whole_match(self):
        assert hostname_matches_keywords("my-cam-1", ["cam"]) is True
        assert hostname_matches_keywords("camden-laptop", ["cam"]) is False
        assert hostname_matches_keywords("", ["cam"]) is False


def _fdb_entry(mac, port, is_local=0):
    raw = bytes.fromhex(mac.replace(":", ""))
    return raw + bytes([port & 0xFF, is_local, 0, 0, 0, 0, port >> 8, 0, 0, 0])


class TestBridgePort:
    def test_reads_learned_port(self, tmp_path, monkeypatch):
        monkeypatch.setattr(manager, "_SYS_CLASS_NET", tmp_path)
        bridge = tmp_path / "br-lan"
        for name, port in (("eth1", "0x1"), ("wlan0", "0x2"), ("bad", "zz")):
            (bridge / "brif" / name).mkdir(parents=True)
            (bridge / "brif" / name / "port_no").write_text(port)
        (bridge / "brforward").write_bytes(
            _fdb_entry("aa:bb:cc:dd:ee:99", 1, is_local=1)
            + _fdb_entry("aa:bb:cc:dd:ee:02", 1)
            + _fdb_entry(MAC1, 2)
        )
        assert _bridge_port_for_mac("br-lan", MAC1) == "wlan0"
        assert _bridge_port_for_mac("br-lan", "aa:bb:cc:dd:ee:02") == "eth1"
        assert _bridge_port_for_mac("br-lan", "aa:bb:cc:dd:ee:99") is None
        assert _bridge_port_for_mac("br-lan", "aa:bb:cc:dd:ee:77") is None

    def test_rejects_bad_input_and_missing_bridge(self, tmp_path, monkeypatch):
        monkeypatch.setattr(manager, "_SYS_CLASS_NET", tmp_path)
        assert _bridge_port_for_mac("br-lan", "zz:zz") is None
        assert _bridge_port_for_mac("br-lan", "aa:bb:cc") is None
        assert _bridge_port_for_mac("../x", MAC1) is None
        assert _bridge_port_for_mac("br-none", MAC1) is None


class TestNormalizeVendor:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            (None, None),
            ("Unknown", None),
            ("Apple, Inc.", "Apple"),
            ("Edimax Technology Co. Ltd.", "Edimax"),
            ("Espressif Inc.", "Espressif"),
            ("Acme Widgets GmbH", "Acme Widgets"),
            ("Zyxel", "Zyxel"),
        ],
    )
    def test_cases(self, raw, expected):
        assert DeviceManager._normalize_vendor(raw) == expected


class TestClassifyDevice:
    async def test_oui_fallback_and_catalogue_match(self, monkeypatch, fdb, iot):
        monkeypatch.setattr(
            "api.infrastructure.validation.validation_utils.ValidationUtils."
            "validate_mac_address_with_oui",
            lambda mac, warn_unknown_vendor=True: {"vendor": "Signify B.V."},
        )
        iot.answers["match"] = _match("lighting", "Philips Hue")
        result = await DeviceManager()._classify_device("hue-bridge", MAC1)
        assert result[1] == "Philips Hue"
        assert result[2] == "Philips Hue"

    async def test_bare_oui_hit_ignored_for_personal_hostname(self, fdb, iot):
        iot.answers.update(
            vendor_by_mac="Apple, Inc.",
            match=_match("speaker", "Apple", match_type="mac_oui"),
            device_vendors=("Apple",),
        )
        result = await DeviceManager()._classify_device("michals-macbook", MAC1)
        assert result == ("laptop", "Apple", "Apple")

    async def test_external_adapter_withheld_and_lease_hostname_used(
        self, monkeypatch, fdb, iot
    ):
        iot.answers.update(
            vendor_by_mac="Realtek Semiconductor Corp.",
            external=("Realtek",),
            vendor_types={"Realtek": "router"},
        )
        fdb.kv[f"dhcp_lease:{MAC1}"] = {"hostname": "desk-pc"}
        dm = DeviceManager()
        monkeypatch.setattr(dm, "_dhcp_type_hint", AsyncMock(return_value=None))
        result = await dm._classify_device("unknown", MAC1)
        assert iot.answers["identify_calls"] == [None]
        assert result == ("unknown", None, "Realtek")

    async def test_dhcp_os_veto_keeps_brand_empty(self, monkeypatch, fdb, iot):
        iot.answers.update(vendor_by_mac="Apple, Inc.", device_vendors=("Apple",))
        dm = DeviceManager()
        monkeypatch.setattr(dm, "_dhcp_os_contradicts", AsyncMock(return_value=True))
        hint = SimpleNamespace(device_type="desktop", brand="Microsoft")
        monkeypatch.setattr(dm, "_dhcp_type_hint", AsyncMock(return_value=hint))
        assert await dm._classify_device("unknown", MAC1) == (
            "desktop",
            "Microsoft",
            "Apple",
        )

    async def test_vendor_table_type(self, monkeypatch, fdb, iot):
        iot.answers.update(
            vendor_by_mac="Roku, Inc.",
            device_vendors=("Roku",),
            vendor_types={"Roku": "media"},
        )
        dm = DeviceManager()
        monkeypatch.setattr(dm, "_dhcp_type_hint", AsyncMock(return_value=None))
        monkeypatch.setattr(dm, "_dhcp_os_contradicts", AsyncMock(return_value=False))
        assert await dm._classify_device("unknown", MAC1) == ("media", "Roku", "Roku")

    async def test_nmap_fallback(self, monkeypatch, fdb, iot):
        iot.answers.update(vendor_by_mac="Obscure Co", brand_from_os="Linux Inc")
        dm = DeviceManager()
        monkeypatch.setattr(dm, "_dhcp_type_hint", AsyncMock(return_value=None))
        scan = SimpleNamespace(device_type_nmap="server", os_detection="Linux 6")
        monkeypatch.setattr(
            "api.devices.scanner.nmap_scanner.get_scan_results",
            AsyncMock(return_value=scan),
        )
        assert await dm._classify_device("unknown", MAC1) == (
            "server",
            "Linux Inc",
            "Obscure Co",
        )

    async def test_nmap_error_yields_unknown(self, monkeypatch, fdb, iot):
        fdb.fail_on.add("get")
        dm = DeviceManager()
        monkeypatch.setattr(dm, "_dhcp_type_hint", AsyncMock(return_value=None))
        monkeypatch.setattr(
            "api.devices.scanner.nmap_scanner.get_scan_results",
            AsyncMock(side_effect=RuntimeError("no nmap")),
        )
        assert await dm._classify_device("unknown", MAC1) == ("unknown", None, None)


class TestDhcpHints:
    async def test_type_hint_reads_stored_fingerprint(self, monkeypatch, fdb):
        seen = []

        def _lookup(vc, pl):
            seen.append((vc, pl))
            return SimpleNamespace(device_type="printer", confidence=0.9)

        monkeypatch.setattr("api.devices.dhcp_fingerprint_db.lookup", _lookup)
        fdb.kv[f"device_info:{MAC1}"] = {
            "fingerprint": {"dhcp_vendor_class": "HP", "dhcp_param_list": "1,3"}
        }
        dm = DeviceManager()
        hint = await dm._dhcp_type_hint(MAC1)
        assert hint.device_type == "printer"
        assert seen == [("HP", "1,3")]
        assert await dm._dhcp_type_hint("aa:bb:cc:dd:ee:09") is None

    async def test_weak_or_failing_hints_are_dropped(self, monkeypatch, fdb):
        monkeypatch.setattr(
            "api.devices.dhcp_fingerprint_db.lookup",
            lambda vc, pl: SimpleNamespace(device_type="mobile", confidence=0.3),
        )
        dm = DeviceManager()
        assert await dm._dhcp_type_hint(None, "android-dhcp-14") is None
        fdb.fail_on.add("get")
        assert await dm._dhcp_type_hint(MAC1) is None

    async def test_os_contradiction_paths(self, monkeypatch, fdb):
        calls = []

        def _contradicts(vendor, os_name):
            calls.append((vendor, os_name))
            return os_name == "Windows"

        monkeypatch.setattr(
            "api.devices.dhcp_fingerprint_db.contradicts_vendor", _contradicts
        )
        monkeypatch.setattr(
            "api.devices.dhcp_fingerprint_db.lookup",
            lambda vc, pl: SimpleNamespace(os="Windows") if vc else None,
        )
        dm = DeviceManager()
        assert await dm._dhcp_os_contradicts(None, "Apple") is False
        assert await dm._dhcp_os_contradicts(MAC1, "Apple") is False
        fdb.kv[f"device_info:{MAC1}"] = {"os": "macOS"}
        assert await dm._dhcp_os_contradicts(MAC1, "Apple") is False
        fdb.kv[f"device_info:{MAC1}"] = {"fingerprint": {"dhcp_vendor_class": "MSFT"}}
        assert await dm._dhcp_os_contradicts(MAC1, "Apple") is True
        fdb.kv[f"device_info:{MAC1}"] = {"fingerprint": {}, "os": "iOS"}
        assert await dm._dhcp_os_contradicts(MAC1, "Apple") is False
        assert calls[-1] == ("Apple", "iOS")
        fdb.fail_on.add("get")
        assert await dm._dhcp_os_contradicts(MAC1, "Apple") is False


class TestVendorMismatch:
    @pytest.mark.parametrize(
        ("vendor", "nic", "previous", "iface", "expected"),
        [
            (None, None, None, None, None),
            ("Apple", "Apple", None, None, None),
            ("Apple", "Realtek", ["Apple"], None, "suspicious"),
            (None, "Edimax", None, None, "normal"),
            (None, "Intel", None, "enx001122", "normal"),
            ("Dell", "Intel", None, "eth0", "normal"),
            (None, "Intel", None, None, "info"),
        ],
    )
    def test_cases(self, iot, vendor, nic, previous, iface, expected):
        iot.answers["external"] = ("Edimax",)
        assert (
            DeviceManager._classify_vendor_mismatch(vendor, nic, previous, iface)
            == expected
        )


class TestStoreDeviceInfo:
    @pytest.fixture
    def notify(self, monkeypatch):
        mock = AsyncMock()
        monkeypatch.setattr("api.admin.routes.websocket.notify_device_change", mock)
        return mock

    async def test_merge_preserves_stored_identity(self, monkeypatch, fdb, notify):
        fdb.kv[f"device_info:{MAC1}"] = {
            "mac_address": MAC1,
            "hostname": "michals-laptop",
            "vendor": "Dell",
            "nic_vendor": "Intel",
            "mdns_name": "laptop.local",
            "hostname_source": "mdns",
            "device_type": "laptop",
            "device_type_manual": True,
            "connection_type": "wifi",
            "connection_interface": "wlan0",
            "first_seen": "2025-01-01T00:00:00+00:00",
            "previous_nic_vendors": ["Broadcom"],
            "is_online": False,
            "os": "Windows",
        }
        device = DeviceInfo(
            mac_address=MAC1,
            ip_address="192.168.1.10",
            hostname="android-1a2b",
            nic_vendor="Realtek",
            device_type="unknown",
        )
        dm = DeviceManager()
        monkeypatch.setattr(dm, "_fingerprint_collection_enabled", lambda: False)
        await dm._store_device_info(device)
        stored = fdb.kv[f"device_info:{MAC1}"]
        assert stored["hostname"] == "michals-laptop"
        assert stored["vendor"] == "Dell"
        assert stored["mdns_name"] == "laptop.local"
        assert stored["hostname_source"] == "mdns"
        assert stored["device_type"] == "laptop"
        assert stored["connection_type"] == "wifi"
        assert stored["connection_interface"] == "wlan0"
        assert stored["first_seen"] == "2025-01-01T00:00:00+00:00"
        assert stored["previous_nic_vendors"] == ["Broadcom", "Intel"]
        assert stored["os"] == "Windows"
        assert f"device_info:{MAC1}" in fdb.sets["index:device_info"]
        assert f"device_info:{MAC1}" in fdb.zsets["index:device_info:by_last_seen"]
        assert notify.await_args.args[0] == "device_updated"
        assert notify.await_args.args[2]["is_online"] is True

    async def test_offline_tick_keeps_name_and_lease_fallback(self, monkeypatch, fdb):
        fdb.kv[f"device_info:{MAC1}"] = {
            "mac_address": MAC1,
            "hostname": "192.168.1.10",
            "device_type": "printer",
            "is_online": False,
        }
        fdb.kv[f"dhcp_lease:{MAC1}"] = {"hostname": "office-printer"}
        device = DeviceInfo(
            mac_address=MAC1, ip_address="192.168.1.10", is_online=False
        )

        def _hints(data):
            raise RuntimeError("hint db missing")

        monkeypatch.setattr(
            "api.devices.dhcp_fingerprint_db.apply_fingerprint_hints", _hints
        )
        await DeviceManager()._store_device_info(device)
        stored = fdb.kv[f"device_info:{MAC1}"]
        assert stored["hostname"] == "office-printer"
        assert stored["device_type"] == "printer"

    async def test_lease_lookup_failure_and_store_failure(self, monkeypatch, fdb):
        device = DeviceInfo(mac_address=MAC1)
        original_get = fdb.get

        async def _get(key, default=None):
            if key.startswith("dhcp_lease:"):
                raise RuntimeError("lease store")
            return await original_get(key, default)

        monkeypatch.setattr(fdb, "get", _get)
        await DeviceManager()._store_device_info(device)
        assert fdb.kv[f"device_info:{MAC1}"]["hostname"] == "unknown"

        fdb.fail_on.add("set")
        await DeviceManager()._store_device_info(DeviceInfo(mac_address=MAC1))
        assert fdb.kv[f"device_info:{MAC1}"]["hostname"] == "unknown"

    def test_fingerprint_flag_fails_open(self, monkeypatch):
        def _boom():
            raise RuntimeError("config not ready")

        monkeypatch.setattr(manager, "get_config", _boom)
        assert DeviceManager._fingerprint_collection_enabled() is True
