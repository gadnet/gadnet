from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock

import pytest
from _cov_devices_helpers import FakeDb

from api.devices import dhcp_fingerprint_db as fpdb_module
from api.devices import identity, presence, ua_identity
from api.devices.device_fingerprint import compute_dhcp_fingerprint
from api.devices.dhcp_fingerprint_db import (
    DhcpFingerprintDatabase,
    apply_fingerprint_hints,
)
from api.devices.ua_display import _SEP, friendly_from_headers, friendly_user_agent

MAC = "aa:bb:cc:dd:ee:01"


class TestDeviceFingerprint:
    def test_foreign_client_id_is_used(self):
        cid_fp = compute_dhcp_fingerprint(mac=MAC, client_id="ff:00:11:22:33:44:55")
        assert cid_fp is not None and len(cid_fp) == 64
        assert compute_dhcp_fingerprint(mac=None, client_id="ff:00:11:22:33:44:55") == (
            cid_fp
        )
        echo = compute_dhcp_fingerprint(mac=MAC, client_id="01:aa:bb:cc:dd:ee:01")
        assert echo is None
        assert cid_fp == compute_dhcp_fingerprint(
            mac="11:22:33:44:55:66", client_id="FF:00:11:22:33:44:55"
        )


class TestIdentityEdges:
    def test_predicates(self):
        assert identity.is_ip_address("") is False
        assert identity.is_router_generated_hostname(None) is False
        assert identity.is_router_generated_hostname("admin-device") is True
        assert identity.hostname_is_missing(None) is True

    async def test_resolve_identities_skips_empty_and_duplicates(self, monkeypatch):
        db = FakeDb({f"device:{MAC}": {"name": "Kid tablet"}})
        monkeypatch.setattr(identity, "db", db)
        result = await identity.resolve_identities(["", MAC, MAC.upper(), "bad"])
        assert list(result) == [MAC]
        assert result[MAC].name == "Kid tablet"

    async def test_resolve_by_ip_tolerates_store_errors(self, monkeypatch):
        db = FakeDb()
        db.fail_on.add("get")
        monkeypatch.setattr(identity, "db", db)
        assert await identity.resolve_identity_by_ip("192.168.1.5") is None


class TestUaIdentity:
    def test_os_from_headers_edges(self):
        assert ua_identity.os_from_headers({"Accept": "x"}) == ""
        assert ua_identity.os_from_headers({"User-Agent": "curl/8.0"}) == ""

    async def test_record_paths(self, monkeypatch):
        db = FakeDb()
        monkeypatch.setattr(ua_identity, "db", db)
        lookup = AsyncMock(return_value=None)
        monkeypatch.setattr("api.network.utilities.get_mac_from_ip", lookup)
        headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"}
        assert await ua_identity.record_user_agent_os("192.168.1.5", headers) is False
        lookup.assert_awaited_once_with("192.168.1.5", allow_subprocess=False)

        lookup.return_value = MAC
        db.kv[f"device_info:{MAC}"] = {
            "os": "Linux",
            "identity_source": "user_agent",
        }
        assert await ua_identity.record_user_agent_os("192.168.1.5", headers) is False
        assert db.kv[f"ua_os_recorded:{MAC}"] == {"os": "Linux"}

        lookup.side_effect = RuntimeError("arp snapshot missing")
        assert await ua_identity.record_user_agent_os("192.168.1.6", headers) is False

    def test_schedule_without_loop_is_silent(self):
        assert ua_identity.schedule_user_agent_os("1.2.3.4", {}) is None

    async def test_schedule_runs_task(self, monkeypatch):
        recorded = []

        async def _record(ip, headers):
            recorded.append((ip, headers))
            return True

        monkeypatch.setattr(ua_identity, "record_user_agent_os", _record)
        ua_identity.schedule_user_agent_os("1.2.3.4", {"User-Agent": "x"})
        await asyncio.sleep(0)
        assert recorded == [("1.2.3.4", {"User-Agent": "x"})]


class TestUaDisplay:
    @pytest.mark.parametrize(
        ("ua", "expected"),
        [
            (
                "Mozilla/5.0 (X11; CrOS x86_64 15000) Chrome/120",
                ("Chrome 120", "ChromeOS"),
            ),
            ("Mozilla/5.0 (Windows NT 6.1) Firefox/115", ("Firefox 115", "Windows 7")),
            (None, ("Unknown",)),
        ],
    )
    def test_labels(self, ua, expected):
        assert friendly_user_agent(ua) == _SEP.join(expected)

    def test_headers_absent(self):
        assert friendly_from_headers(None) == "Unknown"


class TestDhcpFingerprintDbLoading:
    def _db(self, tmp_path, payload):
        path = tmp_path / "fp.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return DhcpFingerprintDatabase(path)

    def test_non_object_file_loads_nothing(self, tmp_path):
        db = self._db(tmp_path, [1, 2])
        assert db.lookup("MSFT 5.0", "1,3") is None
        assert db.param_lists == {}

    def test_bad_entries_are_skipped(self, tmp_path):
        db = self._db(
            tmp_path,
            {
                "_metadata": {"version": 7},
                "vendor_class_prefixes": {
                    "_comment": {},
                    "notobject": "x",
                    "   ": {"os": "x"},
                    "weird": {"device_type": 5, "confidence": "high", "os": "Weird"},
                    "toaster": {"device_type": "toaster"},
                    "hp": {"device_type": "printer", "confidence": 2},
                },
                "vendor_os_expectations": {"Apple": ["iOS"], "_c": ["x"], "B": "no"},
            },
        )
        db._ensure_loaded()
        assert db.version == 7
        assert set(db.vendor_class_prefixes) == {"weird", "hp"}
        weird = db.vendor_class_prefixes["weird"]
        assert weird.device_type is None
        assert weird.confidence == 0.5
        assert db.vendor_class_prefixes["hp"].confidence == 1.0
        assert db.vendor_os_expectations == {"Apple": ["iOS"]}

        db.vendor_class_prefixes = {}
        db.reload()
        assert set(db.vendor_class_prefixes) == {"weird", "hp"}

    def test_type_only_hint_records_source(self, tmp_path, monkeypatch):
        db = self._db(
            tmp_path,
            {"vendor_class_prefixes": {"hp ": {"device_type": "printer"}}},
        )
        monkeypatch.setattr(fpdb_module, "dhcp_fingerprint_db", db)
        record = {"fingerprint": {"dhcp_vendor_class": "HP LaserJet"}}
        assert apply_fingerprint_hints(record) is True
        assert record["device_type"] == "printer"
        assert record["identity_source"] == "dhcp_vendor_class"
        assert record["identity_confidence"] == 0.5


class TestPresence:
    async def test_presence_by_mac(self, monkeypatch):
        monkeypatch.setattr(
            presence.device_manager,
            "get_all_devices",
            AsyncMock(
                return_value=[
                    {"mac_address": "AA:BB:CC:DD:EE:01", "is_online": 1},
                    {"mac_address": None, "is_online": True},
                    {"mac_address": "aa:bb:cc:dd:ee:02"},
                ]
            ),
        )
        assert await presence.presence_by_mac() == {
            MAC: True,
            "aa:bb:cc:dd:ee:02": False,
        }
