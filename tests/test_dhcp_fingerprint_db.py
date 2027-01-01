from __future__ import annotations

import json

import pytest

from api.devices import dhcp_fingerprint_db as fpdb
from api.devices.dhcp_fingerprint_db import (
    SOURCE_NMAP,
    SOURCE_PARAM_LIST,
    SOURCE_VENDOR_CLASS,
    DhcpFingerprintDatabase,
    apply_fingerprint_hints,
    lookup,
)


class TestShippedTable:
    def test_loads_and_has_version(self):
        db = DhcpFingerprintDatabase()
        db._ensure_loaded()
        assert db.version == 1
        assert db.vendor_class_prefixes and db.param_lists and db.param_list_prefixes

    def test_checksum_sidecar_matches(self):
        import hashlib
        from pathlib import Path

        data = Path("router/api/data/dhcp_fingerprints.json")
        sidecar = Path("router/api/data/checksums/dhcp_fingerprints.json.sha256")
        expected = sidecar.read_text(encoding="utf-8").split()[0]
        assert hashlib.sha256(data.read_bytes()).hexdigest() == expected

    @pytest.mark.parametrize(
        ("vendor_class", "param_list", "os_prefix", "device_type"),
        [
            (
                "MSFT 5.0",
                "1,3,6,15,31,33,43,44,46,47,119,121,249,252",
                "Windows",
                "desktop",
            ),
            ("android-dhcp-14", "1,3,6,15,26,28,51,58,59,43", "Android", "mobile"),
            (None, "1,121,3,6,15,119,252", "iOS", "mobile"),
            (None, "1,121,3,6,15,119,252,95,44,46", "macOS", "desktop"),
            ("Hewlett-Packard JetDirect", None, "Printer", "printer"),
            ("PS5", None, "PlayStation", "console"),
            ("udhcp 1.36.1", None, "Linux (embedded)", "iot"),
        ],
    )
    def test_mainstream_shapes(self, vendor_class, param_list, os_prefix, device_type):
        hint = lookup(vendor_class, param_list)
        assert hint is not None
        assert hint.os and hint.os.startswith(os_prefix)
        assert hint.device_type == device_type
        assert 0 < hint.confidence <= 1

    def test_exact_param_list_beats_vendor_class(self):
        hint = lookup("android-dhcp-14", "1,3,6,15,31,33,43,44,46,47,119,121,249,252")
        assert hint is not None and hint.source == SOURCE_PARAM_LIST
        assert hint.os == "Windows"

    def test_vendor_class_is_case_insensitive_and_longest_wins(self):
        short = lookup("msft", None)
        long = lookup("MSFT 5.0", None)
        assert short is not None and long is not None
        assert long.confidence > short.confidence
        assert lookup("  Msft 5.0  ", None) == long

    def test_param_list_prefix_fallback(self):
        hint = lookup(None, "1,121,3,6,15,119,252,200,201")
        assert hint is not None
        assert hint.source == fpdb.SOURCE_PARAM_LIST_PREFIX
        assert hint.brand == "Apple"

    def test_prefix_needs_comma_boundary(self):
        assert lookup(None, "1,3,6,15,26,28,51,58,590") is None

    def test_unknown_returns_none(self):
        assert lookup(None, None) is None
        assert lookup("", "") is None
        assert lookup("zzz-no-such-client", "250,251") is None


class TestLoaderRobustness:
    def test_missing_file_yields_empty_tables(self, tmp_path):
        db = DhcpFingerprintDatabase(tmp_path / "nope.json")
        assert db.lookup("MSFT 5.0", None) is None

    def test_corrupt_file_yields_empty_tables(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text("{not json", encoding="utf-8")
        db = DhcpFingerprintDatabase(path)
        assert db.lookup("MSFT 5.0", None) is None

    def test_unknown_device_type_entry_is_rejected(self, tmp_path):
        path = tmp_path / "t.json"
        path.write_text(
            json.dumps(
                {
                    "vendor_class_prefixes": {
                        "_comment": "ignored",
                        "good": {"os": "X", "device_type": "printer"},
                        "bad": {"os": "Y", "device_type": "toaster"},
                        "typed-only": {"device_type": "TV", "confidence": "0.9"},
                    },
                    "param_lists": {"1,2,3": {"os": "Z", "confidence": 5}},
                }
            ),
            encoding="utf-8",
        )
        db = DhcpFingerprintDatabase(path)
        assert db.lookup("good-client", None) is not None
        assert db.lookup("bad-client", None) is None
        typed = db.lookup("typed-only", None)
        assert (
            typed is not None and typed.device_type == "tv" and typed.confidence == 0.9
        )
        clamped = db.lookup(None, "1,2,3")
        assert clamped is not None and clamped.confidence == 1.0


class TestApplyFingerprintHints:
    def test_fills_unknown_fields_only(self):
        record = {
            "device_type": "unknown",
            "vendor": None,
            "fingerprint": {"dhcp_vendor_class": "Hewlett-Packard JetDirect"},
        }
        assert apply_fingerprint_hints(record) is True
        assert record["device_type"] == "printer"
        assert record["vendor"] == "HP"
        assert record["os"] == "Printer firmware"
        assert record["identity_source"] == SOURCE_VENDOR_CLASS
        assert record["identity_confidence"] == 0.95

    def test_never_downgrades_known_type_or_vendor(self):
        record = {
            "device_type": "camera",
            "vendor": "Hikvision",
            "fingerprint": {"dhcp_vendor_class": "udhcp 1.30"},
        }
        apply_fingerprint_hints(record)
        assert record["device_type"] == "camera"
        assert record["vendor"] == "Hikvision"
        assert record["os"] == "Linux (embedded)"

    def test_nmap_os_outranks_dhcp_hint(self):
        record = {
            "device_type": "desktop",
            "os": "Windows 11 Pro",
            "identity_source": SOURCE_NMAP,
            "identity_confidence": 0.97,
            "fingerprint": {"dhcp_vendor_class": "MSFT 5.0"},
        }
        assert apply_fingerprint_hints(record) is False
        assert record["os"] == "Windows 11 Pro"
        assert record["identity_source"] == SOURCE_NMAP

    def test_exact_param_list_upgrades_vendor_class_os(self):
        record = {
            "device_type": "mobile",
            "os": "Android",
            "identity_source": SOURCE_VENDOR_CLASS,
            "identity_confidence": 0.6,
            "fingerprint": {
                "dhcp_vendor_class": "android",
                "dhcp_param_list": "1,3,6,15,26,28,51,58,59,43",
            },
        }
        assert apply_fingerprint_hints(record) is True
        assert record["identity_source"] == SOURCE_PARAM_LIST
        assert record["identity_confidence"] == 0.7

    def test_idempotent(self):
        record = {
            "device_type": "unknown",
            "fingerprint": {"dhcp_vendor_class": "MSFT 5.0"},
        }
        assert apply_fingerprint_hints(record) is True
        assert apply_fingerprint_hints(record) is False

    def test_no_fingerprint_is_noop(self):
        record = {"device_type": "unknown"}
        assert apply_fingerprint_hints(record) is False
        assert record == {"device_type": "unknown"}
