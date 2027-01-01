from __future__ import annotations

import pytest
from _cov_devices_helpers import FakeDb

from api.devices import fingerprinting
from api.devices.fingerprinting import (
    DeviceFingerprintManager,
    FingerprintFactors,
    FingerprintVerifyResult,
    _fp_client_hints_enabled,
    _fp_persist_interval_sec,
)


@pytest.fixture
def fdb(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(fingerprinting, "db", db)
    return db


def _boom(*args, **kwargs):
    raise RuntimeError("config not loaded")


class TestConfigKnobs:
    def test_knobs_fail_open(self, monkeypatch):
        monkeypatch.setattr("api.core.config._get_system_value", _boom)
        assert _fp_persist_interval_sec() == 300
        assert _fp_client_hints_enabled() is True


class TestUaFamily:
    @pytest.mark.parametrize(
        ("ua", "expected"),
        [
            ("", "unknown"),
            ("Mozilla/5.0 (Windows NT 10.0) Chrome/120 Edg/120", "Edge/Windows"),
            ("Mozilla/5.0 (X11; Linux x86_64; rv:120) Firefox/120", "Firefox/Linux"),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 14) Version/17 Safari/605",
                "Safari/macOS",
            ),
            ("Mozilla/5.0 (iPhone; CPU iPhone OS 17) Safari/604", "Safari/iOS"),
            ("Opera/9.80 (Android 4.1)", "Opera/Android"),
            ("curl/8.0", "unknown/unknown"),
        ],
    )
    def test_families(self, ua, expected):
        assert FingerprintFactors._extract_ua_family(ua) == expected

    def test_language(self):
        assert FingerprintFactors._extract_primary_language("") == "unknown"
        assert FingerprintFactors._extract_primary_language("*;q=0.5") == "unknown"
        assert FingerprintFactors._extract_primary_language("PL-pl,en") == "pl"


def _factors(**kw):
    base = {
        "ua_family": "Chrome/Windows",
        "display_class": "large",
        "timezone_offset": 60,
        "lang_primary": "pl",
        "encoding_hash": "enc1",
    }
    base.update(kw)
    return FingerprintFactors(**base)


class TestRegisterAndVerify:
    async def test_register_dual_writes_and_records_history(self, fdb):
        mgr = DeviceFingerprintManager()
        fp = await mgr.register_fingerprint(
            "uuid-0001", _factors(), "192.168.1.5", certificate_serial="SER1"
        )
        assert fdb.kv["device_fp:device:uuid-0001"]["fingerprint_hash"] == (
            fp.fingerprint_hash
        )
        assert fdb.kv["device_fp:SER1"]["display_class"] == "large"
        history = fdb.kv["device_fp_history:uuid-0001"]
        assert history[0]["changed_factors"] == ["initial_registration"]

    async def test_verify_falls_back_to_certificate_key(self, fdb):
        mgr = DeviceFingerprintManager()
        await mgr.register_fingerprint("u-old", _factors(), certificate_serial="SER2")
        result = await mgr.verify_fingerprint(
            "u-new", _factors(), certificate_serial="SER2"
        )
        assert result == (FingerprintVerifyResult.MATCH, 1.0)
        assert fdb.kv["device_fp:SER2"]["hit_count"] == 2

    async def test_verify_without_record_is_new_device(self, fdb):
        result = await DeviceFingerprintManager().verify_fingerprint(
            "nobody", _factors(), certificate_serial="NOPE"
        )
        assert result == (FingerprintVerifyResult.NEW_DEVICE, 0.0)

    async def test_partial_changes_are_scored(self, fdb):
        mgr = DeviceFingerprintManager()
        await mgr.register_fingerprint("u1", _factors())
        result, confidence = await mgr.verify_fingerprint(
            "u1", _factors(timezone_offset=150)
        )
        assert result == FingerprintVerifyResult.PARTIAL_MATCH
        assert confidence == pytest.approx(0.875)
        history = fdb.kv["device_fp_history:u1"]
        assert history[-1]["changed_factors"] == ["timezone_partial"]
        stored = await mgr.get_fingerprint("u1")
        assert mgr._calculate_confidence(stored, _factors(encoding_hash="enc2")) == (
            0.9,
            ["encoding"],
        )

    async def test_mismatch_triggers_stepup(self, fdb):
        mgr = DeviceFingerprintManager()
        await mgr.register_fingerprint("u2", _factors())
        changed = _factors(
            ua_family="Safari/iOS",
            lang_primary="de",
            timezone_offset=-300,
            display_class="small",
        )
        result, confidence = await mgr.verify_fingerprint("u2", changed)
        assert result == FingerprintVerifyResult.MISMATCH
        assert confidence == pytest.approx(0.1)
        assert fdb.kv["device_fp_history:u2"][-1]["action_taken"] == "stepup_auth"
        assert await mgr.requires_stepup_auth("u2", changed) is True

    async def test_stepup_not_needed_for_new_or_matching_device(self, fdb):
        mgr = DeviceFingerprintManager()
        assert await mgr.requires_stepup_auth("fresh", _factors()) is False
        await mgr.register_fingerprint("u3", _factors())
        assert await mgr.requires_stepup_auth("u3", _factors()) is False
        partial = _factors(lang_primary="en")
        assert await mgr.requires_stepup_auth("u3", partial) is False

    async def test_corrupt_record_reports_error(self, fdb):
        fdb.kv["device_fp:device:bad"] = {"fingerprint_hash": "x"}
        result = await DeviceFingerprintManager().verify_fingerprint("bad", _factors())
        assert result == (FingerprintVerifyResult.ERROR, 0.0)

    async def test_history_keeps_last_fifty(self, fdb):
        fdb.kv["device_fp_history:u4"] = [{"n": i} for i in range(50)]
        await DeviceFingerprintManager()._record_change("u4", "a", "b", ["x"])
        history = fdb.kv["device_fp_history:u4"]
        assert len(history) == 50
        assert history[0] == {"n": 1}
        assert history[-1]["new_fingerprint_hash"] == "b"
