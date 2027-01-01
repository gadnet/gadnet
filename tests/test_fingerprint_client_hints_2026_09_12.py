from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest

from api.devices.fingerprinting import (
    FP_SCHEMA_CLIENT_HINTS,
    FP_SCHEMA_LEGACY,
    HEADER_DISPLAY_HINT,
    HEADER_TIMEZONE_HINT,
    DeviceFingerprint,
    DeviceFingerprintManager,
    DisplayClass,
    FingerprintFactors,
    FingerprintVerifyResult,
)

_BASE_HEADERS = {
    "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/141.0.0.0",
    "accept-language": "pl-PL,pl;q=0.9",
    "accept-encoding": "gzip, deflate, br",
}


def _headers(**extra: str) -> dict[str, str]:
    return {**_BASE_HEADERS, **extra}


def test_hints_are_parsed_when_present():
    factors = FingerprintFactors.from_request_headers(
        _headers(**{HEADER_DISPLAY_HINT: "xlarge", HEADER_TIMEZONE_HINT: "120"})
    )

    assert factors.display_class is DisplayClass.XLARGE
    assert factors.timezone_offset == 120


def test_a_request_without_hints_is_unchanged_from_before():
    factors = FingerprintFactors.from_request_headers(_headers())

    assert factors.display_class is None
    assert factors.timezone_offset is None
    assert factors.lang_primary == "pl"
    assert factors.encoding_hash is not None


@pytest.mark.parametrize("raw", ["bogus", "", "UNKNOWN", "unknown", "1024", None])
def test_unusable_display_hints_become_no_opinion(raw):
    assert FingerprintFactors._parse_display_hint(raw) is None  # noqa: SLF001


@pytest.mark.parametrize("raw", ["841", "-721", "abc", "", "1e3", None])
def test_out_of_range_or_junk_timezone_hints_become_no_opinion(raw):
    assert FingerprintFactors._parse_timezone_hint(raw) is None  # noqa: SLF001


@pytest.mark.parametrize("raw,expected", [("-720", -720), ("840", 840), ("0", 0)])
def test_timezone_range_boundaries_are_accepted(raw, expected):
    assert FingerprintFactors._parse_timezone_hint(raw) == expected  # noqa: SLF001


def test_display_hint_is_case_insensitive():
    assert (
        FingerprintFactors._parse_display_hint("  LARGE ")  # noqa: SLF001
        is DisplayClass.LARGE
    )


def test_kill_switch_makes_the_hints_invisible():
    with patch(
        "api.devices.fingerprinting._fp_client_hints_enabled", return_value=False
    ):
        factors = FingerprintFactors.from_request_headers(
            _headers(**{HEADER_DISPLAY_HINT: "large", HEADER_TIMEZONE_HINT: "120"})
        )

    assert factors.display_class is None
    assert factors.timezone_offset is None


def _row(**overrides) -> dict:
    row = {
        "fingerprint_hash": "abc123",
        "device_uuid": "device-uuid",
        "ua_family_hash": "deadbeefdeadbeef",
        "display_class": "unknown",
        "timezone_offset": 0,
        "lang_primary": "pl",
        "first_seen": "2026-01-01T00:00:00+00:00",
        "last_seen": "2026-01-01T00:00:00+00:00",
    }
    row.update(overrides)
    return row


def test_legacy_placeholders_are_read_back_as_absent():
    record = DeviceFingerprint.from_dict(_row())

    assert record.schema_version == FP_SCHEMA_LEGACY
    assert record.display_class is None
    assert record.timezone_offset is None


def test_a_record_missing_the_factor_keys_does_not_raise():
    minimal = {
        "fingerprint_hash": "abc123",
        "device_uuid": "device-uuid",
        "first_seen": "2026-01-01T00:00:00+00:00",
        "last_seen": "2026-01-01T00:00:00+00:00",
    }

    record = DeviceFingerprint.from_dict(minimal)

    assert record.display_class is None
    assert record.timezone_offset is None


def test_a_v2_record_keeps_a_genuine_utc_offset():
    record = DeviceFingerprint.from_dict(
        _row(
            display_class="large",
            timezone_offset=0,
            schema_version=FP_SCHEMA_CLIENT_HINTS,
        )
    )

    assert record.display_class == "large"
    assert record.timezone_offset == 0


def test_round_trip_preserves_the_schema_marker():
    record = DeviceFingerprint.from_dict(
        _row(
            display_class="small",
            timezone_offset=-480,
            schema_version=FP_SCHEMA_CLIENT_HINTS,
        )
    )

    assert DeviceFingerprint.from_dict(record.to_dict()) == record


def _stored(display, tz, schema) -> DeviceFingerprint:
    return DeviceFingerprint(
        fingerprint_hash="stale",
        device_uuid="device-uuid",
        ua_family_hash="deadbeefdeadbeef",
        display_class=display,
        timezone_offset=tz,
        lang_primary="pl",
        encoding_hash="abc123",
        first_seen=datetime.now(UTC),
        last_seen=datetime.now(UTC),
        schema_version=schema,
    )


def _current(display=DisplayClass.LARGE, tz=120) -> FingerprintFactors:
    return FingerprintFactors(
        ua_family="chrome-windows",
        display_class=display,
        timezone_offset=tz,
        lang_primary="pl",
        encoding_hash="abc123",
    )


@pytest.fixture
def mock_db():
    with patch("api.devices.fingerprinting.db") as handle:
        handle.set = AsyncMock()
        handle.get = AsyncMock(return_value=None)
        yield handle


@pytest.mark.asyncio
async def test_a_legacy_record_learns_the_real_values_once(mock_db):
    manager = DeviceFingerprintManager()
    stored = _stored(None, None, FP_SCHEMA_LEGACY)

    learned = await manager._learn_missing_factors(  # noqa: SLF001
        stored, _current(), "device_fp:device:device-uuid", "CERT123"
    )

    assert learned is True
    assert stored.display_class == "large"
    assert stored.timezone_offset == 120
    assert stored.schema_version == FP_SCHEMA_CLIENT_HINTS
    assert stored.fingerprint_hash != "stale"


@pytest.mark.asyncio
async def test_learning_writes_both_copies_so_they_cannot_drift(mock_db):
    manager = DeviceFingerprintManager()

    await manager._learn_missing_factors(  # noqa: SLF001
        _stored(None, None, FP_SCHEMA_LEGACY),
        _current(),
        "device_fp:device:device-uuid",
        "CERT123",
    )

    written = {call.args[0] for call in mock_db.set.await_args_list}
    assert written == {"device_fp:device:device-uuid", "device_fp:CERT123"}


@pytest.mark.asyncio
async def test_an_unhinted_request_cannot_downgrade_a_learned_record(mock_db):
    manager = DeviceFingerprintManager()
    stored = _stored("large", 120, FP_SCHEMA_CLIENT_HINTS)

    learned = await manager._learn_missing_factors(  # noqa: SLF001
        stored, _current(display=None, tz=None), "device_fp:device:x", None
    )

    assert learned is False
    assert stored.display_class == "large"
    assert stored.timezone_offset == 120
    mock_db.set.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_known_value_is_never_overwritten(mock_db):
    manager = DeviceFingerprintManager()
    stored = _stored("large", 120, FP_SCHEMA_CLIENT_HINTS)

    learned = await manager._learn_missing_factors(  # noqa: SLF001
        stored, _current(display=DisplayClass.SMALL, tz=-480), "k", None
    )

    assert learned is False
    assert stored.display_class == "large"
    mock_db.set.assert_not_awaited()


@pytest.mark.asyncio
async def test_the_kill_switch_also_stops_the_upgrade_write(mock_db):
    manager = DeviceFingerprintManager()
    stored = _stored(None, None, FP_SCHEMA_LEGACY)

    with patch(
        "api.devices.fingerprinting._fp_client_hints_enabled", return_value=False
    ):
        learned = await manager._learn_missing_factors(  # noqa: SLF001
            stored, _current(), "device_fp:device:x", None
        )

    assert learned is False
    mock_db.set.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_fingerprint_falls_back_to_the_cert_keyed_copy(mock_db):
    row = _row(schema_version=FP_SCHEMA_CLIENT_HINTS, display_class="large")
    mock_db.get = AsyncMock(
        side_effect=lambda key: row if key == "device_fp:CERT123" else None
    )

    record = await DeviceFingerprintManager().get_fingerprint(
        "device-uuid", certificate_serial="CERT123"
    )

    assert record is not None
    assert record.display_class == "large"


@pytest.mark.asyncio
async def test_get_fingerprint_prefers_the_uuid_key(mock_db):
    def _get(key):
        if key == "device_fp:device:device-uuid":
            return _row(schema_version=FP_SCHEMA_CLIENT_HINTS, display_class="small")
        return _row(schema_version=FP_SCHEMA_CLIENT_HINTS, display_class="xlarge")

    mock_db.get = AsyncMock(side_effect=_get)

    record = await DeviceFingerprintManager().get_fingerprint(
        "device-uuid", certificate_serial="CERT"
    )

    assert record.display_class == "small"


@pytest.mark.asyncio
async def test_get_fingerprint_returns_none_when_neither_key_exists(mock_db):
    assert (
        await DeviceFingerprintManager().get_fingerprint("u", certificate_serial="C")
        is None
    )


def _only_the_fingerprint_key(stored: DeviceFingerprint):

    def _get(key):
        return stored.to_dict() if key.startswith("device_fp:") else None

    return _get


def _fingerprint_writes(mock_db) -> list[str]:
    return [
        call.args[0]
        for call in mock_db.set.await_args_list
        if call.args and call.args[0].startswith("device_fp:")
    ]


@pytest.mark.asyncio
async def test_only_a_high_confidence_verdict_takes_a_new_baseline(mock_db):
    manager = DeviceFingerprintManager()
    stored = _stored(None, None, FP_SCHEMA_LEGACY)
    mock_db.get = AsyncMock(side_effect=_only_the_fingerprint_key(stored))

    changed_browser = _current()
    changed_browser.ua_family = "edge-windows"

    result, confidence = await manager.verify_fingerprint(
        device_uuid="device-uuid",
        factors=changed_browser,
        certificate_serial="CERT123",
    )

    assert confidence == 0.5, "cleared the gate"
    assert result is FingerprintVerifyResult.MISMATCH
    assert _fingerprint_writes(mock_db) == [], "but took no new baseline"


@pytest.mark.asyncio
async def test_a_clean_hinted_request_does_take_the_baseline(mock_db):
    manager = DeviceFingerprintManager()
    stored = _stored(None, None, FP_SCHEMA_LEGACY)
    stored.ua_family_hash = hashlib.sha256(b"chrome-windows").hexdigest()[:16]
    mock_db.get = AsyncMock(side_effect=_only_the_fingerprint_key(stored))

    result, confidence = await manager.verify_fingerprint(
        device_uuid="device-uuid",
        factors=_current(),
        certificate_serial="CERT123",
    )

    assert confidence == pytest.approx(1.0)
    assert result is FingerprintVerifyResult.PARTIAL_MATCH
    assert _fingerprint_writes(mock_db), "the record was upgraded"


@pytest.mark.asyncio
async def test_a_navigation_after_learning_still_hits_the_exact_match_path(mock_db):
    manager = DeviceFingerprintManager()
    learned = _stored("large", 120, FP_SCHEMA_CLIENT_HINTS)
    learned.ua_family_hash = hashlib.sha256(b"chrome-windows").hexdigest()[:16]
    learned.fingerprint_hash = manager._generate_fingerprint_hash(  # noqa: SLF001
        _current()
    )
    mock_db.get = AsyncMock(side_effect=_only_the_fingerprint_key(learned))

    result, confidence = await manager.verify_fingerprint(
        device_uuid="device-uuid",
        factors=_current(display=None, tz=None),
        certificate_serial="CERT123",
    )

    assert result is FingerprintVerifyResult.MATCH
    assert confidence == pytest.approx(1.0)


def test_a_real_display_change_still_moves_the_hash():
    manager = DeviceFingerprintManager()
    learned = _stored("large", 120, FP_SCHEMA_CLIENT_HINTS)

    same = manager._effective_factors(learned, _current())  # noqa: SLF001
    moved = manager._effective_factors(  # noqa: SLF001
        learned, _current(display=DisplayClass.SMALL, tz=120)
    )

    assert manager._generate_fingerprint_hash(  # noqa: SLF001
        same
    ) != manager._generate_fingerprint_hash(  # noqa: SLF001
        moved
    )
