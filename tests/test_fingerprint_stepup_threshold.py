from __future__ import annotations

import hashlib
from unittest.mock import AsyncMock, patch

import pytest

from api.devices.fingerprinting import (
    CONFIDENCE_HIGH,
    FP_SCHEMA_LEGACY,
    STEPUP_AUTH_THRESHOLD,
    DeviceFingerprint,
    DeviceFingerprintManager,
    DisplayClass,
    FingerprintFactors,
    FingerprintVerifyResult,
)
from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware


def _factors(ua_family: str) -> FingerprintFactors:
    return FingerprintFactors(
        ua_family=ua_family,
        display_class=DisplayClass.LARGE,
        timezone_offset=-120,
        lang_primary="pl",
        encoding_hash="abc123",
    )


def _stored_from(factors: FingerprintFactors) -> DeviceFingerprint:
    manager = DeviceFingerprintManager()
    return DeviceFingerprint(
        fingerprint_hash=manager._generate_fingerprint_hash(factors),  # noqa: SLF001
        device_uuid="device-uuid",
        ua_family_hash=hashlib.sha256(factors.ua_family.encode()).hexdigest()[:16],
        display_class=factors.display_class.value,
        timezone_offset=factors.timezone_offset,
        lang_primary=factors.lang_primary,
        encoding_hash=factors.encoding_hash,
    )


class _State:
    device_uuid = None


class _Client:
    host = "192.168.1.7"


class _Req:

    headers: dict[str, str] = {}
    state = _State()
    client = _Client()


def _middleware() -> AdminCertificateMiddleware:
    return AdminCertificateMiddleware.__new__(AdminCertificateMiddleware)


async def _requires_stepup(confidence: float) -> bool:
    with patch(
        "api.devices.fingerprinting.device_fingerprint_manager.verify_fingerprint",
        new=AsyncMock(return_value=(FingerprintVerifyResult.MISMATCH, confidence)),
    ):
        requires_stepup, checked = await _middleware()._verify_device_fingerprint(
            _Req(), "0V14t2DAL5Z8aGdd"
        )
    assert checked is True, "the fingerprint was evaluated"
    return requires_stepup


def test_browser_change_alone_scores_exactly_the_observed_confidence():
    manager = DeviceFingerprintManager()
    stored = _stored_from(_factors("chrome-windows"))

    confidence, changed = manager._calculate_confidence(  # noqa: SLF001
        stored, _factors("edge-windows")
    )

    assert changed == ["ua_family"]
    assert confidence == pytest.approx(0.70)
    assert confidence < CONFIDENCE_HIGH
    assert confidence >= STEPUP_AUTH_THRESHOLD


@pytest.mark.asyncio
async def test_browser_change_does_not_force_step_up():
    assert await _requires_stepup(0.70) is False


@pytest.mark.asyncio
async def test_genuinely_different_device_still_forces_step_up():
    assert await _requires_stepup(0.30) is True


@pytest.mark.asyncio
async def test_threshold_is_the_gate_not_the_mismatch_verdict():
    just_below = await _requires_stepup(STEPUP_AUTH_THRESHOLD - 0.01)
    at_threshold = await _requires_stepup(STEPUP_AUTH_THRESHOLD)

    assert just_below is True
    assert at_threshold is False


def test_stepup_threshold_is_looser_than_the_mismatch_label():
    assert STEPUP_AUTH_THRESHOLD < CONFIDENCE_HIGH


def _legacy_stored() -> DeviceFingerprint:
    stored = _stored_from(_factors("chrome-windows"))
    stored.display_class = None
    stored.timezone_offset = None
    stored.schema_version = FP_SCHEMA_LEGACY
    return stored


def _hinted(ua_family: str = "chrome-windows") -> FingerprintFactors:
    return _factors(ua_family)


def _unhinted(ua_family: str = "chrome-windows") -> FingerprintFactors:
    factors = _factors(ua_family)
    factors.display_class = None
    factors.timezone_offset = None
    return factors


def test_legacy_record_meeting_a_hinted_request_scores_a_clean_match():
    manager = DeviceFingerprintManager()

    confidence, changed = manager._calculate_confidence(  # noqa: SLF001
        _legacy_stored(), _hinted()
    )

    assert changed == []
    assert confidence == pytest.approx(1.0)


@pytest.mark.asyncio
async def test_legacy_record_plus_hints_plus_browser_swap_does_not_force_step_up():
    manager = DeviceFingerprintManager()

    confidence, changed = manager._calculate_confidence(  # noqa: SLF001
        _legacy_stored(), _hinted("edge-windows")
    )

    assert changed == ["ua_family"]
    assert confidence == 0.5
    assert confidence >= STEPUP_AUTH_THRESHOLD
    assert await _requires_stepup(confidence) is False


def test_v2_record_meeting_an_unhinted_navigation_still_matches():
    manager = DeviceFingerprintManager()
    stored = _stored_from(_factors("chrome-windows"))

    confidence, changed = manager._calculate_confidence(  # noqa: SLF001
        stored, _unhinted()
    )

    assert changed == []
    assert confidence == pytest.approx(1.0)


def test_rolling_the_frontend_back_does_not_lock_anyone_out():
    manager = DeviceFingerprintManager()
    stored = _stored_from(_factors("chrome-windows"))

    confidence, _ = manager._calculate_confidence(stored, _unhinted())  # noqa: SLF001

    assert confidence >= STEPUP_AUTH_THRESHOLD


def test_real_display_and_timezone_changes_now_actually_count():
    manager = DeviceFingerprintManager()
    stored = _stored_from(_factors("chrome-windows"))
    current = _factors("chrome-windows")
    current.display_class = DisplayClass.SMALL
    current.timezone_offset = -480

    confidence, changed = manager._calculate_confidence(stored, current)  # noqa: SLF001

    assert sorted(changed) == ["display_class", "timezone"]
    assert confidence == pytest.approx(0.60)


@pytest.mark.asyncio
async def test_takeover_moving_every_factor_still_forces_step_up():
    manager = DeviceFingerprintManager()
    stored = _stored_from(_factors("chrome-windows"))
    current = _factors("safari-ios")
    current.display_class = DisplayClass.SMALL
    current.timezone_offset = -480

    confidence, _ = manager._calculate_confidence(stored, current)  # noqa: SLF001

    assert confidence < STEPUP_AUTH_THRESHOLD
    assert await _requires_stepup(confidence) is True


def test_legacy_hash_is_byte_stable_across_the_migration():
    manager = DeviceFingerprintManager()

    old_style = _factors("chrome-windows")
    old_style.display_class = DisplayClass.UNKNOWN
    old_style.timezone_offset = 0

    assert manager._generate_fingerprint_hash(  # noqa: SLF001
        _unhinted()
    ) == manager._generate_fingerprint_hash(  # noqa: SLF001
        old_style
    )
