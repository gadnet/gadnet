from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest

from api.devices.fingerprinting import (
    FP_SCHEMA_CLIENT_HINTS,
    DeviceFingerprint,
)
from api.devices.manager import DeviceManager

_CHROME_ON_WINDOWS = {
    "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
}


def _record() -> DeviceFingerprint:
    return DeviceFingerprint(
        fingerprint_hash="abc123",
        device_uuid="device-uuid",
        ua_family_hash="deadbeefdeadbeef",
        display_class="large",
        timezone_offset=120,
        lang_primary="pl",
        first_seen=datetime.now(UTC),
        last_seen=datetime.now(UTC),
        schema_version=FP_SCHEMA_CLIENT_HINTS,
    )


@pytest.mark.asyncio
async def test_stored_record_supplies_the_persisted_factors():
    manager = DeviceManager()

    with patch(
        "api.devices.fingerprinting.device_fingerprint_manager.get_fingerprint",
        new=AsyncMock(return_value=_record()),
    ):
        block = await manager._admin_fingerprint_block(  # noqa: SLF001
            device_uuid="device-uuid",
            cert_serial="CERT123",
            request_headers=_CHROME_ON_WINDOWS,
        )

    assert block["display_class"] == "large"
    assert block["timezone_offset"] == 120
    assert block["ua_family"] == "deadbeefdeadbeef"
    assert "Chrome" in block["ua_display"]


@pytest.mark.asyncio
async def test_the_lookup_is_given_both_identifiers():
    lookup = AsyncMock(return_value=None)

    with patch(
        "api.devices.fingerprinting.device_fingerprint_manager.get_fingerprint",
        new=lookup,
    ):
        await DeviceManager()._admin_fingerprint_block(  # noqa: SLF001
            device_uuid="device-uuid",
            cert_serial="CERT123",
            request_headers=_CHROME_ON_WINDOWS,
        )

    lookup.assert_awaited_once_with("device-uuid", certificate_serial="CERT123")


@pytest.mark.asyncio
async def test_a_webauthn_binding_still_gets_a_browser_label():
    manager = DeviceManager()

    with patch(
        "api.devices.fingerprinting.device_fingerprint_manager.get_fingerprint",
        new=AsyncMock(return_value=None),
    ):
        block = await manager._admin_fingerprint_block(  # noqa: SLF001
            device_uuid=None,
            cert_serial="webauthn:credential-id",
            request_headers=_CHROME_ON_WINDOWS,
        )

    assert "Chrome" in block["ua_display"]
    assert "display_class" not in block


@pytest.mark.asyncio
async def test_a_failed_lookup_still_returns_a_usable_block():
    manager = DeviceManager()

    with patch(
        "api.devices.fingerprinting.device_fingerprint_manager.get_fingerprint",
        new=AsyncMock(side_effect=RuntimeError("redis down")),
    ):
        block = await manager._admin_fingerprint_block(  # noqa: SLF001
            device_uuid="device-uuid",
            cert_serial="CERT123",
            request_headers=_CHROME_ON_WINDOWS,
        )

    assert "Chrome" in block["ua_display"]


@pytest.mark.asyncio
async def test_no_identifier_short_circuits_to_the_browser_label():
    lookup = AsyncMock()

    with patch(
        "api.devices.fingerprinting.device_fingerprint_manager.get_fingerprint",
        new=lookup,
    ):
        block = await DeviceManager()._admin_fingerprint_block(  # noqa: SLF001
            device_uuid=None, cert_serial=None, request_headers=_CHROME_ON_WINDOWS
        )

    assert "Chrome" in block["ua_display"]
    lookup.assert_not_awaited()


@pytest.mark.asyncio
async def test_the_prewarm_path_degrades_to_unknown():
    with patch(
        "api.devices.fingerprinting.device_fingerprint_manager.get_fingerprint",
        new=AsyncMock(return_value=None),
    ):
        block = await DeviceManager()._admin_fingerprint_block(  # noqa: SLF001
            device_uuid="device-uuid", cert_serial="CERT123", request_headers=None
        )

    assert block["ua_display"] == "Unknown"
