from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
_DATA = REPO_ROOT / "router/api" / "data" / "dhcp_fingerprints.json"

BRAVO_OPT60 = "MSFT 5.0"
BRAVO_OPT55 = "1,3,6,15,31,33,43,44,46,47,119,121,249,252"


def test_vendor_os_expectations_are_wellformed() -> None:
    raw = json.loads(_DATA.read_text(encoding="utf-8"))
    table = {
        k: v for k, v in raw["vendor_os_expectations"].items() if not k.startswith("_")
    }
    assert table
    for brand, families in table.items():
        assert isinstance(families, list) and families, brand
        assert all(isinstance(f, str) and f for f in families), brand


def test_checksum_sidecar_still_matches_after_the_edit() -> None:
    import hashlib

    sidecar = REPO_ROOT / "router/api/data/checksums/dhcp_fingerprints.json.sha256"
    expected = sidecar.read_text(encoding="utf-8").split()[0]
    assert hashlib.sha256(_DATA.read_bytes()).hexdigest() == expected


def test_apple_expectation_covers_the_compound_os_label() -> None:
    from api.devices.dhcp_fingerprint_db import contradicts_vendor

    assert contradicts_vendor("Apple", "iOS / macOS") is False
    assert contradicts_vendor("Apple", "macOS") is False
    assert contradicts_vendor("Apple", "iOS") is False
    assert contradicts_vendor("Apple", "Windows") is True


def test_veto_is_silent_where_it_has_no_opinion() -> None:
    from api.devices.dhcp_fingerprint_db import contradicts_vendor

    assert contradicts_vendor("Edimax", "Windows") is False
    assert contradicts_vendor(None, "Windows") is False
    assert contradicts_vendor("Apple", None) is False
    assert contradicts_vendor("Apple", "") is False


def test_windows_variants_do_not_falsely_veto_microsoft() -> None:
    from api.devices.dhcp_fingerprint_db import contradicts_vendor

    for label in ("Windows", "Windows (legacy)", "Windows (embedded)", "Xbox OS"):
        assert contradicts_vendor("Microsoft", label) is False


@pytest.mark.asyncio
async def test_adapter_oui_is_never_the_device_brand() -> None:
    from api.devices.manager import DeviceManager

    mgr = DeviceManager()
    with patch(
        "api.devices.iot_database.iot_database.get_vendor_by_mac",
        return_value="Edimax",
    ):
        _type, vendor, nic_vendor = await mgr._classify_device(
            "unknown", "08:be:ac:00:53:87"
        )

    assert nic_vendor == "Edimax", "the adapter is still reported as the NIC"
    assert vendor != "Edimax", "but it must not be the device's brand"


@pytest.mark.asyncio
async def test_adapter_oui_is_withheld_from_the_iot_catalogue() -> None:
    from api.devices.manager import DeviceManager

    mgr = DeviceManager()
    seen: dict = {}

    def _spy(**kwargs):
        seen.update(kwargs)

    with (
        patch(
            "api.devices.iot_database.iot_database.get_vendor_by_mac",
            return_value="Realtek",
        ),
        patch(
            "api.devices.iot_database.iot_database.identify_device",
            side_effect=_spy,
        ),
    ):
        await mgr._classify_device("bravo", "e0:4f:43:11:22:33")

    assert seen["mac_address"] is None, "an adapter OUI must not reach the catalogue"
    assert seen["hostname"] == "bravo", "the hostname still must"


@pytest.mark.asyncio
async def test_apple_dongle_does_not_rebrand_a_windows_host() -> None:
    from api.devices.manager import DeviceManager

    record = {
        "fingerprint": {
            "dhcp_vendor_class": BRAVO_OPT60,
            "dhcp_param_list": BRAVO_OPT55,
        }
    }
    mgr = DeviceManager()
    with (
        patch(
            "api.devices.iot_database.iot_database.get_vendor_by_mac",
            return_value="Apple",
        ),
        patch("api.devices.manager.db.get", AsyncMock(return_value=record)),
    ):
        _type, vendor, nic_vendor = await mgr._classify_device(
            "unknown", "3c:07:54:11:22:33"
        )

    assert nic_vendor == "Apple"
    assert vendor != "Apple", "an Apple OUI announcing MSFT 5.0 is a dongle"


@pytest.mark.asyncio
async def test_a_real_mac_keeps_its_apple_brand() -> None:
    from api.devices.manager import DeviceManager

    record = {
        "fingerprint": {
            "dhcp_vendor_class": "",
            "dhcp_param_list": "1,121,3,6,15,119,252",
        }
    }
    mgr = DeviceManager()
    with (
        patch(
            "api.devices.iot_database.iot_database.get_vendor_by_mac",
            return_value="Apple",
        ),
        patch("api.devices.manager.db.get", AsyncMock(return_value=record)),
    ):
        _type, vendor, _nic = await mgr._classify_device("unknown", "3c:07:54:11:22:33")

    assert vendor == "Apple"


@pytest.mark.asyncio
async def test_apple_brand_survives_when_nothing_is_known_about_the_host() -> None:
    from api.devices.manager import DeviceManager

    mgr = DeviceManager()
    with (
        patch(
            "api.devices.iot_database.iot_database.get_vendor_by_mac",
            return_value="Apple",
        ),
        patch("api.devices.manager.db.get", AsyncMock(return_value=None)),
    ):
        _type, vendor, _nic = await mgr._classify_device("unknown", "3c:07:54:11:22:33")

    assert vendor == "Apple"


def test_adapter_mismatch_is_normal_without_a_known_brand() -> None:
    from api.devices.manager import DeviceManager

    assert (
        DeviceManager._classify_vendor_mismatch(
            vendor=None, nic_vendor="Realtek", connection_interface="br-lan"
        )
        == "normal"
    )


def test_adapter_mismatch_is_still_normal_with_a_known_brand() -> None:
    from api.devices.manager import DeviceManager

    assert (
        DeviceManager._classify_vendor_mismatch(
            vendor="Dell", nic_vendor="Realtek", connection_interface="br-lan"
        )
        == "normal"
    )


def test_a_changed_nic_vendor_is_still_suspicious() -> None:
    from api.devices.manager import DeviceManager

    assert (
        DeviceManager._classify_vendor_mismatch(
            vendor="Apple",
            nic_vendor="Realtek",
            previous_nic_vendors=["Apple"],
            connection_interface="br-lan",
        )
        == "suspicious"
    )


def test_an_unknown_non_adapter_oui_is_still_only_informational() -> None:
    from api.devices.manager import DeviceManager

    assert (
        DeviceManager._classify_vendor_mismatch(
            vendor=None,
            nic_vendor="Some Unlisted Vendor",
            connection_interface="br-lan",
        )
        == "info"
    )
