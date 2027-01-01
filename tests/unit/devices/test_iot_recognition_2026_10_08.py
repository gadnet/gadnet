from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.devices.dhcp_fingerprint_db import lookup
from api.devices.iot_database import iot_database, keyword_names_hostname
from api.devices.manager import DeviceManager, hostname_device_type


async def _classify(hostname: str, mac: str, **kwargs):
    with (
        patch("api.devices.manager.db.get", AsyncMock(return_value=None)),
        patch(
            "api.devices.scanner.nmap_scanner.get_scan_results",
            AsyncMock(return_value=None),
        ),
    ):
        return await DeviceManager()._classify_device(hostname, mac, **kwargs)


@pytest.mark.asyncio
async def test_an_hpe_oui_is_not_a_tuya_hub() -> None:
    device_type, vendor, nic = await _classify("unknown", "70:3a:0e:11:22:33")
    assert device_type != "hub"
    assert "Tuya" not in (vendor or "") and "Tuya" not in (nic or "")


@pytest.mark.asyncio
async def test_a_commscope_oui_is_not_a_ring_camera() -> None:
    device_type, vendor, _nic = await _classify("unknown", "88:71:b1:11:22:33")
    assert device_type != "camera"
    assert vendor != "Ring"


def test_a_random_mac_gets_no_vendor_from_an_old_laa_block() -> None:
    assert iot_database.get_vendor_by_mac("02:60:8c:12:34:56") is None


def test_the_qemu_convention_still_names_a_vm() -> None:
    assert iot_database.get_vendor_by_mac("52:54:00:12:34:56") == "QEMU/KVM"


@pytest.mark.asyncio
async def test_a_shelly_on_an_espressif_oui_is_a_shelly() -> None:
    device_type, vendor, _nic = await _classify(
        "shellyplus1pm-a1b2c3", "24:6f:28:aa:bb:cc"
    )
    assert device_type == "iot"
    assert vendor == "Shelly"


@pytest.mark.asyncio
async def test_tasmota_on_a_shelly_era_prefix_is_not_named_shelly() -> None:
    device_type, vendor, _nic = await _classify(
        "tasmota-1A2B3C-4567", "c4:5b:be:aa:bb:cc"
    )
    assert device_type == "iot"
    assert vendor != "Shelly"


def test_short_brand_keywords_need_a_whole_token() -> None:
    assert iot_database.get_brand_from_hostname("roger-pc") is None
    assert iot_database.get_brand_from_hostname("honest-laptop") is None
    assert iot_database.get_brand_from_hostname("ROG-Strix") == "ASUS"
    assert iot_database.get_brand_from_hostname("Google-Nest-Mini") == "Google"
    assert iot_database.get_brand_from_hostname("Philips-hue") == "Philips"


def test_multi_token_keywords_match_a_run_of_tokens() -> None:
    assert keyword_names_hostname("philips-hue", ["philips", "hue"])
    assert not keyword_names_hostname("philips-hue", ["hue", "philips"])


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("Living-Room-AndroidTV", "media"),
        ("BRAVIA-4K-VH2", "media"),
        ("wifi-plug-kitchen", "iot"),
        ("SonosZP", "speaker"),
        ("BRW3C2AF41B2C3D", "printer"),
        ("NPI8A3F21", "printer"),
        ("EPSON1A2B3C", "printer"),
        ("ESP_A1B2C3", "iot"),
        ("yeelink-light-color1_mibt1234", "iot"),
        ("Pixel-8", "mobile"),
    ],
)
def test_hostname_types(hostname: str, expected: str) -> None:
    assert hostname_device_type(hostname) == expected


def test_a_generic_word_does_not_run_into_a_brand_pattern() -> None:
    match = iot_database.identify_device(hostname="encoder-box")
    assert match is None or match.device.brand != "Schlage"


@pytest.mark.asyncio
async def test_a_jetdirect_vendor_class_makes_an_hp_oui_a_printer() -> None:
    device_type, _vendor, _nic = await _classify(
        "unknown",
        "00:1e:0b:11:22:33",
        dhcp_vendor_class="Hewlett-Packard JetDirect",
        dhcp_param_list="1,3,6,15,44,46,47",
    )
    assert device_type == "printer"


@pytest.mark.asyncio
async def test_an_android_vendor_class_makes_a_huawei_oui_a_phone() -> None:
    device_type, _vendor, _nic = await _classify(
        "unknown", "e4:7e:66:11:22:33", dhcp_vendor_class="android-dhcp-13"
    )
    assert device_type == "mobile"


@pytest.mark.asyncio
async def test_the_stored_fingerprint_is_read_outside_lease_time() -> None:
    record = {"fingerprint": {"dhcp_vendor_class": "Hewlett-Packard JetDirect"}}
    with (
        patch("api.devices.manager.db.get", AsyncMock(return_value=record)),
        patch(
            "api.devices.scanner.nmap_scanner.get_scan_results",
            AsyncMock(return_value=None),
        ),
    ):
        device_type, _v, _n = await DeviceManager()._classify_device(
            "unknown", "00:1e:0b:11:22:33"
        )
    assert device_type == "printer"


@pytest.mark.asyncio
async def test_a_hostname_still_outranks_the_dhcp_hint() -> None:
    device_type, _v, _n = await _classify(
        "michal-laptop", "00:1e:0b:11:22:33", dhcp_vendor_class="MSFT 5.0"
    )
    assert device_type == "laptop"


def test_a_much_surer_vendor_class_beats_a_weak_exact_option_55() -> None:
    hint = lookup("Hewlett-Packard JetDirect", "1,3,6,15,44,46,47")
    assert hint is not None and hint.device_type == "printer"


def test_a_near_equal_vendor_class_keeps_the_exact_list() -> None:
    hint = lookup("android-dhcp-14", "1,3,6,15,31,33,43,44,46,47,119,121,249,252")
    assert hint is not None and hint.os == "Windows"


def test_an_mdns_label_names_the_model_not_the_first_brand_entry() -> None:
    match = iot_database.identify_device(mdns_name="Google-Nest-Mini.local")
    assert match is not None
    assert match.device.model == "Nest Mini"


def test_a_bare_family_keyword_spanning_categories_classifies_nothing() -> None:
    assert iot_database._match_mdns("nest-1234.local") == []


def test_a_changed_nic_vendor_is_suspicious_even_when_it_was_the_brand() -> None:
    assert (
        DeviceManager._classify_vendor_mismatch(
            vendor="Apple",
            nic_vendor="Realtek",
            previous_nic_vendors=["Apple"],
            connection_interface="br-lan",
        )
        == "suspicious"
    )


@pytest.mark.parametrize(
    ("device_type", "zone"), [("printer", "iot"), ("camera", None)]
)
def test_the_network_map_search_carries_the_suggested_zone(device_type, zone) -> None:
    from api.network.ui.network_map import NetworkMapService

    row = NetworkMapService()._transform_device_info_to_network_map(
        {
            "mac_address": "aa:bb:cc:00:00:09",
            "ip_address": "192.0.2.9",
            "device_type": device_type,
            "zone": "isolation",
        }
    )
    assert row.get("suggested_zone") == zone
