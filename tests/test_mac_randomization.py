#!/usr/bin/env python3

from unittest.mock import MagicMock, patch

import pytest

from api.devices.manager import DeviceManager


class TestMacRandomization:
    @pytest.fixture
    def device_manager(self):
        mock_db = MagicMock()
        with patch("api.devices.manager.db", mock_db):
            return DeviceManager()

    def test_validate_mac_vendor_locally_administered_ipv4(self, device_manager):
        mac = "d2:ab:62:00:53:e4"
        ip = "192.168.1.240"

        mock_result = {
            "valid": True,
            "vendor": "Unknown",
            "is_multicast": False,
            "is_locally_administered": True,
        }

        with patch(
            "api.infrastructure.validation.validation_utils.ValidationUtils.validate_mac_address_with_oui",
            return_value=mock_result,
        ):
            assert device_manager._validate_mac_vendor(mac, ip) is True

    def test_validate_mac_vendor_locally_administered_ipv6(self, device_manager):
        mac = "d2:ab:62:00:53:e4"
        ip = "fe80::d0ab:62ff:feb9:64e4"

        mock_result = {
            "valid": True,
            "vendor": "Unknown",
            "is_multicast": False,
            "is_locally_administered": True,
        }

        with patch(
            "api.infrastructure.validation.validation_utils.ValidationUtils.validate_mac_address_with_oui",
            return_value=mock_result,
        ):
            assert device_manager._validate_mac_vendor(mac, ip) is True

    def test_validate_mac_vendor_standard_oui_ipv4(self, device_manager):
        mac = "00:11:22:33:44:55"
        ip = "192.168.1.100"

        mock_result = {
            "valid": True,
            "vendor": "CUI",
            "is_multicast": False,
            "is_locally_administered": False,
        }

        with patch(
            "api.infrastructure.validation.validation_utils.ValidationUtils.validate_mac_address_with_oui",
            return_value=mock_result,
        ):
            assert device_manager._validate_mac_vendor(mac, ip) is True

    def test_validate_mac_vendor_invalid_format(self, device_manager):
        mac = "invalid-mac"

        mock_result = {"valid": False, "reason": "invalid_format"}

        with patch(
            "api.infrastructure.validation.validation_utils.ValidationUtils.validate_mac_address_with_oui",
            return_value=mock_result,
        ):
            assert device_manager._validate_mac_vendor(mac) is False
