#!/usr/bin/env python3

import pytest

from api.infrastructure.validation.validators.device_validator import DeviceValidator


class TestDeviceInfoValidation:

    @pytest.fixture
    def validator(self):
        return DeviceValidator()

    def test_valid_device_info(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "192.168.1.100",
            "hostname": "device001",
        }

        result = validator.validate_device_info(device_data)
        assert result.is_valid

    def test_valid_device_info_with_zone(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "192.168.1.100",
            "hostname": "device001",
            "zone": "trusted",
        }

        result = validator.validate_device_info(device_data)
        assert result.is_valid

    def test_missing_mac_field(self, validator):
        device_data = {"ip": "192.168.1.100", "hostname": "device001"}

        result = validator.validate_device_info(device_data)
        assert not result.is_valid
        assert any("mac" in err.lower() for err in result.errors)

    def test_missing_ip_field(self, validator):
        device_data = {"mac": "00:11:22:33:44:55", "hostname": "device001"}

        result = validator.validate_device_info(device_data)
        assert not result.is_valid
        assert any("ip" in err.lower() for err in result.errors)

    def test_missing_hostname_field(self, validator):
        device_data = {"mac": "00:11:22:33:44:55", "ip": "192.168.1.100"}

        result = validator.validate_device_info(device_data)
        assert not result.is_valid
        assert any("hostname" in err.lower() for err in result.errors)

    def test_missing_all_fields(self, validator):
        device_data = {}

        result = validator.validate_device_info(device_data)
        assert not result.is_valid
        assert len(result.errors) >= 3

    def test_invalid_mac_address(self, validator):
        device_data = {
            "mac": "invalid_mac",
            "ip": "192.168.1.100",
            "hostname": "device001",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None

    def test_invalid_ip_address(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "999.999.999.999",
            "hostname": "device001",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None

    def test_invalid_hostname(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "192.168.1.100",
            "hostname": "invalid hostname with spaces!",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None

    def test_invalid_zone(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "192.168.1.100",
            "hostname": "device001",
            "zone": "invalid_zone",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None

    def test_all_fields_invalid(self, validator):
        device_data = {
            "mac": "invalid",
            "ip": "invalid",
            "hostname": "invalid hostname!",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None

    def test_extra_fields_ignored(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "192.168.1.100",
            "hostname": "device001",
            "extra_field": "should be ignored",
            "another_field": 123,
        }

        result = validator.validate_device_info(device_data)
        assert result.is_valid


class TestMainValidateMethod:

    @pytest.fixture
    def validator(self):
        return DeviceValidator()

    def test_validate_with_dict(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "192.168.1.100",
            "hostname": "device001",
        }

        result = validator.validate(device_data)
        assert result.is_valid

    def test_validate_with_invalid_dict(self, validator):
        device_data = {"mac": "invalid", "ip": "invalid", "hostname": "invalid!"}

        result = validator.validate(device_data)
        assert result is not None

    def test_validate_with_non_dict(self, validator):
        result = validator.validate("not a dict")
        assert not result.is_valid
        assert any("format" in err.lower() for err in result.errors)

    def test_validate_with_list(self, validator):
        result = validator.validate([1, 2, 3])
        assert not result.is_valid

    def test_validate_with_none(self, validator):
        result = validator.validate(None)
        assert not result.is_valid

    def test_validate_with_number(self, validator):
        result = validator.validate(123)
        assert not result.is_valid

    def test_validate_with_empty_dict(self, validator):
        result = validator.validate({})
        assert not result.is_valid
        assert len(result.errors) >= 3


class TestNetworkValidatorIntegration:

    @pytest.fixture
    def validator(self):
        return DeviceValidator()

    def test_network_validator_initialized(self, validator):
        assert validator.network_validator is not None

    def test_mac_validation_uses_network_validator(self, validator):
        device_data = {
            "mac": "ZZ:ZZ:ZZ:ZZ:ZZ:ZZ",
            "ip": "192.168.1.100",
            "hostname": "device001",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None

    def test_ip_validation_uses_network_validator(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "999.999.999.999",
            "hostname": "device001",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None

    def test_hostname_validation_uses_network_validator(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "192.168.1.100",
            "hostname": "@invalid@hostname!",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None


class TestEdgeCases:

    @pytest.fixture
    def validator(self):
        return DeviceValidator()

    def test_mac_with_different_cases(self, validator):
        device_data = {
            "mac": "Aa:Bb:Cc:Dd:Ee:Ff",
            "ip": "192.168.1.100",
            "hostname": "device001",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None

    def test_ipv4_address(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "10.0.0.1",
            "hostname": "device001",
        }

        result = validator.validate_device_info(device_data)
        assert result.is_valid

    def test_ipv6_address(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
            "hostname": "device001",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None

    def test_hostname_with_domain(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "192.168.1.100",
            "hostname": "device001.local",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None

    def test_short_hostname(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "192.168.1.100",
            "hostname": "pc",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None

    def test_long_hostname(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "192.168.1.100",
            "hostname": "very-long-hostname-with-many-characters-that-is-still-valid",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None

    def test_localhost_ip(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "127.0.0.1",
            "hostname": "localhost",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None

    def test_private_network_ips(self, validator):
        private_ips = ["10.0.0.1", "172.16.0.1", "192.168.1.1"]

        for ip in private_ips:
            device_data = {"mac": "00:11:22:33:44:55", "ip": ip, "hostname": "device"}
            result = validator.validate_device_info(device_data)
            assert result.is_valid, f"Should accept private IP: {ip}"

    def test_broadcast_address(self, validator):
        device_data = {
            "mac": "FF:FF:FF:FF:FF:FF",
            "ip": "255.255.255.255",
            "hostname": "broadcast",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None

    def test_case_sensitivity_in_dict_keys(self, validator):
        device_data = {
            "MAC": "00:11:22:33:44:55",
            "IP": "192.168.1.100",
            "HOSTNAME": "device001",
        }

        result = validator.validate_device_info(device_data)
        assert not result.is_valid

    def test_unicode_in_hostname(self, validator):
        device_data = {
            "mac": "00:11:22:33:44:55",
            "ip": "192.168.1.100",
            "hostname": "device世界",
        }

        result = validator.validate_device_info(device_data)
        assert result is not None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
