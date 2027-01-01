#!/usr/bin/env python3

from typing import Any

from ..core.base import BaseValidator, ValidationResult
from .network_validator import NetworkValidator


class DeviceValidator(BaseValidator):

    def __init__(self):
        super().__init__()
        self.network_validator = NetworkValidator()

    def validate_device_info(self, device_data: dict[str, Any]) -> ValidationResult:
        result = self.create_result()

        required_fields = ["mac", "ip", "hostname"]
        for field in required_fields:
            if field not in device_data:
                result.add_error(f"Missing required field: {field}")

        if not result.is_valid:
            return result

        mac_result = self.network_validator.validate_mac_address(device_data["mac"])
        if not mac_result.is_valid:
            result.errors.extend([f"MAC: {error}" for error in mac_result.errors])

        ip_result = self.network_validator.validate_ip_address(device_data["ip"])
        if not ip_result.is_valid:
            result.errors.extend([f"IP: {error}" for error in ip_result.errors])

        hostname_result = self.network_validator.validate_hostname(
            device_data["hostname"]
        )
        if not hostname_result.is_valid:
            result.errors.extend(
                [f"Hostname: {error}" for error in hostname_result.errors]
            )

        if "zone" in device_data:
            zone_result = self.network_validator.validate_network_zone(
                device_data["zone"]
            )
            if not zone_result.is_valid:
                result.errors.extend([f"Zone: {error}" for error in zone_result.errors])

        return result

    def validate(self, data: Any) -> ValidationResult:
        if isinstance(data, dict):
            return self.validate_device_info(data)
        return self.create_result(False, ["Invalid device data format"])
