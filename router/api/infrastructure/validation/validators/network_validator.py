#!/usr/bin/env python3

import ipaddress

import logging as _audit_logging
import re
from typing import Any

from ..core.base import BaseValidator, ValidationResult
from .unified import (
    HOSTNAME_PATTERN as _HOSTNAME_PATTERN,
)
from .unified import (
    MAC_PATTERN as _MAC_PATTERN,
)
from .unified import (
    validate_ip_address,
    validate_mac_address,
)

_audit_silent_logger = _audit_logging.getLogger(__name__)


class NetworkValidator(BaseValidator):

    MAC_ADDRESS_PATTERN = _MAC_PATTERN
    HOSTNAME_PATTERN = _HOSTNAME_PATTERN
    INTERFACE_PATTERN = re.compile(r"^[a-zA-Z0-9]+[0-9]*(\.[0-9]+)?$")

    def __init__(self):
        super().__init__()

    def validate_ip_address(self, ip_str: str) -> ValidationResult:
        result = self.create_result()

        error = self.validate_required_field(ip_str, "IP address")
        if error:
            result.add_error(error)
            return result

        validated = validate_ip_address(ip_str.strip())
        if validated is None:
            result.add_error(f"Invalid IP address format: {ip_str}")
        else:
            try:
                result.data["ip_object"] = ipaddress.ip_address(validated)
                result.data["normalized_ip"] = validated
            except ValueError as e:
                result.add_error(f"Invalid IP address: {e}")

        return result

    def validate_mac_address(self, mac_str: str) -> ValidationResult:
        result = self.create_result()

        error = self.validate_required_field(mac_str, "MAC address")
        if error:
            result.add_error(error)
            return result

        validated = validate_mac_address(mac_str.strip())
        if validated is None:
            result.add_error(f"Invalid MAC address format: {mac_str}")
        else:
            result.data["normalized_mac"] = validated

        return result

    def validate_hostname(self, hostname_str: str) -> ValidationResult:
        result = self.create_result()

        error = self.validate_required_field(hostname_str, "hostname")
        if error:
            result.add_error(error)
            return result

        hostname_str = hostname_str.strip().lower()

        if len(hostname_str) > 253:
            result.add_error("Hostname too long (max 253 characters)")
            return result

        if not self.HOSTNAME_PATTERN.match(hostname_str):
            result.add_error("Invalid hostname format")
            return result

        if hostname_str.startswith("-") or hostname_str.endswith("-"):
            result.add_error("Hostname cannot start or end with hyphen")

        result.data["normalized_hostname"] = hostname_str

        return result

    def validate_port(
        self, port_value: Any, allow_zero: bool = False
    ) -> ValidationResult:
        result = self.create_result()

        try:
            port_int = int(port_value)

            min_port = 0 if allow_zero else 1
            if port_int < min_port or port_int > 65535:
                result.add_error(f"Port must be between {min_port} and 65535")
            else:
                result.data["port"] = port_int
                result.data["is_well_known"] = port_int < 1024
                result.data["is_registered"] = 1024 <= port_int <= 49151
                result.data["is_dynamic"] = port_int > 49151

        except (ValueError, TypeError):
            result.add_error("Port must be a valid integer")

        return result

    def validate_interface_name(self, interface_str: str) -> ValidationResult:
        result = self.create_result()

        error = self.validate_required_field(interface_str, "interface name")
        if error:
            result.add_error(error)
            return result

        interface_str = interface_str.strip()

        if not self.INTERFACE_PATTERN.match(interface_str):
            result.add_error("Invalid interface name format")
            return result

        result.data["interface"] = interface_str

        if interface_str.startswith("eth"):
            result.data["type"] = "ethernet"
        elif interface_str.startswith("wlan"):
            result.data["type"] = "wireless"
        elif interface_str.startswith("lo"):
            result.data["type"] = "loopback"
        elif interface_str.startswith("br"):
            result.data["type"] = "bridge"
        else:
            result.data["type"] = "unknown"

        return result

    def validate_network_zone(
        self, zone_str: str, allowed_zones: list[str] | None = None
    ) -> ValidationResult:
        result = self.create_result()

        error = self.validate_required_field(zone_str, "network zone")
        if error:
            result.add_error(error)
            return result

        zone_str = zone_str.strip().lower()

        if not re.match(r"^[a-z][a-z0-9_-]*$", zone_str):
            result.add_error(
                "Zone name must start with letter and contain only lowercase letters, numbers, underscores, and hyphens"
            )

        length_error = self.validate_string_length(zone_str, 1, 32, "Zone name")
        if length_error:
            result.add_error(length_error)

        from api.core.config import get_config

        zones_to_check = (
            allowed_zones
            if allowed_zones is not None
            else get_config().network.allowed_zones()
        )

        if zone_str not in zones_to_check:
            result.add_error(
                f"Zone '{zone_str}' is not allowed. "
                f"Allowed zones: {', '.join(sorted(zones_to_check))}"
            )

        result.data["zone"] = zone_str

        return result

    def validate(self, data: Any) -> ValidationResult:
        if isinstance(data, dict):
            result = self.create_result()

            if "ip" in data:
                ip_result = self.validate_ip_address(data["ip"])
                if not ip_result.is_valid:
                    result.errors.extend(ip_result.errors)

            if "mac" in data:
                mac_result = self.validate_mac_address(data["mac"])
                if not mac_result.is_valid:
                    result.errors.extend(mac_result.errors)

            if "hostname" in data:
                hostname_result = self.validate_hostname(data["hostname"])
                if not hostname_result.is_valid:
                    result.errors.extend(hostname_result.errors)

            return result
        return self.create_result(
            False, ["Unsupported data type for network validation"]
        )

    def validate_webhook_url(
        self, url: str, allowed_domains: list[str] | None = None
    ) -> ValidationResult:
        import socket
        import time
        from urllib.parse import urlparse

        result = self.create_result()

        error = self.validate_required_field(url, "webhook URL")
        if error:
            result.add_error(error)
            return result

        try:
            parsed = urlparse(url.strip())

            if parsed.scheme != "https":
                result.add_error(
                    f"Only HTTPS webhooks are allowed (got: {parsed.scheme})"
                )
                return result

            hostname = parsed.hostname
            if not hostname:
                result.add_error("Webhook URL must have a valid hostname")
                return result

            if allowed_domains:
                if hostname not in allowed_domains:
                    result.add_error(f"Webhook domain '{hostname}' not in allowlist")
                    return result

            try:
                ips_1 = dict.fromkeys(
                    addr[4][0] for addr in socket.getaddrinfo(hostname, None)
                )
                for ip_str in ips_1:
                    ip_obj = ipaddress.ip_address(ip_str)

                    if ip_obj.is_private:
                        result.add_error(
                            f"Webhook URL resolves to private IP {ip_str} - SSRF prevention"
                        )
                        return result

                    if ip_obj.is_loopback:
                        result.add_error(
                            f"Webhook URL resolves to loopback IP {ip_str} - SSRF prevention"
                        )
                        return result

                    if ip_obj.is_link_local:
                        result.add_error(
                            f"Webhook URL resolves to link-local IP {ip_str} - SSRF prevention"
                        )
                        return result

                    if ip_obj.is_reserved:
                        result.add_error(
                            f"Webhook URL resolves to reserved IP {ip_str} - SSRF prevention"
                        )
                        return result

            except socket.gaierror as dns_error:
                result.add_error(f"Cannot resolve webhook hostname: {dns_error}")
                return result

            time.sleep(0.1)
            try:
                ips_2 = {addr[4][0] for addr in socket.getaddrinfo(hostname, None)}

                if ips_1.keys() != ips_2:
                    result.add_error(
                        "DNS rebinding attack detected - IP addresses changed during validation"
                    )
                    return result
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

            result.data["url"] = url.strip()
            result.data["hostname"] = hostname
            result.data["scheme"] = parsed.scheme

        except Exception as e:
            result.add_error(f"Invalid webhook URL: {e!s}")

        return result
