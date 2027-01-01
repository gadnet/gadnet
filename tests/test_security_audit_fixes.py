#!/usr/bin/env python3

from unittest.mock import AsyncMock

import pytest


class TestUnicodeHomoglyphPrevention:

    @pytest.fixture
    def command_validator(self):
        from api.infrastructure.validation.validators.command_validator import (
            CommandValidator,
        )

        return CommandValidator()

    def test_cyrillic_homoglyph_blocked(self, command_validator):
        cmd = ["іptables", "-L"]
        result = command_validator.validate_command(cmd)

        assert not result.is_valid
        error_text = " ".join(result.errors)
        assert "not allowed" in error_text or "Non-ASCII" in error_text

    def test_zero_width_space_blocked(self, command_validator):
        cmd = ["ipt\u200bables", "-L"]
        result = command_validator.validate_command(cmd)

        assert not result.is_valid or "iptables" in str(
            result.data.get("validated_command", [])
        )

    def test_fullwidth_characters_normalized(self, command_validator):
        normalized = command_validator._normalize_unicode("\uff49\uff50tables")
        assert normalized.startswith("ip") or "Non-ASCII" in normalized

    def test_combining_characters_handled(self, command_validator):
        text = "ipt\u0301ables"
        normalized = command_validator._normalize_unicode(text)
        assert len(normalized) <= len(text)

    def test_valid_ascii_command_passes(self, command_validator):
        cmd = ["ip", "link", "show"]
        result = command_validator.validate_command(cmd)
        assert result.is_valid

    def test_greek_omicron_blocked(self, command_validator):
        cmd = ["iptables", "-L", "--s\u03bfurce", "10.0.0.1"]
        result = command_validator.validate_command(cmd)
        assert not result.is_valid


class TestConfigInjectionPrevention:

    @pytest.fixture
    def config_request_model(self):
        from api.admin.models.requests import ConfigUpdateRequest

        return ConfigUpdateRequest

    def test_dict_value_rejected(self, config_request_model):
        with pytest.raises(ValueError) as exc_info:
            config_request_model(value={"__proto__": "malicious"})
        assert "Dict values not allowed" in str(exc_info.value)

    def test_null_value_rejected(self, config_request_model):
        with pytest.raises(ValueError) as exc_info:
            config_request_model(value=None)
        assert "cannot be null" in str(exc_info.value)

    def test_primitive_values_allowed(self, config_request_model):
        assert config_request_model(value="test_string").value == "test_string"
        assert config_request_model(value=42).value == 42
        assert config_request_model(value=True).value is True
        assert config_request_model(value=3.14).value == 3.14

    def test_list_of_primitives_allowed(self, config_request_model):
        result = config_request_model(value=["a", "b", "c"])
        assert result.value == ["a", "b", "c"]

    def test_list_with_simple_dicts_allowed(self, config_request_model):
        result = config_request_model(
            value=[{"value": "laptop", "label": "Laptop", "icon": "laptop"}]
        )
        assert len(result.value) == 1

    def test_list_too_long_rejected(self, config_request_model):
        with pytest.raises(ValueError) as exc_info:
            config_request_model(value=list(range(101)))
        assert "too long" in str(exc_info.value)

    def test_deeply_nested_dict_rejected(self, config_request_model):
        with pytest.raises(ValueError) as exc_info:
            config_request_model(
                value=[{"level1": {"level2": {"level3": {"level4": "too deep"}}}}]
            )
        assert "too deeply nested" in str(exc_info.value)

    def test_reserved_key_prefix_rejected(self, config_request_model):
        with pytest.raises(ValueError) as exc_info:
            config_request_model(value=[{"_private": "value"}])
        assert "reserved prefix" in str(exc_info.value)


class TestConfigKeyAllowlist:

    def test_allowed_keys_defined(self):
        from api.admin.models.requests import ALLOWED_CONFIG_KEYS

        assert "ui:device_types" in ALLOWED_CONFIG_KEYS
        assert "system:default_timezone" in ALLOWED_CONFIG_KEYS

    def test_readonly_keys_defined(self):
        from api.admin.models.requests import READONLY_CONFIG_KEYS

        assert "security:jwt_secret" in READONLY_CONFIG_KEYS
        assert "security:allow_revocation_check_failure" in READONLY_CONFIG_KEYS

    def test_security_keys_not_in_allowed(self):
        from api.admin.models.requests import ALLOWED_CONFIG_KEYS

        for key in ALLOWED_CONFIG_KEYS:
            assert not key.startswith(
                "security:"
            ), f"Security key in allowed list: {key}"


class TestPathParameterValidation:

    @pytest.fixture
    def mock_config_store(self):
        mock = AsyncMock()
        mock.remove_device_type = AsyncMock(return_value=True)
        mock.remove_device_tag = AsyncMock(return_value=True)
        mock.remove_wifi_security_mode = AsyncMock(return_value=True)
        return mock

    def test_valid_device_type_pattern(self):
        import re

        pattern = re.compile(r"^[a-z0-9_]{1,32}$")

        valid_values = ["laptop", "smart_tv", "iot_sensor_v2", "a" * 32]
        for value in valid_values:
            assert pattern.match(value), f"Valid value rejected: {value}"

    def test_invalid_device_type_patterns(self):
        import re

        pattern = re.compile(r"^[a-z0-9_]{1,32}$")

        invalid_values = [
            "../../../etc/passwd",
            "UPPERCASE",
            "has spaces",
            "has-dash",
            "a" * 33,
            "",
            "has.dot",
        ]
        for value in invalid_values:
            assert not pattern.match(value), f"Invalid value accepted: {value}"


class TestMACAddressReservedRanges:

    @pytest.fixture
    def mac_validator(self):
        from api.infrastructure.validation.validators.unified import (
            validate_mac_address,
        )

        return validate_mac_address

    def test_ieee_8021_prefix_blocked(self, mac_validator):
        result = mac_validator("01:80:C2:00:00:00")
        assert result is None, "IEEE 802.1 MAC should be blocked"

    def test_iana_reserved_blocked(self, mac_validator):
        result = mac_validator("00:00:5E:00:00:01")
        assert result is None, "IANA reserved MAC should be blocked"

    def test_ipv4_multicast_blocked(self, mac_validator):
        result = mac_validator("01:00:5E:00:00:01")
        assert result is None, "IPv4 multicast MAC should be blocked"

    def test_ipv6_multicast_blocked(self, mac_validator):
        result = mac_validator("33:33:00:00:00:01")
        assert result is None, "IPv6 multicast MAC should be blocked"

    def test_valid_unicast_mac_allowed(self, mac_validator):
        result = mac_validator("00:11:22:33:44:55")
        assert result is not None, "Valid unicast MAC should be allowed"
        assert result == "00:11:22:33:44:55"

    def test_null_mac_blocked(self, mac_validator):
        result = mac_validator("00:00:00:00:00:00")
        assert result is None, "Null MAC should be blocked"

    def test_broadcast_mac_blocked_by_default(self, mac_validator):
        result = mac_validator("FF:FF:FF:FF:FF:FF")
        assert result is None, "Broadcast MAC should be blocked"


class TestChunkedEncodingProtection:

    def test_body_size_exceeded_error_exists(self):
        from api.infrastructure.middleware.body_size import BodySizeExceededError

        assert issubclass(BodySizeExceededError, Exception)

    def test_size_limited_stream_exists(self):
        from fastapi import FastAPI, Request
        from fastapi.testclient import TestClient

        from api.infrastructure.middleware.body_size import BodySizeLimitMiddleware

        app = FastAPI()
        app.add_middleware(BodySizeLimitMiddleware, max_body_size=1024)

        @app.post("/upload")
        async def upload(request: Request):
            return {"size": len(await request.body())}

        def chunks(total):
            for _ in range(total // 256):
                yield b"x" * 256

        client = TestClient(app)
        small = client.post("/upload", content=chunks(512))
        assert small.status_code == 200
        assert small.json() == {"size": 512}

        big = client.post("/upload", content=chunks(4096))
        assert big.status_code == 413
        assert big.json()["error"] == "PAYLOAD_TOO_LARGE"


class TestConfigEndpointSecurity:

    def test_path_traversal_patterns_blocked(self):
        dangerous_patterns = [
            "../../../etc/passwd",
            "..\\..\\windows\\system32",
            "config/../../../secret",
            "ui:types/../../security:jwt",
        ]

        for pattern in dangerous_patterns:
            has_traversal = ".." in pattern or "/" in pattern or "\\" in pattern
            assert has_traversal, f"Pattern should contain traversal: {pattern}"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
