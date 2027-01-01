#!/usr/bin/env python3
import pytest_asyncio

import base64
import os

import sys
from datetime import UTC, datetime
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))

from api.auth.webauthn import WebAuthnManager
from api.core.database import UnifiedDatabase
from api.network.firewall import FirewallManager
from api.security.manager import SecurityManager


class TestSecurityFixesValidation:

    @pytest_asyncio.fixture
    async def security_manager(self):
        return SecurityManager()

    @pytest_asyncio.fixture
    async def firewall_manager(self):
        return FirewallManager()

    @pytest_asyncio.fixture
    async def webauthn_manager(self):
        return WebAuthnManager()

    @pytest.mark.asyncio
    async def test_enhanced_rate_limit_parameters(self, security_manager):
        try:
            result = await security_manager.check_enhanced_rate_limit(
                identifier="test_ip",
                device_fingerprint="test_device",
                user_id="test_user",
                limit_type="auth",
                increment=True,
            )
            assert isinstance(result, tuple)
            assert len(result) == 2
            is_limited, limit_info = result
            assert isinstance(is_limited, bool)
            assert isinstance(limit_info, dict)
            assert "limit_type" in limit_info
        except Exception as e:
            pytest.fail(f"Enhanced rate limiting parameter test failed: {e}")

    @pytest.mark.asyncio
    async def test_rate_limit_security_failure_mode(self, security_manager):
        with patch("api.security.manager.IS_DEVELOPMENT", False), patch.object(
            security_manager,
            "check_rate_limit",
            side_effect=Exception("Simulated error"),
        ):
            is_limited, limit_info = await security_manager.check_enhanced_rate_limit(
                "test_ip"
            )

            assert is_limited is True
            assert "security_block" in limit_info
            assert limit_info["security_block"] is True

    @pytest.mark.asyncio
    async def test_firewall_command_injection_prevention(self, firewall_manager):
        from api.network.firewall import FirewallAction, FirewallChain, FirewallRule

        malicious_rule = FirewallRule(
            rule_id="test_rule",
            chain=FirewallChain.INPUT,
            action=FirewallAction.ACCEPT,
            source_ip="192.168.1.1",
            comment="test; rm -rf /",
            created_at=datetime.now(UTC),
            created_by="test",
        )

        is_valid = firewall_manager._validate_rule_inputs(malicious_rule)
        assert is_valid is False, "Rule with dangerous patterns should be rejected"

    @pytest.mark.asyncio
    async def test_firewall_sanitized_comment(self, firewall_manager):
        dangerous_comment = "test; rm -rf /; echo malicious"
        sanitized = firewall_manager._sanitize_comment(dangerous_comment)

        assert ";" not in sanitized
        assert "rm" not in sanitized
        assert "/" not in sanitized
        assert len(sanitized) <= 50

    @pytest.mark.asyncio
    async def test_webauthn_challenge_generation_fallback(self, webauthn_manager):
        try:
            from api.security.manager import security_manager

            challenge = await security_manager.generate_webauthn_challenge(
                "nonexistent_user", "authentication"
            )
            assert isinstance(challenge, str)
            assert len(challenge) > 0

            padding = "=" * ((4 - len(challenge) % 4) % 4)
            base64.urlsafe_b64decode(challenge + padding)
        except Exception as e:
            pytest.fail(
                f"WebAuthn challenge generation should not fail completely: {e}"
            )

    @pytest.mark.asyncio
    async def test_database_operation_lock(self):
        import asyncio

        db = UnifiedDatabase()

        lock = db._get_operation_lock()
        assert isinstance(lock, asyncio.Lock)
        assert db._get_operation_lock() is lock
        assert db._event_loop_locks[id(asyncio.get_running_loop())] is lock

    @pytest.mark.asyncio
    async def test_request_model_validation(self):
        from api.auth.schemas import SecureCertificateRequest

        valid_certificate = """-----BEGIN CERTIFICATE-----
MIICljCCAX4CCQCKlD8VqG6hPTANBgkqhkiG9w0BAQsFADANMQswCQYDVQQGEwJV
-----END CERTIFICATE-----"""
        valid_request = SecureCertificateRequest(
            username="testuser",
            certificate=valid_certificate,
            device_fingerprint="a" * 32,
        )
        assert valid_request.username == "testuser"

        with pytest.raises(Exception):
            SecureCertificateRequest(
                username="invalid;user",
                certificate=valid_certificate,
                device_fingerprint="a" * 32,
            )

        with pytest.raises(Exception):
            SecureCertificateRequest(
                username="testuser",
                certificate="short",
                device_fingerprint="a" * 32,
            )

    @pytest.mark.asyncio
    async def test_ip_validation_consolidation(self):

        test_ips = [
            "192.168.1.1",
            "192.168.1.0/24",
            "256.256.256.256",
            "192.168.1.1/33",
            "192.168.1.1; rm -rf /",
        ]

        from api.infrastructure.validation.validators.unified import validate_ip_address

        results = []
        for ip in test_ips:
            try:
                result = validate_ip_address(ip, allow_cidr=True, allow_private=True)
                results.append(result is not None)
            except:
                results.append(False)

        assert results[0] is True
        assert results[1] is True
        assert results[2] is False
        assert results[3] is False
        assert results[4] is False

    @pytest.mark.asyncio
    async def test_security_manager_blocked_ips_initialization(self, security_manager):
        assert hasattr(security_manager, "_blocked_ips")
        assert isinstance(security_manager._blocked_ips, set)

    @pytest.mark.asyncio
    async def test_circuit_breaker_functionality(self):
        from api.infrastructure.error_handling.error_handler import error_handler

        failure_count = 0

        async def failing_operation():
            nonlocal failure_count
            failure_count += 1
            if failure_count <= 3:
                raise Exception(f"Failure {failure_count}")
            return "success"

        with pytest.raises(Exception):
            await error_handler.circuit_breaker(
                failing_operation,
                failure_threshold=3,
                reset_timeout=1,
                operation_name="test_circuit",
            )


class TestSecurityValidationIntegration:

    @pytest.mark.asyncio
    async def test_full_authentication_flow_security(self):
        security_manager = SecurityManager()

        import uuid

        unique_prefix = str(uuid.uuid4())[:8]

        for i in range(10):
            is_limited, _ = await security_manager.check_enhanced_rate_limit(
                f"test_ip_{unique_prefix}_{i}", limit_type="auth"
            )
            if i < 5:
                assert is_limited is False


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
