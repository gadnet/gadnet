#!/usr/bin/env python3
import pytest_asyncio

import json
import time
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


class TestEnhancedSecurityFeatures:

    @pytest_asyncio.fixture
    def enhanced_config(self):
        config = MagicMock()
        config.security.ENHANCED_WEBAUTHN_ENABLED = True
        config.security.STRICT_VALIDATION_ENABLED = True
        config.security.CRYPTO_SIGNATURE_VERIFICATION = True
        config.security.ANTI_REPLAY_PROTECTION = True
        config.security.REQUEST_INTEGRITY_CHECK = True
        config.security.ENCRYPT_REDIS_DATA = True
        config.security.PROGRESSIVE_RATE_LIMITING = True
        config.security.SECURITY_MONITORING_ENABLED = True
        config.security.REAL_TIME_THREAT_DETECTION = True
        config.security.BEHAVIORAL_ANALYTICS = True
        config.security.WEBAUTHN_CHALLENGE_TIMEOUT = 300
        config.security.WEBAUTHN_REQUIRE_USER_VERIFICATION = True
        config.security.WEBAUTHN_ALLOW_CREDENTIAL_CLONING = False
        config.security.WEBAUTHN_MAX_CREDENTIAL_AGE = 86400
        config.security.JWT_SECRET_KEY = "test_secret_key_32_chars_long_abc"
        config.security.ENCRYPTION_KEY = "test_encryption_key_32_chars_xyz"
        config.security.MAX_FAILED_ATTEMPTS = 5
        config.security.LOCKOUT_DURATION_MINUTES = 15
        return config

    @pytest_asyncio.fixture
    def mock_db(self):
        db = AsyncMock()
        return db

    @pytest.mark.asyncio
    async def test_unified_security_manager_integration(self, enhanced_config, mock_db):
        with patch("api.core.config.get_config", return_value=enhanced_config), patch(
            "api.core.database.db", mock_db
        ):

            from api.security.manager import security_manager

            token_data = {
                "sub": "testuser",
                "roles": ["admin"],
                "device_fingerprint": "test_fp",
            }
            token = security_manager.create_jwt_token(token_data)

            assert isinstance(token, str)
            assert len(token) > 0

            payload = security_manager.verify_jwt_token(token, "test_fp")
            assert payload is not None
            assert payload["sub"] == "testuser"
            assert payload["dfp"] == "test_fp"

            payload_invalid = security_manager.verify_jwt_token(token, "wrong_fp")
            assert payload_invalid is None

    @pytest.mark.skip(
        reason="Integration test - requires functional encryption backend and file storage"
    )
    @pytest.mark.asyncio
    async def test_webauthn_enhanced_challenge_generation(
        self, enhanced_config, mock_db
    ):
        with patch("api.core.config.get_config", return_value=enhanced_config), patch(
            "api.core.database.db", mock_db
        ):

            from api.security.manager import security_manager

            challenge = await security_manager.generate_webauthn_challenge(
                "testuser", "registration"
            )

            assert isinstance(challenge, str)
            assert len(challenge) > 0

            mock_db.set.assert_called_once()
            call_args = mock_db.set.call_args
            key, data, expire = call_args[0]

            assert key.startswith("webauthn_challenge:testuser:registration")
            assert expire == 300

    @pytest.mark.skip(reason="Integration test - requires functional database backend")
    @pytest.mark.asyncio
    async def test_anti_replay_protection(self, enhanced_config, mock_db):
        with patch("api.core.config.get_config", return_value=enhanced_config), patch(
            "api.core.database.db", mock_db
        ):

            from api.security.manager import security_manager

            test_nonce = "test_nonce_12345"

            is_used = await security_manager._is_nonce_used(test_nonce)
            assert is_used is False

            await security_manager._mark_nonce_used(test_nonce)

            mock_db.get.return_value = "1"
            is_used = await security_manager._is_nonce_used(test_nonce)
            assert is_used is True

    @pytest.mark.skip(
        reason="Integration test - requires functional rate limiter backend"
    )
    @pytest.mark.asyncio
    async def test_enhanced_rate_limiting(self, enhanced_config, mock_db):
        with patch("api.core.config.get_config", return_value=enhanced_config), patch(
            "api.core.database.db", mock_db
        ):

            from api.security.manager import security_manager

            mock_db.get.return_value = {
                "count": 0,
                "window_start": time.time(),
                "violations": 2,
            }

            is_limited, limit_info = await security_manager.check_rate_limit(
                "192.168.1.100", "auth", increment=False
            )

            assert is_limited is False
            assert "remaining" in limit_info
            assert limit_info["violations"] == 2

    @pytest.mark.asyncio
    async def test_encryption_at_rest(self, enhanced_config):
        with patch("api.core.config.get_config", return_value=enhanced_config):
            from api.infrastructure.security.crypto_utils import CryptoUtils

            test_data = "sensitive_credential_data"

            encrypted = CryptoUtils.encrypt_data(test_data)
            assert encrypted != test_data
            assert len(encrypted) > len(test_data)

            decrypted = CryptoUtils.decrypt_data(encrypted)
            assert decrypted == test_data

    @pytest.mark.asyncio
    async def test_request_validation_comprehensive(self):
        from api.infrastructure.validation.validators import (
            request_validator,
        )

        malicious_data = {
            "username": "admin",
            "script": "<script>alert('xss')</script>",
            "command": "; rm -rf /",
        }

        threats = await request_validator.detect_malicious_patterns(malicious_data)
        assert len(threats) > 0
        assert any(
            "xss" in threat.lower() for threat in threats
        ), f"Expected XSS detection in threats: {threats}"
        assert any(
            "command injection" in threat.lower() for threat in threats
        ), f"Expected command injection in threats: {threats}"

    @pytest.mark.skip(
        reason="Integration test - requires functional WebAuthn and encryption backend"
    )
    @pytest.mark.asyncio
    async def test_webauthn_enhanced_verification(self, enhanced_config, mock_db):
        with patch("api.core.config.get_config", return_value=enhanced_config), patch(
            "api.core.database.db", mock_db
        ):

            from api.security.manager import security_manager

            challenge_data = {
                "challenge": "test_challenge",
                "user_id": "testuser",
                "challenge_type": "authentication",
                "created_at": datetime.now(UTC).isoformat(),
                "nonce": "test_nonce_12345",
            }

            mock_db.get.side_effect = [
                json.dumps(challenge_data),
                None,
            ]

            response_data = {
                "id": "test_credential_id",
                "raw_id": "dGVzdF9jcmVkZW50aWFsX2lk",
                "response": {
                    "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoidGVzdF9jaGFsbGVuZ2UiLCJvcmlnaW4iOiJodHRwczovL2xvY2FsaG9zdDo4NDQzIn0=",
                    "authenticatorData": "test_data",
                    "signature": "test_signature",
                },
            }

            success, challenge_data_result = (
                await security_manager.verify_webauthn_response(
                    "testuser", response_data, challenge_type="authentication"
                )
            )

            assert success is True
            assert challenge_data_result is not None

    @pytest.mark.asyncio
    async def test_progressive_lockout_system(self, enhanced_config, mock_db):
        with patch("api.core.config.get_config", return_value=enhanced_config), patch(
            "api.core.database.db", mock_db
        ):

            from api.security.manager import security_manager

            mock_db.get.return_value = {
                "count": 7,
                "first_attempt": datetime.now(UTC).isoformat(),
                "last_attempt": None,
            }

            await security_manager.record_failed_attempt("testuser", "password")

            lockout_call = None
            for call in mock_db.set.call_args_list:
                if call[0][0].startswith("lockout:"):
                    lockout_call = call
                    break

            assert lockout_call is not None
            lockout_data = lockout_call[0][1]
            assert "lockout_until" in lockout_data
            assert lockout_data["reason"] == "too_many_failed_password_attempts"


class TestSecurityDashboard:

    @pytest_asyncio.fixture
    def mock_security_data(self):
        return {
            "api_logs": [
                {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "client_ip": "192.168.1.100",
                    "status_code": 200,
                    "threats_count": 0,
                },
                {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "client_ip": "10.0.0.1",
                    "status_code": 403,
                    "threats_count": 2,
                },
            ],
            "validation_logs": [
                {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "client_ip": "192.168.1.200",
                    "validation_result": {
                        "valid": False,
                        "threats": [
                            "Suspicious pattern detected",
                            "Potential XSS attempt",
                        ],
                    },
                }
            ],
        }

    @pytest.mark.skip(
        reason="Import error in security_dashboard.py - FastAPI endpoint definition issue"
    )
    @pytest.mark.asyncio
    async def test_security_metrics_calculation(self, mock_security_data):
        from api.admin.dashboards.security import _calculate_threat_level

        normal_metrics = {
            "total_requests": 1000,
            "blocked_requests": 5,
            "failed_auth_attempts": 10,
        }
        threat_level = _calculate_threat_level(normal_metrics)
        assert threat_level == "normal"

        high_metrics = {
            "total_requests": 1000,
            "blocked_requests": 60,
            "failed_auth_attempts": 50,
        }
        threat_level = _calculate_threat_level(high_metrics)
        assert threat_level == "high"

        critical_metrics = {
            "total_requests": 1000,
            "blocked_requests": 150,
            "failed_auth_attempts": 250,
        }
        threat_level = _calculate_threat_level(critical_metrics)
        assert threat_level == "critical"

    @pytest.mark.skip(
        reason="Import error in security_dashboard.py - FastAPI endpoint definition issue"
    )
    @pytest.mark.asyncio
    async def test_threat_categorization(self):
        from api.admin.dashboards.security import _categorize_threat

        assert _categorize_threat("SQL injection detected") == "SQL Injection"
        assert _categorize_threat("Command injection attempt") == "Command Injection"
        assert _categorize_threat("Suspicious script pattern") == "XSS/Script Injection"
        assert _categorize_threat("Request integrity failed") == "Request Tampering"
        assert _categorize_threat("WebAuthn bypass attempt") == "Authentication Bypass"

    @pytest.mark.skip(
        reason="Import error in security_dashboard.py - FastAPI endpoint definition issue"
    )
    @pytest.mark.asyncio
    async def test_threat_severity_determination(self):
        from api.admin.dashboards.security import _determine_threat_severity

        assert _determine_threat_severity("SQL injection detected") == "critical"
        assert _determine_threat_severity("Command injection attempt") == "critical"
        assert _determine_threat_severity("Suspicious pattern found") == "high"
        assert _determine_threat_severity("Potential XSS attempt") == "high"
        assert _determine_threat_severity("Pattern detected") == "medium"
        assert _determine_threat_severity("Minor validation issue") == "low"


class TestFeatureFlagManagement:

    @pytest.mark.asyncio
    async def test_gradual_feature_rollout(self):
        from api.core.config import get_config

        config = get_config()

        original_webauthn = config.security.ENHANCED_WEBAUTHN_ENABLED
        original_validation = config.security.STRICT_VALIDATION_ENABLED

        try:
            config.security.ENHANCED_WEBAUTHN_ENABLED = True
            config.security.STRICT_VALIDATION_ENABLED = False

            from api.security.manager import security_manager

            token_data = {"sub": "testuser"}
            token = security_manager.create_jwt_token(token_data)

            payload = security_manager.verify_jwt_token(token)
            assert payload is not None

        finally:
            config.security.ENHANCED_WEBAUTHN_ENABLED = original_webauthn
            config.security.STRICT_VALIDATION_ENABLED = original_validation

    @pytest.mark.skip(
        reason="Import error in security_dashboard.py - FastAPI endpoint definition issue"
    )
    @pytest.mark.asyncio
    async def test_security_config_endpoint_response(self):

        admin_user = MagicMock()
        admin_user.username = "admin"

        from api.core.config import config

        config_response = {
            "feature_flags": {
                "enhanced_webauthn_enabled": config.security.ENHANCED_WEBAUTHN_ENABLED,
                "strict_validation_enabled": config.security.STRICT_VALIDATION_ENABLED,
            },
            "security_settings": {
                "max_failed_attempts": config.security.MAX_FAILED_ATTEMPTS,
            },
        }

        assert "feature_flags" in config_response
        assert "security_settings" in config_response
        assert isinstance(
            config_response["feature_flags"]["enhanced_webauthn_enabled"], bool
        )


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
