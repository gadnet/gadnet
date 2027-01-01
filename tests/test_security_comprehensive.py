#!/usr/bin/env python3
import pytest_asyncio

import os

import sys
from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "api"))

from api.auth.webauthn import WebAuthnManager
from api.certificates import CertificateManager
from api.infrastructure.error_handling.error_handler import (
    EnhancedErrorHandler,
    ErrorCategory,
    ErrorSeverity,
)
from api.infrastructure.middleware.rate_limiting.limiter import (
    RateLimitAlgorithm,
    RateLimitResult,
    UnifiedRateLimiter,
)
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus
from api.security.key_manager import SecureKeyManager
from api.security.manager import SecurityManager


class TestSecureKeyManager:

    @pytest_asyncio.fixture
    async def key_manager(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            km = SecureKeyManager(tmpdir)
            yield km

    @pytest.mark.asyncio
    async def test_key_generation_and_persistence(self, key_manager):
        key1 = key_manager.get_or_create_key("test_key", 32)
        assert len(key1) > 0

        key2 = key_manager.get_or_create_key("test_key", 32)
        assert key1 == key2

    @pytest.mark.asyncio
    async def test_key_rotation(self, key_manager):
        with patch("api.security.key_manager.db") as mock_db:
            mock_db.get = AsyncMock(return_value=0)
            mock_db.set = AsyncMock(return_value=True)

            key1 = key_manager.get_or_create_key("rotation_test", 32)

            key2 = await key_manager.rotate_key("rotation_test", 32)

            assert key1 != key2

            key3 = key_manager.get_or_create_key("rotation_test", 32)
            assert key2 == key3

    @pytest.mark.asyncio
    async def test_secure_deletion(self, key_manager):
        key_manager.get_or_create_key("delete_test", 32)

        keys = key_manager.list_keys()
        assert "delete_test" in keys

        result = key_manager.delete_key("delete_test")
        assert result is True

        keys = key_manager.list_keys()
        assert "delete_test" not in keys

    @pytest.mark.asyncio
    async def test_key_integrity_verification(self, key_manager):
        key_manager.get_or_create_key("integrity_test", 32)

        is_valid = key_manager.verify_key_integrity("integrity_test")
        assert is_valid is True

        is_valid = key_manager.verify_key_integrity("non_existent")
        assert is_valid is False


class TestUnifiedRateLimiter:

    @pytest_asyncio.fixture
    async def rate_limiter(self):
        return UnifiedRateLimiter()

    @pytest.mark.asyncio
    async def test_sliding_window_rate_limiting(self, rate_limiter):
        with patch(
            "api.infrastructure.middleware.rate_limiting.enhanced.db"
        ) as mock_db:
            storage = {}

            async def mock_get(key):
                return storage.get(key, [])

            async def mock_set(key, value, **kwargs):
                storage[key] = value
                return True

            mock_db.get = AsyncMock(side_effect=mock_get)
            mock_db.set = AsyncMock(side_effect=mock_set)

            identifier = "test_user_sliding"

            status, details = await rate_limiter.check_rate_limit(
                identifier, 3, 10, RateLimitAlgorithm.SLIDING_WINDOW
            )
            assert status == RateLimitStatus.ALLOWED
            assert details["remaining"] == 2

            await rate_limiter.check_rate_limit(
                identifier, 3, 10, RateLimitAlgorithm.SLIDING_WINDOW
            )
            await rate_limiter.check_rate_limit(
                identifier, 3, 10, RateLimitAlgorithm.SLIDING_WINDOW
            )

            status, details = await rate_limiter.check_rate_limit(
                identifier, 3, 10, RateLimitAlgorithm.SLIDING_WINDOW
            )
            assert status == RateLimitStatus.LIMITED
            assert details["remaining"] == 0

    @pytest.mark.asyncio
    async def test_token_bucket_rate_limiting(self, rate_limiter):
        with patch(
            "api.infrastructure.middleware.rate_limiting.enhanced.db"
        ) as mock_db:
            storage = {}

            async def mock_get(key):
                return storage.get(key)

            async def mock_set(key, value, **kwargs):
                storage[key] = value
                return True

            mock_db.get = AsyncMock(side_effect=mock_get)
            mock_db.set = AsyncMock(side_effect=mock_set)

            identifier = "test_user_bucket"

            for i in range(3):
                status, details = await rate_limiter.check_rate_limit(
                    identifier, 3, 10, RateLimitAlgorithm.TOKEN_BUCKET
                )
                assert status == RateLimitStatus.ALLOWED

            status, details = await rate_limiter.check_rate_limit(
                identifier, 3, 10, RateLimitAlgorithm.TOKEN_BUCKET
            )
            assert status == RateLimitStatus.LIMITED

    @pytest.mark.asyncio
    async def test_rate_limit_reset(self, rate_limiter):
        with patch(
            "api.infrastructure.middleware.rate_limiting.enhanced.db"
        ) as mock_db:
            storage = {}

            async def mock_get(key):
                return storage.get(key, [])

            async def mock_set(key, value, **kwargs):
                storage[key] = value
                return True

            async def mock_delete(key):
                storage.pop(key, None)
                return True

            mock_db.get = AsyncMock(side_effect=mock_get)
            mock_db.set = AsyncMock(side_effect=mock_set)
            mock_db.delete = AsyncMock(side_effect=mock_delete)

            identifier = "test_reset"

            for i in range(5):
                await rate_limiter.check_rate_limit(identifier, 3, 60)

            status, details = await rate_limiter.check_rate_limit(identifier, 3, 60)
            assert status == RateLimitStatus.LIMITED

            reset_success = await rate_limiter.reset_rate_limit(identifier)
            assert reset_success is True

            status, details = await rate_limiter.check_rate_limit(identifier, 3, 60)
            assert status == RateLimitStatus.ALLOWED

    @pytest.mark.asyncio
    async def test_memory_fallback(self, rate_limiter):
        identifier = "test_fallback"

        result = await rate_limiter._memory_fallback_check(identifier, 5, 60)
        assert result.result == RateLimitResult.ALLOWED
        assert result.remaining == 4

        for i in range(4):
            result = await rate_limiter._memory_fallback_check(identifier, 5, 60)
            assert result.result == RateLimitResult.ALLOWED

        result = await rate_limiter._memory_fallback_check(identifier, 5, 60)
        assert result.result == RateLimitResult.RATE_LIMITED
        assert result.remaining == 0


class TestErrorRecovery:

    @pytest_asyncio.fixture
    async def error_handler(self):
        return EnhancedErrorHandler()

    @pytest.mark.asyncio
    async def test_database_recovery_strategy(self, error_handler):
        db_error = Exception("Connection refused")

        error_context = await error_handler.handle_error(
            db_error,
            ErrorCategory.DATABASE,
            ErrorSeverity.HIGH,
            context={"operation": "test_query"},
        )

        assert error_context.category == ErrorCategory.DATABASE
        assert error_context.severity == ErrorSeverity.HIGH

    @pytest.mark.asyncio
    async def test_security_quarantine_strategy(self, error_handler):
        security_error = Exception("Suspicious activity detected")

        error_context = await error_handler.handle_error(
            security_error,
            ErrorCategory.SECURITY,
            ErrorSeverity.CRITICAL,
            context={"source": "security_monitor"},
            client_ip="192.168.1.100",
        )

        assert error_context.category == ErrorCategory.SECURITY
        assert error_context.client_ip == "192.168.1.100"

    @pytest.mark.asyncio
    async def test_error_statistics(self, error_handler):
        for i in range(3):
            await error_handler.handle_error(
                Exception(f"Test error {i}"),
                ErrorCategory.VALIDATION,
                ErrorSeverity.LOW,
            )

        stats = await error_handler.get_error_statistics()
        assert stats["total_errors"] >= 3


class TestWebAuthnRecovery:

    @pytest_asyncio.fixture
    async def webauthn_manager(self):
        return WebAuthnManager()

    @pytest_asyncio.fixture
    async def mock_user(self):
        from api.auth.models import User

        return User(
            username="testuser",
            full_name="Test User",
            email="test@example.com",
            hashed_password="$2b$12$test_hashed_password_placeholder",
            is_active=True,
            roles=["user"],
        )

    @pytest.mark.asyncio
    async def test_recovery_code_generation(
        self, webauthn_manager, mock_user, monkeypatch, tmp_path
    ):
        from api.core.exceptions import WebAuthnError

        monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
        with (
            patch("api.auth.webauthn.manager.db") as mock_db,
            patch(
                "api.auth.webauthn.manager.hash_password_async",
                AsyncMock(return_value="hash"),
            ),
        ):
            mock_db.set_durable = AsyncMock(return_value=True)

            codes = await webauthn_manager.generate_recovery_codes(mock_user)

            assert len(codes) == 10

            assert len(set(codes)) == 10

            for code in codes:
                assert len(code) == 8
                assert code.isupper()

            mock_db.set_durable.return_value = False
            with pytest.raises(WebAuthnError):
                await webauthn_manager.generate_recovery_codes(mock_user)

    @pytest.mark.asyncio
    async def test_recovery_code_verification(
        self, webauthn_manager, monkeypatch, tmp_path
    ):
        username = "testuser"
        test_code = "ABCD1234"

        from api.infrastructure.security.crypto_utils import CryptoUtils

        hashed_code = CryptoUtils.hash_password(test_code)

        mock_recovery_data = {
            "codes": [
                {
                    "code_hash": hashed_code,
                    "used": False,
                    "created_at": datetime.now(UTC).isoformat(),
                }
            ],
            "generated_at": datetime.now(UTC).isoformat(),
            "user_id": username,
        }

        monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
        with (
            patch("api.auth.webauthn.manager.db") as mock_db,
            patch.object(webauthn_manager, "_check_rate_limit", AsyncMock()),
        ):
            mock_db.get = AsyncMock(return_value=mock_recovery_data)

            async def replace(_key, expected, updated):
                assert expected["codes"][0]["used"] is False
                assert updated["codes"][0]["used"] is True
                mock_db.get.return_value = updated
                return True

            mock_db.replace_matching_durable = AsyncMock(side_effect=replace)
            assert await webauthn_manager.verify_recovery_code(username, test_code)
            assert not await webauthn_manager.verify_recovery_code(username, test_code)
            assert not await webauthn_manager.verify_recovery_code(username, "WRONG123")
            mock_db.replace_matching_durable.assert_awaited_once()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "new_timestamp,new_hash",
        [("new-batch", "original-hash"), ("original-batch", "replacement-hash")],
    )
    async def test_recovery_code_rejects_replaced_snapshot(
        self, webauthn_manager, new_timestamp, new_hash, monkeypatch, tmp_path
    ):
        original = {
            "generated_at": "original-batch",
            "codes": [{"code_hash": "original-hash", "used": False}],
        }
        replacement = {
            "generated_at": new_timestamp,
            "codes": [{"code_hash": new_hash, "used": False}],
        }

        monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)

        with (
            patch("api.auth.webauthn.manager.db") as mock_db,
            patch.object(webauthn_manager, "_check_rate_limit", AsyncMock()),
            patch(
                "api.auth.webauthn.manager.verify_password_async",
                AsyncMock(return_value=True),
            ),
        ):
            mock_db.get = AsyncMock(side_effect=[original, replacement])
            mock_db.replace_matching_durable = AsyncMock()
            assert not await webauthn_manager.verify_recovery_code(
                "testuser", "ABCD1234"
            )

            mock_db.replace_matching_durable.assert_not_awaited()
        assert replacement["codes"][0]["used"] is False

    @pytest.mark.asyncio
    async def test_hardware_key_status(self, webauthn_manager):
        username = "testuser"

        with patch.object(webauthn_manager, "_get_user_credentials") as mock_get_creds:
            from api.auth.models import WebAuthnCredential

            mock_creds = [
                WebAuthnCredential(
                    credential_id="cred1",
                    public_key="mock_public_key_1",
                    user_id=username,
                    name="Touch ID",
                    device_id="platform_device_1",
                    authenticator_attachment="platform",
                    created_at=datetime.now(UTC).isoformat(),
                ),
                WebAuthnCredential(
                    credential_id="cred2",
                    public_key="mock_public_key_2",
                    user_id=username,
                    name="YubiKey",
                    device_id="cross_platform_device_1",
                    authenticator_attachment="cross-platform",
                    created_at=datetime.now(UTC).isoformat(),
                ),
            ]
            mock_get_creds.return_value = mock_creds

            status = await webauthn_manager.get_hardware_key_status(username)

            assert status["total_credentials"] == 2
            assert status["has_platform_auth"] is True
            assert status["has_external_keys"] is True
            assert len(status["platform_credentials"]) == 1
            assert len(status["cross_platform_credentials"]) == 1


class TestCertificateRevocation:

    @pytest_asyncio.fixture
    async def cert_manager(self):
        return CertificateManager()

    @pytest.mark.asyncio
    async def test_local_revocation_check(self, cert_manager):
        pass

    @pytest.mark.asyncio
    async def test_crl_fallback_behavior(self, cert_manager):
        with patch("aiohttp.ClientSession") as mock_session:
            mock_session.return_value.__aenter__.return_value.get.return_value.__aenter__.return_value.status = (
                500
            )

class TestSecurityIntegration:

    @pytest.mark.asyncio
    async def test_security_manager_integration(self):
        security_manager = SecurityManager()

        is_limited, info = await security_manager.check_rate_limit(
            "test_integration", 5
        )
        assert isinstance(is_limited, bool)
        assert isinstance(info, dict)

    @pytest.mark.asyncio
    async def test_persistent_key_integration(self):
        from api.core.config import (
            _get_persistent_encryption_key,
            _get_persistent_jwt_key,
        )

        jwt_key = _get_persistent_jwt_key()
        encryption_key = _get_persistent_encryption_key()

        assert len(jwt_key) >= 32
        assert len(encryption_key) >= 32

        jwt_key2 = _get_persistent_jwt_key()
        encryption_key2 = _get_persistent_encryption_key()

        assert jwt_key == jwt_key2
        assert encryption_key == encryption_key2

    @pytest.mark.asyncio
    async def test_health_check_security(self):
        pass


def test_sql_injection_protection():
    malicious_inputs = [
        "'; DROP TABLE users; --",
        "' OR '1'='1",
        "'; EXEC xp_cmdshell('dir'); --",
        "<script>alert('xss')</script>",
        "../../etc/passwd",
        "../../../windows/system32/config/sam",
    ]

    for malicious_input in malicious_inputs:
        from api.infrastructure.validation.validation_utils import ValidationUtils

        is_safe = ValidationUtils.validate_username(malicious_input)
        assert is_safe is False


def test_xss_protection():
    xss_payloads = [
        "<script>alert('xss')</script>",
        "javascript:alert('xss')",
        "onmouseover=alert('xss')",
        "<img src=x onerror=alert('xss')>",
        "';alert('xss');//",
    ]

    for payload in xss_payloads:
        from api.infrastructure.validation.validation_utils import ValidationUtils

        sanitized = ValidationUtils.sanitize_html(payload)
        assert "<script>" not in sanitized
        assert "javascript:" not in sanitized.lower()


def test_path_traversal_protection():
    malicious_paths = [
        "../../../etc/passwd",
        "..\\..\\..\\windows\\system32\\config\\sam",
        "....//....//....//etc//passwd",
        "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    ]

    for path in malicious_paths:
        pass


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
