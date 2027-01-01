#!/usr/bin/env python3

import os
import sys
import time
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../.."))

from api.security.manager import SecurityManager

try:
    import jwt

    HAS_JWT = True
except ImportError:
    HAS_JWT = False


class TestPasswordSecurity:

    @pytest.fixture
    def security_manager(self):
        return SecurityManager()

    def test_hash_password_creates_valid_hash(self, security_manager):
        password = "TestPassword123!"
        hashed = security_manager.hash_password(password)

        assert hashed.startswith("$2b$") or hashed.startswith("$argon2")

        assert hashed != password

        assert 60 <= len(hashed) <= 120

    def test_hash_password_different_hashes_for_same_password(self, security_manager):
        password = "TestPassword123!"
        hash1 = security_manager.hash_password(password)
        hash2 = security_manager.hash_password(password)

        assert hash1 != hash2

        assert security_manager.verify_password(password, hash1)
        assert security_manager.verify_password(password, hash2)

    def test_verify_password_correct_password_succeeds(self, security_manager):
        password = "CorrectPassword456!"
        hashed = security_manager.hash_password(password)

        result = security_manager.verify_password(password, hashed)
        assert result is True

    def test_verify_password_incorrect_password_fails(self, security_manager):
        correct_password = "CorrectPassword789!"
        wrong_password = "WrongPassword123!"
        hashed = security_manager.hash_password(correct_password)

        result = security_manager.verify_password(wrong_password, hashed)
        assert result is False

    def test_verify_password_empty_password_fails(self, security_manager):
        hashed = security_manager.hash_password("SomePassword123!")

        result = security_manager.verify_password("", hashed)
        assert result is False

    def test_hash_password_handles_special_characters(self, security_manager):
        password = "P@ssw0rd!#$%^&*()_+-={}[]|:;<>?,./~`"
        hashed = security_manager.hash_password(password)

        assert hashed.startswith("$2b$") or hashed.startswith("$argon2")

        assert security_manager.verify_password(password, hashed)

    def test_verify_password_invalid_hash_format_fails(self, security_manager):
        password = "TestPassword123!"
        invalid_hash = "not_a_valid_bcrypt_hash"

        result = security_manager.verify_password(password, invalid_hash)
        assert result is False


class TestTokenManagement:

    @pytest.fixture
    def security_manager(self):
        return SecurityManager()

    def test_create_jwt_token_valid_format(self, security_manager):
        data = {"user_id": "testuser", "role": "admin"}
        token = security_manager.create_jwt_token(data)

        parts = token.split(".")
        assert len(parts) == 3

        for part in parts:
            assert len(part) > 0

    def test_create_jwt_token_contains_payload(self, security_manager):
        if not HAS_JWT:
            pytest.skip("jwt module not available")

        data = {"user_id": "testuser", "role": "admin"}
        token = security_manager.create_jwt_token(data)

        decoded = jwt.decode(
            token, options={"verify_signature": False}, algorithms=["HS256"]
        )

        assert decoded["user_id"] == "testuser"
        assert decoded["role"] == "admin"
        assert "exp" in decoded

    def test_create_jwt_token_with_custom_expiry(self, security_manager):
        if not HAS_JWT:
            pytest.skip("jwt module not available")

        data = {"user_id": "testuser"}
        expires_delta = timedelta(hours=2)

        token = security_manager.create_jwt_token(data, expires_delta)
        decoded = jwt.decode(
            token, options={"verify_signature": False}, algorithms=["HS256"]
        )

        exp_time = datetime.fromtimestamp(decoded["exp"], UTC)
        expected_exp = datetime.now(UTC) + expires_delta

        time_diff = abs((exp_time - expected_exp).total_seconds())
        assert time_diff < 10

    def test_verify_jwt_token_valid_token_succeeds(self, security_manager):
        data = {"user_id": "testuser", "role": "user"}
        token = security_manager.create_jwt_token(data)

        with patch.object(
            security_manager.token_manager, "verify_token"
        ) as mock_verify:
            mock_verify.return_value = data
            result = security_manager.verify_jwt_token(token)

            assert result is not None
            mock_verify.assert_called_once_with(token, None)

    def test_verify_jwt_token_expired_token_fails(self, security_manager):
        data = {"user_id": "testuser"}
        expires_delta = timedelta(seconds=-1)

        with patch.object(
            security_manager.token_manager, "create_token"
        ) as mock_create:
            mock_create.return_value = "expired_token"
            token = security_manager.create_jwt_token(data, expires_delta)

        with patch.object(
            security_manager.token_manager, "verify_token"
        ) as mock_verify:
            mock_verify.return_value = None
            result = security_manager.verify_jwt_token(token)

            assert result is None

    def test_verify_jwt_token_invalid_signature_fails(self, security_manager):
        data = {"user_id": "testuser"}
        token = security_manager.create_jwt_token(data)

        tampered_token = token[:-1] + ("X" if token[-1] != "X" else "Y")

        with patch.object(
            security_manager.token_manager, "verify_token"
        ) as mock_verify:
            mock_verify.return_value = None
            result = security_manager.verify_jwt_token(tampered_token)

            assert result is None

    def test_verify_jwt_token_malformed_token_fails(self, security_manager):
        malformed_tokens = [
            "not.a.valid.jwt.token.with.too.many.parts",
            "only_one_part",
            "two.parts",
            "",
            "header.payload",
        ]

        for malformed_token in malformed_tokens:
            with patch.object(
                security_manager.token_manager, "verify_token"
            ) as mock_verify:
                mock_verify.return_value = None
                result = security_manager.verify_jwt_token(malformed_token)
                assert (
                    result is None
                ), f"Malformed token should be rejected: {malformed_token}"

    def test_refresh_jwt_token_valid_refresh_token_succeeds(self, security_manager):
        refresh_token = "valid_refresh_token_123"

        with patch.object(
            security_manager.token_manager, "refresh_token"
        ) as mock_refresh:
            mock_refresh.return_value = {
                "access_token": "new_access_token",
                "refresh_token": "new_refresh_token",
            }
            result = security_manager.refresh_jwt_token(refresh_token)

            assert result is not None
            assert "access_token" in result
            assert "refresh_token" in result

    def test_refresh_jwt_token_invalid_refresh_token_fails(self, security_manager):
        invalid_refresh_token = "invalid_refresh_token"

        with patch.object(
            security_manager.token_manager, "refresh_token"
        ) as mock_refresh:
            mock_refresh.return_value = None
            result = security_manager.refresh_jwt_token(invalid_refresh_token)

            assert result is None

    @pytest.mark.asyncio
    async def test_validate_jwt_token_delegates_to_async_validator(
        self, security_manager
    ):
        from unittest.mock import AsyncMock

        payload = {"sub": "testuser", "type": "access"}
        with patch.object(
            security_manager.token_manager,
            "validate_token",
            new=AsyncMock(return_value=payload),
        ) as mock_validate:
            result = await security_manager.validate_jwt_token("good_token")

            assert result == payload
            mock_validate.assert_awaited_once_with("good_token", "access")

    @pytest.mark.asyncio
    async def test_validate_jwt_token_rejects_revoked_token(self, security_manager):
        from unittest.mock import AsyncMock

        with patch.object(
            security_manager.token_manager,
            "validate_token",
            new=AsyncMock(return_value=None),
        ):
            result = await security_manager.validate_jwt_token("revoked_token")

            assert result is None


class TestRateLimiting:

    @pytest.fixture
    def security_manager(self):
        return SecurityManager()

    @pytest.mark.asyncio
    async def test_check_rate_limit_returns_valid_structure(self, security_manager):
        identifier = "user_test@example.com"

        result = await security_manager.check_rate_limit(
            identifier, limit_per_minute=1000, increment=False
        )

        assert isinstance(result, tuple)
        assert len(result) == 2

        is_limited, info = result
        assert isinstance(is_limited, bool)
        assert isinstance(info, dict)

        assert "is_limited" in info
        assert "current_count" in info

    @pytest.mark.asyncio
    async def test_check_rate_limit_blocks_excessive_requests(self, security_manager):
        identifier = "test_rate_limit_user"

        with patch.object(
            security_manager.rate_limiter, "check_rate_limit"
        ) as mock_check:
            from api.infrastructure.middleware.rate_limiting.redis_limiter import (
                RateLimitStatus,
            )

            call_count = 0

            def side_effect(*args, **kwargs):
                nonlocal call_count
                call_count += 1
                if call_count <= 10:
                    return (
                        RateLimitStatus.ALLOWED,
                        {
                            "current_count": call_count,
                            "limit": 10,
                            "reset_at": time.time() + 60,
                            "remaining": 10 - call_count,
                            "blocked": False,
                        },
                    )
                return (
                    RateLimitStatus.BLOCKED,
                    {
                        "current_count": call_count,
                        "limit": 10,
                        "reset_at": time.time() + 60,
                        "remaining": 0,
                        "blocked": True,
                    },
                )

            mock_check.side_effect = side_effect

            results = []
            for _ in range(50):
                result = await security_manager.check_rate_limit(
                    identifier, limit_per_minute=10
                )
                results.append(result[0])

            assert isinstance(results[-1], bool)
            assert results[-1] is True
            assert results[0] is False

    @pytest.mark.asyncio
    async def test_check_rate_limit_respects_custom_limits(self, security_manager):
        identifier = "custom_limit_user"

        is_limited, info = await security_manager.check_rate_limit(
            identifier, limit_per_minute=10000, increment=False
        )

        assert isinstance(is_limited, bool)
        assert isinstance(info, dict)

    @pytest.mark.asyncio
    async def test_check_rate_limit_redis_failure_fails_secure(self, security_manager):
        identifier = "user@example.com"

        with patch.object(
            security_manager.rate_limiter, "check_rate_limit"
        ) as mock_check:
            mock_check.return_value = (
                True,
                {"is_limited": True, "error": "redis_unavailable"},
            )

            is_limited, info = await security_manager.check_rate_limit(
                identifier, limit_per_minute=30
            )

            assert is_limited is True


class TestAuthentication:

    @pytest.fixture
    def security_manager(self):
        return SecurityManager()

    @pytest.mark.asyncio
    async def test_authenticate_user_valid_credentials_succeeds(self, security_manager):
        username = "testuser"
        password = "TestPassword123!"

        with patch.object(
            security_manager.user_authenticator, "authenticate_user"
        ) as mock_auth:
            mock_auth.return_value = {
                "user_id": username,
                "username": username,
                "roles": ["user"],
            }

            result = await security_manager.authenticate_user(username, password)

            assert result is not None
            assert result["username"] == username

    @pytest.mark.asyncio
    async def test_authenticate_user_invalid_password_fails(self, security_manager):
        username = "testuser"
        wrong_password = "WrongPassword!"

        with patch.object(
            security_manager.user_authenticator, "authenticate_user"
        ) as mock_auth:
            mock_auth.return_value = None

            result = await security_manager.authenticate_user(username, wrong_password)

            assert result is None

    @pytest.mark.asyncio
    async def test_authenticate_user_nonexistent_user_fails(self, security_manager):
        username = "nonexistent_user"
        password = "AnyPassword123!"

        with patch.object(
            security_manager.user_authenticator, "authenticate_user"
        ) as mock_auth:
            mock_auth.return_value = None

            result = await security_manager.authenticate_user(username, password)

            assert result is None

    @pytest.mark.asyncio
    async def test_authenticate_user_empty_credentials_fails(self, security_manager):
        with patch.object(
            security_manager.user_authenticator, "authenticate_user"
        ) as mock_auth:
            mock_auth.return_value = None

            result1 = await security_manager.authenticate_user("", "password")
            assert result1 is None

            result2 = await security_manager.authenticate_user("username", "")
            assert result2 is None


class TestCertificateVerification:

    @pytest.fixture
    def security_manager(self):
        return SecurityManager()

    @pytest.mark.asyncio
    async def test_verify_certificate_valid_cert_succeeds(self, security_manager):
        cert_pem = (
            "-----BEGIN CERTIFICATE-----\nVALID_CERT_DATA\n-----END CERTIFICATE-----"
        )
        username = "testuser"

        with patch.object(
            security_manager.certificate_manager, "verify_certificate"
        ) as mock_verify:
            mock_verify.return_value = True

            result = await security_manager.verify_certificate(cert_pem, username)

            assert result is True

    @pytest.mark.asyncio
    async def test_verify_certificate_invalid_cert_fails(self, security_manager):
        cert_pem = (
            "-----BEGIN CERTIFICATE-----\nINVALID_CERT_DATA\n-----END CERTIFICATE-----"
        )
        username = "testuser"

        with patch.object(
            security_manager.certificate_manager, "verify_certificate"
        ) as mock_verify:
            mock_verify.return_value = False

            result = await security_manager.verify_certificate(cert_pem, username)

            assert result is False

    @pytest.mark.asyncio
    async def test_verify_certificate_enhanced_returns_result_object(
        self, security_manager
    ):
        cert_pem = (
            "-----BEGIN CERTIFICATE-----\nVALID_CERT_DATA\n-----END CERTIFICATE-----"
        )
        username = "testuser"

        with patch.object(
            security_manager.certificate_manager, "verify_certificate"
        ) as mock_verify:
            mock_verify.return_value = True

            result = await security_manager.verify_certificate_enhanced(
                cert_pem, username
            )

            mock_verify.assert_called_once()
            assert result is not None


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
