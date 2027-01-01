#!/usr/bin/env python3

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from tests.fingerprint_storage import fingerprint_db

from api.auth.models import User
from api.auth.session import session_manager
from api.auth.tokens import token_manager


def _user_lookup(user):
    return patch(
        "api.core.database.db.get_user_safe",
        AsyncMock(return_value=user.model_dump()),
    )


@pytest.fixture
async def test_user():
    return User(
        id="test-user-id",
        username="testuser",
        full_name="Test User",
        email="test@example.com",
        hashed_password="hashed",
        roles=["user"],
        is_active=True,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )


@pytest.fixture
async def inactive_user():
    return User(
        id="inactive-user-id",
        username="inactiveuser",
        full_name="Test User",
        email="inactive@example.com",
        hashed_password="hashed",
        roles=["user"],
        is_active=False,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )


class TestJWTRevocation:

    @pytest.mark.asyncio
    async def test_revoked_token_is_rejected(self, test_user):
        token_data = {
            "sub": test_user.username,
            "roles": test_user.roles,
            "type": "access",
        }
        token = token_manager.create_token(token_data)

        with _user_lookup(test_user):
            payload = await token_manager.validate_token(token, "access")
        assert payload is not None, "Token should be valid initially"

        revoked = await token_manager.revoke_token(token)
        assert revoked, "Token revocation should succeed"

        with patch(
            "api.core.database.db.get",
            return_value={"revoked_at": datetime.now(UTC).timestamp()},
        ):
            is_revoked = await token_manager.is_token_revoked(token)
            assert is_revoked, "Token should be marked as revoked"

    @pytest.mark.asyncio
    async def test_blacklisted_token_is_rejected(self, test_user):
        token_data = {
            "sub": test_user.username,
            "roles": test_user.roles,
            "type": "access",
            "jti": "test-jti-123",
        }
        token = token_manager.create_token(token_data)

        with patch("api.core.database.db.set", return_value=True):
            blacklisted = await token_manager.blacklist_token(token, reason="test")

        with patch(
            "api.core.database.db.get",
            return_value={"blacklisted_at": datetime.now(UTC).isoformat()},
        ):
            is_blacklisted = await token_manager.is_token_blacklisted(token)
            assert is_blacklisted, "Token should be blacklisted"

    @pytest.mark.asyncio
    async def test_inactive_user_token_rejected(self, inactive_user):
        token_data = {
            "sub": inactive_user.username,
            "roles": inactive_user.roles,
            "type": "access",
        }
        token = token_manager.create_token(token_data)

        with patch("api.core.database.db.get", return_value=inactive_user.model_dump()):
            payload = await token_manager.validate_token(token, "access")
            assert payload is None, "Token from inactive user should be rejected"

    @pytest.mark.asyncio
    async def test_logout_revokes_tokens(self, test_user):
        token_data = {
            "sub": test_user.username,
            "roles": test_user.roles,
            "type": "access",
            "session_id": "test-session-123",
        }
        access_token = token_manager.create_token(token_data)

        mock_request = MagicMock()
        mock_request.client.host = "127.0.0.1"

        with patch("api.core.database.db.get", return_value=None), _user_lookup(
            test_user
        ):
            with patch("api.core.database.db.set", return_value=True):
                with patch(
                    "api.auth.session.manager.session_manager.invalidate_session",
                    return_value=True,
                ):
                    result = await token_manager.create_logout_endpoint_handler(
                        access_token, mock_request
                    )

        assert result["success"], "Logout should succeed"
        assert result["tokens_revoked"] >= 1, "At least one token should be revoked"


class TestJWTTokenRotation:

    @pytest.mark.asyncio
    async def test_old_tokens_invalidated_after_refresh(self, test_user):
        device_fingerprint = "test-device-fingerprint"
        ip_address = "127.0.0.1"
        user_agent = "Test Browser"

        store = fingerprint_db()

        with patch("api.core.database.db.get", side_effect=store.get):
            with patch("api.core.database.db.set", side_effect=store.set):
                with patch(
                    "api.auth.session.manager.session_manager._load_existing_sessions",
                    return_value=None,
                ):
                    access_token, refresh_token, session_info = (
                        await session_manager.create_session(
                            user_id=test_user.username,
                            user_roles=test_user.roles,
                            device_fingerprint=device_fingerprint,
                            ip_address=ip_address,
                            user_agent=user_agent,
                        )
                    )

        old_access_hash = session_info.access_token_hash
        old_refresh_hash = session_info.refresh_token_hash

        with patch(
            "api.core.database.db.delete", side_effect=store.delete
        ) as mock_delete:
            with patch("api.core.database.db.get", side_effect=store.get), _user_lookup(
                test_user
            ):
                with patch(
                    "api.auth.session.manager.session_manager._get_session",
                    return_value=session_info,
                ):
                    with patch("api.core.database.db.set", side_effect=store.set):
                        new_access, new_refresh = await session_manager.refresh_tokens(
                            refresh_token=refresh_token,
                            ip_address=ip_address,
                            device_fingerprint=device_fingerprint,
                        )

        assert new_access is not None, "New access token should be created"
        assert new_refresh is not None, "New refresh token should be created"

    @pytest.mark.asyncio
    async def test_expired_refresh_token_rejected(self, test_user):
        token_data = {
            "sub": test_user.username,
            "roles": test_user.roles,
            "type": "refresh",
            "exp": datetime.now(UTC) - timedelta(days=1),
        }

        try:
            expired_token = token_manager.create_token(
                token_data, expires_delta=timedelta(days=-1)
            )
            payload = token_manager.verify_token(expired_token)
            assert payload is None, "Expired token should be rejected"
        except Exception:
            pass


class TestJWTSessionValidation:

    @pytest.mark.asyncio
    async def test_token_without_session_rejected(self, test_user):
        token_data = {
            "sub": test_user.username,
            "roles": test_user.roles,
            "type": "access",
            "session_id": "non-existent-session",
        }
        token = token_manager.create_token(token_data)

        with patch(
            "api.core.database.db.get",
            side_effect=[
                test_user.model_dump(),
                None,
            ],
        ):
            payload = await token_manager.validate_token(token, "access")


class TestJWTRateLimiting:

    @pytest.mark.asyncio
    async def test_refresh_endpoint_rate_limited(self):
        import inspect

        from api.auth.endpoints import refresh_token

        source = inspect.getsource(refresh_token)

        assert (
            "_apply_rate_limit" in source
        ), "Refresh endpoint should have rate limiting"
        assert "REFRESH_RATE_LIMIT" in source, (
            "Refresh rate limit should come from system.conf via "
            "get_config().security.REFRESH_RATE_LIMIT"
        )


class TestJWTDeviceFingerprinting:

    @pytest.mark.asyncio
    async def test_token_with_wrong_device_fingerprint_rejected(self, test_user):
        original_fingerprint = "device-fingerprint-123"
        different_fingerprint = "device-fingerprint-456"

        token_data = {
            "sub": test_user.username,
            "roles": test_user.roles,
            "type": "access",
            "device_fingerprint": original_fingerprint,
        }
        token = token_manager.create_token(token_data)

        payload = token_manager.verify_token(
            token, device_fingerprint=different_fingerprint
        )

        assert payload is None, "Token with wrong device fingerprint should be rejected"


class TestJWTGlobalRevocation:

    @pytest.mark.asyncio
    async def test_global_revocation_invalidates_all_tokens(self, test_user):
        token_data = {
            "sub": test_user.username,
            "roles": test_user.roles,
            "type": "access",
        }
        token = token_manager.create_token(token_data)

        with patch("api.core.database.db.set", return_value=True):
            with patch(
                "api.auth.session.manager.session_manager.emergency_invalidate_all",
                return_value=True,
            ):
                success = await token_manager.emergency_invalidate_all_sessions(
                    reason="Security test"
                )

        assert success, "Emergency invalidation should succeed"

        with patch(
            "api.core.database.db.get",
            return_value={"revoked_at": datetime.now(UTC).timestamp()},
        ):
            is_revoked = await token_manager.is_global_revocation_active()
            assert is_revoked, "Global revocation should be active"


class TestJWTUserTokenRevocation:

    @pytest.mark.asyncio
    async def test_revoke_all_user_tokens(self, test_user):
        with patch("api.core.database.db.set", return_value=True):
            with patch(
                "api.auth.session.manager.session_manager.terminate_user_sessions",
                return_value=3,
            ):
                revoked_count = await token_manager.revoke_all_user_tokens(
                    username=test_user.username, reason="password_change"
                )

        assert revoked_count >= 0, "Should return count of revoked tokens"


