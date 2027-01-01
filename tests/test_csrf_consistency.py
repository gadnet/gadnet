#!/usr/bin/env python3

import secrets
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

pytestmark = pytest.mark.asyncio


class TestCSRFTokenManager:

    @pytest.fixture
    def mock_db(self):
        mock = AsyncMock()
        mock.get = AsyncMock(return_value=None)
        mock.set = AsyncMock(return_value=True)
        mock.delete = AsyncMock(return_value=True)
        return mock

    @pytest.fixture
    def mock_logger(self):
        return MagicMock()

    async def test_generate_token_creates_valid_token(self, mock_db, mock_logger):
        with patch(
            "api.infrastructure.middleware.csrf.utils._get_db", return_value=mock_db
        ), patch(
            "api.infrastructure.middleware.csrf.utils._get_module_logger",
            return_value=mock_logger,
        ):
            from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

            token = await CSRFTokenManager.generate_token(
                client_ip="127.0.0.1", user_agent="TestBrowser/1.0", portal_type="http"
            )

            assert token is not None
            assert isinstance(token, str)
            assert len(token) > 0

    async def test_generate_token_stores_in_redis(self, mock_db, mock_logger):
        with patch(
            "api.infrastructure.middleware.csrf.utils._get_db", return_value=mock_db
        ), patch(
            "api.infrastructure.middleware.csrf.utils._get_module_logger",
            return_value=mock_logger,
        ):
            from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

            token = await CSRFTokenManager.generate_token(
                client_ip="192.168.1.100", user_agent="Mozilla/5.0", portal_type="http"
            )

            assert mock_db.set.called
            call_args = mock_db.set.call_args

            token_key = call_args[0][0]
            assert token_key == f"csrf_token:{token}"

            token_data = call_args[0][1]
            assert token_data["client_ip"] == "192.168.1.100"
            assert token_data["portal_type"] == "http"
            assert token_data["version"] == 2
            assert "created_at" in token_data
            assert "user_agent_hash" in token_data

    async def test_generate_token_tracks_portal_type(self, mock_db, mock_logger):
        with patch(
            "api.infrastructure.middleware.csrf.utils._get_db", return_value=mock_db
        ), patch(
            "api.infrastructure.middleware.csrf.utils._get_module_logger",
            return_value=mock_logger,
        ):
            from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

            await CSRFTokenManager.generate_token(
                client_ip="127.0.0.1", portal_type="http"
            )

            http_call = mock_db.set.call_args
            assert http_call[0][1]["portal_type"] == "http"

            mock_db.set.reset_mock()

            await CSRFTokenManager.generate_token(
                client_ip="127.0.0.1", portal_type="https"
            )

            https_call = mock_db.set.call_args
            assert https_call[0][1]["portal_type"] == "https"

    async def test_validate_token_constant_time_comparison(self, mock_db, mock_logger):
        with patch(
            "api.infrastructure.middleware.csrf.utils._get_db", return_value=mock_db
        ), patch(
            "api.infrastructure.middleware.csrf.utils._get_module_logger",
            return_value=mock_logger,
        ):
            from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

            token = secrets.token_urlsafe(32)
            mock_db.get.return_value = {
                "created_at": time.time(),
                "token": token,
                "version": 2,
            }

            is_valid, msg = await CSRFTokenManager.validate_token(
                token=token, cookie_token=token, check_redis=True
            )

            assert is_valid is True
            assert msg == ""

    async def test_validate_token_rejects_mismatch(self, mock_db, mock_logger):
        with patch(
            "api.infrastructure.middleware.csrf.utils._get_db", return_value=mock_db
        ), patch(
            "api.infrastructure.middleware.csrf.utils._get_module_logger",
            return_value=mock_logger,
        ):
            from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

            token1 = secrets.token_urlsafe(32)
            token2 = secrets.token_urlsafe(32)

            is_valid, msg = await CSRFTokenManager.validate_token(
                token=token1, cookie_token=token2, check_redis=False
            )

            assert is_valid is False
            assert "mismatch" in msg.lower()

    async def test_validate_token_rejects_empty(self, mock_db, mock_logger):
        with patch(
            "api.infrastructure.middleware.csrf.utils._get_db", return_value=mock_db
        ), patch(
            "api.infrastructure.middleware.csrf.utils._get_module_logger",
            return_value=mock_logger,
        ):
            from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

            is_valid, msg = await CSRFTokenManager.validate_token(
                token="", cookie_token="valid_token", check_redis=False
            )
            assert is_valid is False

            is_valid, msg = await CSRFTokenManager.validate_token(
                token="valid_token", cookie_token="", check_redis=False
            )
            assert is_valid is False

    async def test_validate_token_checks_redis_expiry(self, mock_db, mock_logger):
        with patch(
            "api.infrastructure.middleware.csrf.utils._get_db", return_value=mock_db
        ), patch(
            "api.infrastructure.middleware.csrf.utils._get_module_logger",
            return_value=mock_logger,
        ):
            from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

            token = secrets.token_urlsafe(32)

            mock_db.get.return_value = {
                "created_at": time.time() - 7200,
                "token": token,
                "version": 2,
            }

            is_valid, msg = await CSRFTokenManager.validate_token(
                token=token, cookie_token=token, check_redis=True
            )

            assert is_valid is False
            assert "expired" in msg.lower()

    async def test_validate_token_checks_redis_existence(self, mock_db, mock_logger):
        with patch(
            "api.infrastructure.middleware.csrf.utils._get_db", return_value=mock_db
        ), patch(
            "api.infrastructure.middleware.csrf.utils._get_module_logger",
            return_value=mock_logger,
        ):
            from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

            token = secrets.token_urlsafe(32)
            mock_db.get.return_value = None

            is_valid, msg = await CSRFTokenManager.validate_token(
                token=token, cookie_token=token, check_redis=True
            )

            assert is_valid is False
            assert "not found" in msg.lower()

    async def test_token_normalization(self, mock_db, mock_logger):
        with patch(
            "api.infrastructure.middleware.csrf.utils._get_db", return_value=mock_db
        ), patch(
            "api.infrastructure.middleware.csrf.utils._get_module_logger",
            return_value=mock_logger,
        ):
            from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

            short_token = "abc"
            normalized = CSRFTokenManager._normalize_token(short_token)
            assert len(normalized) == CSRFTokenManager.TOKEN_LENGTH

            long_token = "a" * 100
            normalized = CSRFTokenManager._normalize_token(long_token)
            assert len(normalized) == CSRFTokenManager.TOKEN_LENGTH

            empty_token = ""
            normalized = CSRFTokenManager._normalize_token(empty_token)
            assert len(normalized) == CSRFTokenManager.TOKEN_LENGTH

    async def test_https_transition_validation(self, mock_db, mock_logger):
        with patch(
            "api.infrastructure.middleware.csrf.utils._get_db", return_value=mock_db
        ), patch(
            "api.infrastructure.middleware.csrf.utils._get_module_logger",
            return_value=mock_logger,
        ):
            from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

            token = secrets.token_urlsafe(32)
            client_ip = "192.168.1.50"

            mock_db.get.return_value = {
                "created_at": time.time(),
                "token": token,
                "client_ip": client_ip,
                "portal_type": "http",
                "version": 2,
            }

            is_valid = await CSRFTokenManager.is_token_valid_for_https_transition(
                token=token, client_ip=client_ip
            )
            assert is_valid is True

            is_valid = await CSRFTokenManager.is_token_valid_for_https_transition(
                token=token, client_ip="10.0.0.1"
            )
            assert is_valid is False

    async def test_https_transition_rejects_https_tokens(self, mock_db, mock_logger):
        with patch(
            "api.infrastructure.middleware.csrf.utils._get_db", return_value=mock_db
        ), patch(
            "api.infrastructure.middleware.csrf.utils._get_module_logger",
            return_value=mock_logger,
        ):
            from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

            token = secrets.token_urlsafe(32)
            client_ip = "192.168.1.50"

            mock_db.get.return_value = {
                "created_at": time.time(),
                "token": token,
                "client_ip": client_ip,
                "portal_type": "https",
                "version": 2,
            }

            is_valid = await CSRFTokenManager.is_token_valid_for_https_transition(
                token=token, client_ip=client_ip
            )
            assert is_valid is False

    async def test_rate_limiting(self, mock_db, mock_logger):
        with patch(
            "api.infrastructure.middleware.csrf.utils._get_db", return_value=mock_db
        ), patch(
            "api.infrastructure.middleware.csrf.utils._get_module_logger",
            return_value=mock_logger,
        ):
            from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

            mock_db.get.return_value = CSRFTokenManager.RATE_LIMIT_MAX + 5

            token = await CSRFTokenManager.generate_token(
                client_ip="127.0.0.1", portal_type="http"
            )

            assert token is not None
            mock_logger.warning.assert_called()
            stored = [c.args[0] for c in mock_db.set.await_args_list]
            assert not any(k.startswith("csrf_token:") for k in stored)

    async def test_revoke_token(self, mock_db, mock_logger):
        with patch(
            "api.infrastructure.middleware.csrf.utils._get_db", return_value=mock_db
        ), patch(
            "api.infrastructure.middleware.csrf.utils._get_module_logger",
            return_value=mock_logger,
        ):
            from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

            token = secrets.token_urlsafe(32)

            mock_db.get.return_value = {"token": token}

            result = await CSRFTokenManager.revoke_token(token)
            assert result is True
            mock_db.delete.assert_called_once()

            mock_db.reset_mock()

            mock_db.get.return_value = None

            result = await CSRFTokenManager.revoke_token(token)
            assert result is False


class TestHTTPCaptivePortalCSRF:

    @pytest.fixture
    def mock_db(self):
        mock = AsyncMock()
        mock.get = AsyncMock(return_value=None)
        mock.set = AsyncMock(return_value=True)
        return mock

    async def test_captive_portal_generates_csrf_token(self, mock_db):
        with patch(
            "api.infrastructure.middleware.csrf.utils._get_db", return_value=mock_db
        ), patch(
            "api.infrastructure.middleware.csrf.utils._get_module_logger",
            return_value=MagicMock(),
        ):

            from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

            token = await CSRFTokenManager.generate_token(
                client_ip="192.168.100.50",
                user_agent="Safari/605.1.15",
                portal_type="http",
            )

            assert mock_db.set.called
            call_args = mock_db.set.call_args[0]
            assert call_args[1]["portal_type"] == "http"


class TestCSRFMiddlewareConsistency:

    @pytest.fixture
    def mock_db(self):
        mock = AsyncMock()
        mock.get = AsyncMock(return_value=None)
        mock.set = AsyncMock(return_value=True)
        return mock

    async def test_middleware_delegates_to_token_manager(self, mock_db):
        with patch(
            "api.infrastructure.middleware.csrf.utils._get_db", return_value=mock_db
        ), patch(
            "api.infrastructure.middleware.csrf.utils._get_module_logger",
            return_value=MagicMock(),
        ), patch(
            "api.infrastructure.middleware.csrf.middleware._get_db",
            return_value=mock_db,
        ):

            from api.infrastructure.middleware.csrf import CSRFProtectionMiddleware

            middleware = CSRFProtectionMiddleware(app=MagicMock())

            mock_request = MagicMock()
            mock_request.client = MagicMock()
            mock_request.client.host = "10.0.0.1"
            mock_request.headers = {"user-agent": "TestAgent/1.0"}

            token = await middleware._generate_csrf_token(mock_request)

            assert token is not None
            assert isinstance(token, str)
            assert len(token) > 0

            mock_db.set.assert_called()
            call_args = mock_db.set.call_args[0]
            assert call_args[1]["portal_type"] == "https"
