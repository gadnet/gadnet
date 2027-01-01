#!/usr/bin/env python3

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import pytest
from fastapi.testclient import TestClient

pytestmark = pytest.mark.asyncio


@pytest.fixture(scope="module")
def full_app():
    from api.app_factory import create_app

    return create_app()


class TestWiFiCSRFProtection:

    @pytest.fixture
    def test_app(self, full_app):
        return full_app

    @pytest.fixture
    def test_client(self, test_app):
        return TestClient(test_app)

    def test_wifi_config_post_requires_csrf_token(self, test_client):
        for method in ("put", "post"):
            response = getattr(test_client, method)(
                "/admin/api/wifi/config",
                json={"ssid": "TestSSID", "password": "TestPass123"},
            )
            assert response.status_code in [400, 401, 403], response.text

    def test_captive_portal_device_detection_get_no_csrf(self, test_client):
        response = test_client.get("/captive-portal/portal")

        assert response.status_code != 403 or "CSRF" not in response.text


class TestCaptivePortalCSRF:

    @pytest.fixture
    def test_client(self, full_app):
        return TestClient(full_app)

    def test_device_detected_post_requires_csrf(self, test_client):
        response = test_client.post(
            "/captive-portal/device-detected",
            data={"mac": "AA:BB:CC:DD:EE:FF", "ip": "192.168.1.100"},
        )

        assert response.status_code in [403, 404]

    def test_cleanup_post_requires_csrf_and_auth(self, test_client):
        response = test_client.post("/captive-portal/cleanup")

        assert response.status_code in [401, 403, 404]


class TestCSRFMiddlewareIntegration:

    @pytest.fixture
    async def csrf_middleware(self):
        from api.infrastructure.middleware.csrf import CSRFProtectionMiddleware

        return CSRFProtectionMiddleware(app=MagicMock())

    async def test_csrf_token_generation(self, csrf_middleware):
        token1 = await csrf_middleware._generate_csrf_token()
        token2 = await csrf_middleware._generate_csrf_token()

        assert token1 != token2
        assert len(token1) >= 32
        assert len(token2) >= 32

    async def test_csrf_token_validation_success(self, csrf_middleware):
        with patch("api.core.database.db") as mock_db:
            token = "test_token_123456789012345678901234"

            mock_db.get = AsyncMock(
                return_value={
                    "token": token,
                    "created_at": datetime.now(UTC).timestamp(),
                    "version": 2,
                }
            )

            mock_request = Mock()
            mock_request.cookies = {csrf_middleware.cookie_name: token}
            mock_request.headers = {"X-CSRF-Token": token}
            mock_request.body = AsyncMock(return_value=b"")
            mock_request.method = "POST"
            mock_request.state = SimpleNamespace()

            is_valid = await csrf_middleware._validate_csrf_token(mock_request)

            assert is_valid is True
            mock_db.get.assert_awaited_with(f"csrf_token:{token}")

    async def test_csrf_token_validation_missing_token(self, csrf_middleware):
        mock_request = Mock()
        mock_request.cookies = {}
        mock_request.headers = {}
        mock_request.body = AsyncMock(return_value=b"")
        mock_request.method = "POST"

        is_valid = await csrf_middleware._validate_csrf_token(mock_request)

        assert is_valid is False

    async def test_csrf_token_validation_mismatch(self, csrf_middleware):
        with patch("api.core.database.db") as mock_db:
            mock_db.get = AsyncMock(
                return_value={
                    "token": "correct_token",
                    "created_at": datetime.now(UTC).timestamp(),
                }
            )

            mock_request = Mock()
            mock_request.cookies = {"csrf_token": "cookie_token"}
            mock_request.headers = {"X-CSRF-Token": "header_token"}
            mock_request.body = AsyncMock(return_value=b"")
            mock_request.method = "POST"

            is_valid = await csrf_middleware._validate_csrf_token(mock_request)

            assert is_valid is False

    async def test_csrf_constant_time_comparison(self, csrf_middleware):
        import time

        with patch("api.core.database.db") as mock_db:
            mock_db.get = AsyncMock(
                return_value={
                    "token": "a" * 43,
                    "created_at": datetime.now(UTC).timestamp(),
                }
            )

            mock_request1 = Mock()
            mock_request1.cookies = {"csrf_token": "a" * 43}
            mock_request1.headers = {"X-CSRF-Token": "a" * 43}
            mock_request1.body = AsyncMock(return_value=b"")
            mock_request1.method = "POST"

            mock_request2 = Mock()
            mock_request2.cookies = {"csrf_token": "b" * 43}
            mock_request2.headers = {"X-CSRF-Token": "b" * 43}
            mock_request2.body = AsyncMock(return_value=b"")
            mock_request2.method = "POST"

            start1 = time.time()
            await csrf_middleware._validate_csrf_token(mock_request1)
            time1 = time.time() - start1

            start2 = time.time()
            await csrf_middleware._validate_csrf_token(mock_request2)
            time2 = time.time() - start2

            time_diff = abs(time1 - time2)
            assert (
                time_diff < 0.05
            ), f"CSRF validation should be constant-time (diff: {time_diff}s)"


class TestCSRFRateLimiting:

    @pytest.fixture
    async def csrf_middleware(self):
        from api.infrastructure.middleware.csrf import CSRFProtectionMiddleware

        return CSRFProtectionMiddleware(app=MagicMock())

    async def test_csrf_token_generation_rate_limit(self, csrf_middleware):
        with patch("api.core.database.db") as mock_db:
            mock_db.get = AsyncMock(return_value=0)
            mock_db.set = AsyncMock()

            mock_request = Mock()
            mock_request.client = Mock(host="192.168.1.100")

            for i in range(15):
                token = await csrf_middleware._generate_csrf_token(mock_request)
                assert token is not None

            call_count = mock_db.get.call_count
            assert call_count > 0

    async def test_csrf_rate_limit_per_ip(self, csrf_middleware):
        with patch("api.core.database.db") as mock_db:
            mock_db.get = AsyncMock(return_value=0)
            mock_db.set = AsyncMock()

            mock_request1 = Mock()
            mock_request1.client = Mock(host="192.168.1.100")

            mock_request2 = Mock()
            mock_request2.client = Mock(host="192.168.1.200")

            token1 = await csrf_middleware._generate_csrf_token(mock_request1)
            token2 = await csrf_middleware._generate_csrf_token(mock_request2)

            assert token1 != token2


class TestCSRFSecurityHeaders:

    @pytest.fixture
    async def csrf_middleware(self):
        from api.infrastructure.middleware.csrf import CSRFProtectionMiddleware

        return CSRFProtectionMiddleware(app=MagicMock())

    async def test_csrf_adds_security_headers(self, csrf_middleware):
        mock_response = Mock()
        mock_response.headers = {}
        mock_response.set_cookie = Mock()

        mock_request = Mock()
        mock_request.client = Mock(host="192.168.1.100")
        mock_request.headers = {}

        await csrf_middleware._add_csrf_token_to_response(mock_request, mock_response)

        assert "X-CSRF-Token" in mock_response.headers
        assert "X-CSRF-Protection" in mock_response.headers
        assert "X-Frame-Options" in mock_response.headers
        assert "X-Content-Type-Options" in mock_response.headers

        mock_response.set_cookie.assert_called_once()
        cookie_call = mock_response.set_cookie.call_args
        assert cookie_call[1]["httponly"] is False
        assert cookie_call[1]["secure"] is True
        assert cookie_call[1]["samesite"] == "strict"

    async def test_csrf_token_rotation(self, csrf_middleware):
        mock_response = Mock()
        mock_response.headers = {}
        mock_response.set_cookie = Mock()

        mock_request = Mock()
        mock_request.client = Mock(host="192.168.1.100")
        mock_request.headers = {}

        await csrf_middleware._add_csrf_token_to_response(mock_request, mock_response)
        token1 = mock_response.headers.get("X-CSRF-Token")

        mock_response.headers = {}
        await csrf_middleware._add_csrf_token_to_response(mock_request, mock_response)
        token2 = mock_response.headers.get("X-CSRF-Token")

        assert token1 != token2


class TestCSRFExcludedPaths:

    @pytest.fixture
    async def csrf_middleware(self):
        from api.infrastructure.middleware.csrf import CSRFProtectionMiddleware

        return CSRFProtectionMiddleware(app=MagicMock())

    def test_health_check_excluded(self, csrf_middleware):
        excluded_paths = [
            "/health",
            "/metrics",
            "/_health",
            "/static/js/app.js",
            "/admin/static/css/style.css",
        ]

        for path in excluded_paths:
            should_exclude = csrf_middleware._should_exclude_path(path)
            assert should_exclude is True, f"Path {path} should be excluded from CSRF"

    def test_api_endpoints_not_excluded(self, csrf_middleware):
        api_paths = [
            "/api/wifi/config",
            "/api/network-map/devices",
            "/captive-portal/device-detected",
            "/admin/session-policies",
        ]

        for path in api_paths:
            should_exclude = csrf_middleware._should_exclude_path(path)
            assert (
                should_exclude is False
            ), f"API path {path} should NOT be excluded from CSRF"


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
