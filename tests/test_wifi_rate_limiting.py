#!/usr/bin/env python3

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, Mock, patch

import pytest

pytestmark = pytest.mark.asyncio

_LIMITER = "api.infrastructure.middleware.rate_limiting.limiter"


def _limiter_patches():
    return (
        patch(f"{_LIMITER}.db"),
        patch(
            "api.infrastructure.setup.is_pre_admin_phase",
            AsyncMock(return_value=False),
        ),
    )


class TestCertificateLoginRateLimiting:

    @pytest.fixture
    def mock_request(self):
        request = Mock()
        request.client = Mock()
        request.client.host = "192.168.1.100"
        return request

    async def test_certificate_login_rate_limit_enforcement(self, mock_request):
        with patch(
            "api.infrastructure.middleware.rate_limiting.check_auth_rate_limit",
            new_callable=AsyncMock,
        ) as mock_rate_limit:
            from api.infrastructure.middleware.rate_limiting import RateLimitStatus

            mock_rate_limit.return_value = (
                RateLimitStatus.LIMITED,
                {"retry_after": 300},
            )

            from fastapi import HTTPException

            from api.auth.user_context.endpoints import user_context_login_certificate

            with pytest.raises(HTTPException) as exc_info:
                await user_context_login_certificate(
                    request=mock_request,
                    cert_pem="-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----",
                    cert_pin="1234",
                    device_mac="AA:BB:CC:DD:EE:FF",
                )

            assert exc_info.value.status_code == 429
            assert "Too many" in str(exc_info.value.detail)
            assert mock_rate_limit.await_args.kwargs == {
                "identifier": "192.168.1.100",
                "limit": 5,
                "window_seconds": 300,
            }

    async def test_certificate_login_rate_limit_per_ip(self, mock_request):
        from api.infrastructure.middleware.rate_limiting import (
            RateLimitStatus,
            check_auth_rate_limit,
        )

        with patch(
            "api.infrastructure.middleware.rate_limiting.enhanced.db"
        ) as mock_db:
            mock_db.get = AsyncMock(return_value=0)
            mock_db.set = AsyncMock()
            mock_db.incr = AsyncMock(return_value=1)

            status, details = await check_auth_rate_limit(
                identifier="192.168.1.100", limit=5, window_seconds=300
            )

            assert status != RateLimitStatus.LIMITED

            mock_db.get = AsyncMock(return_value=0)

            status2, details2 = await check_auth_rate_limit(
                identifier="192.168.1.200", limit=5, window_seconds=300
            )

            assert status2 != RateLimitStatus.LIMITED

    async def test_rate_limit_window_expiration(self):
        from api.infrastructure.middleware.rate_limiting import (
            RateLimitStatus,
            check_auth_rate_limit,
        )

        with patch(
            "api.infrastructure.middleware.rate_limiting.enhanced.db"
        ) as mock_db:
            mock_db.get = AsyncMock(return_value=None)
            mock_db.set = AsyncMock()
            mock_db.incr = AsyncMock(return_value=1)

            status, details = await check_auth_rate_limit(
                identifier="192.168.1.100", limit=5, window_seconds=300
            )

            assert status != RateLimitStatus.LIMITED


class TestWiFiConfigRateLimiting:

    @pytest.fixture
    async def wifi_config_manager(self):
        from api.network.wireless.wifi_config import WiFiConfigManager

        manager = WiFiConfigManager()
        return manager

    async def test_wifi_config_change_rate_limit(self, wifi_config_manager):

        from api.infrastructure.middleware.rate_limiting import RateLimitStatus

        write = AsyncMock(return_value=(True, None))
        restart = AsyncMock(return_value=(True, "OK"))
        with patch(
            "api.infrastructure.middleware.rate_limiting.check_auth_rate_limit",
            AsyncMock(
                return_value=(
                    RateLimitStatus.LIMITED,
                    {"retry_after": 1800},
                )
            ),
        ), patch(
            "api.network.wireless.wifi_config.audit_logger.log_security_event",
            AsyncMock(),
        ) as audit, patch.object(
            wifi_config_manager, "_write_and_test_config", write
        ), patch.object(
            wifi_config_manager, "_restart_hostapd", restart
        ):
            success, message = await wifi_config_manager.update_config(
                ssid="NewSSID",
                password="NewPass123",
                username="admin",
            )

        assert success is False
        assert "Too many WiFi configuration changes" in message
        assert "30 minutes" in message
        write.assert_not_awaited()
        restart.assert_not_awaited()
        assert audit.await_args.kwargs["event_type"] == (
            "wifi_config_rate_limit_exceeded"
        )

    async def test_wifi_config_rate_limit_per_user(self, wifi_config_manager):
        pass


class TestCaptivePortalRateLimiting:

    @pytest.fixture
    async def captive_portal_manager(self):
        from api.network.captive_portal.portal import CaptivePortalManager

        return CaptivePortalManager()

    async def test_max_pending_devices_limit(self, captive_portal_manager):
        with patch("api.network.captive_portal.portal.db") as mock_db:
            existing_keys = [f"captive_portal:pending:mac{i}" for i in range(100)]
            mock_db.scan = AsyncMock(return_value=(0, existing_keys))
            mock_db.get = AsyncMock(return_value=None)

            result = await captive_portal_manager.register_new_device(
                mac_address="AA:BB:CC:DD:EE:FF", ip_address="192.168.1.100"
            )

            assert result["success"] is False
            assert "Too many pending devices" in result.get("error", "")

    async def test_authentication_attempts_limited(self, captive_portal_manager):
        mac = "AA:BB:CC:DD:EE:FF"

        with patch("api.network.captive_portal.portal.db") as mock_db:
            mock_db.get = AsyncMock(
                return_value={
                    "mac_address": mac.lower(),
                    "ip_address": "192.168.1.100",
                    "status": "pending",
                    "attempts": 4,
                    "max_attempts": 5,
                    "first_seen": datetime.now(UTC).isoformat(),
                    "last_seen": datetime.now(UTC).isoformat(),
                }
            )
            mock_db.set = AsyncMock(return_value=True)
            mock_db.delete = AsyncMock(return_value=True)

            with patch("api.network.firewall.firewall_manager") as mock_fw:
                mock_fw.remove_device_from_all_zones = AsyncMock(return_value=True)

                result = await captive_portal_manager.handle_authentication_attempt(
                    mac_address=mac, success=False, reason="Invalid certificate"
                )

                assert result is False

                blocked_call = None
                for call in mock_db.set.call_args_list:
                    if "blocked" in str(call[0][0]):
                        blocked_call = call
                        break

                assert blocked_call is not None

    async def test_blocked_device_timeout(self, captive_portal_manager):
        mac = "AA:BB:CC:DD:EE:FF"

        with patch("api.network.captive_portal.portal.db") as mock_db:
            blocked_time = datetime.now(UTC) - timedelta(hours=2)
            blocked_row = {
                "reason": "Too many attempts",
                "blocked_at": blocked_time.isoformat(),
                "attempts": 5,
            }

            async def _get(key, *args, **kwargs):
                if key.startswith("captive_portal:blocked:"):
                    return blocked_row
                return None

            mock_db.get = AsyncMock(side_effect=_get)

            status = await captive_portal_manager.check_device_status(mac)

            assert status["status"] == "blocked"

class TestRateLimitingConfiguration:

    async def test_rate_limit_configuration_values(self):

        from api.network.captive_portal.portal import CaptivePortalManager

        portal = CaptivePortalManager()

        assert portal.max_pending_devices == 100
        assert portal.authorization_timeout == 300

    async def test_rate_limit_not_too_restrictive(self):
        pass


class TestRateLimitingMetrics:

    async def test_rate_limit_violations_logged(self):
        import time

        from api.infrastructure.middleware.rate_limiting import (
            RateLimitStatus,
            check_auth_rate_limit,
        )

        db_patch, phase_patch = _limiter_patches()
        mock_logger = Mock()
        with db_patch as mock_db, phase_patch, patch(
            f"{_LIMITER}.get_module_logger", return_value=mock_logger
        ):
            mock_db.redis_backend.client = None
            now = time.time()
            mock_db.get = AsyncMock(return_value=[now - i for i in range(10)])
            mock_db.set = AsyncMock(return_value=True)

            status, details = await check_auth_rate_limit(
                identifier="192.168.1.100", limit=5, window_seconds=300
            )

        assert status == RateLimitStatus.LIMITED
        assert details["current_count"] == 10
        warnings = [str(call) for call in mock_logger.warning.call_args_list]
        assert any("Rate limited" in w and "192.168.1.100" in w for w in warnings)


class TestRateLimitingRecovery:

    async def test_rate_limit_resets_after_window(self):
        from api.infrastructure.middleware.rate_limiting import (
            RateLimitStatus,
            check_auth_rate_limit,
        )

        with patch(
            "api.infrastructure.middleware.rate_limiting.enhanced.db"
        ) as mock_db:
            mock_db.get = AsyncMock(return_value=None)
            mock_db.set = AsyncMock()
            mock_db.incr = AsyncMock(return_value=1)

            status1, _ = await check_auth_rate_limit(
                identifier="192.168.1.100", limit=5, window_seconds=300
            )

            assert status1 != RateLimitStatus.LIMITED

            mock_db.get = AsyncMock(return_value=4)
            mock_db.incr = AsyncMock(return_value=5)

            status2, _ = await check_auth_rate_limit(
                identifier="192.168.1.100", limit=5, window_seconds=300
            )

            assert status2 != RateLimitStatus.LIMITED

    async def test_manual_rate_limit_reset(self):
        pass


class TestDistributedRateLimiting:

    async def test_rate_limit_works_with_redis(self):
        from api.infrastructure.middleware.rate_limiting import (
            RateLimitStatus,
            check_auth_rate_limit,
        )

        db_patch, phase_patch = _limiter_patches()
        with db_patch as mock_db, phase_patch:
            redis_client = Mock()
            mock_db.redis_backend.client = redis_client
            mock_db.redis_backend.execute_lua = AsyncMock(
                side_effect=lambda script, keys, args: [1, 1, args[0]]
            )
            mock_db._should_attempt_redis = AsyncMock(return_value=True)

            status, details = await check_auth_rate_limit(
                identifier="test", limit=5, window_seconds=300
            )

        assert status == RateLimitStatus.ALLOWED
        assert details["remaining"] == 4
        key = "rate_limit:sliding:auth:test"
        evaluate = mock_db.redis_backend.execute_lua
        evaluate.assert_awaited_once()
        assert evaluate.await_args.args[1] == [key]


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
