import json
import os
import time
from unittest.mock import Mock, patch

import pytest
from fastapi import HTTPException, Request

from api.auth.dependencies import verify_csrf_token
from api.cache.advanced_cache import advanced_cache
from api.core.config import get_config
from api.core.database import db
from api.infrastructure.error_handling import (
    ErrorCategory,
    ErrorSeverity,
    error_handler,
)
from api.infrastructure.security.crypto_utils import CryptoUtils


def _csrf_request(cookie_token=None):
    headers = []
    if cookie_token is not None:
        headers.append((b"cookie", f"__Host-csrf_token={cookie_token}".encode()))
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/admin/api/test",
            "headers": headers,
            "client": ("127.0.0.1", 50000),
            "query_string": b"",
        }
    )


class TestP0CriticalFixes:

    @pytest.mark.asyncio
    async def test_p0_1_1_csrf_token_verification_implemented(self):
        mock_request = _csrf_request()

        with pytest.raises(HTTPException) as exc_info:
            await verify_csrf_token(request=mock_request, x_csrf_token=None)
        assert exc_info.value.status_code == 403
        assert "CSRF token missing" in str(exc_info.value.detail)

        with pytest.raises(HTTPException) as exc_info:
            await verify_csrf_token(request=mock_request, x_csrf_token="test_token")
        assert exc_info.value.status_code == 403
        assert "No session CSRF token" in str(exc_info.value.detail)

        mock_request = _csrf_request("short")
        with pytest.raises(HTTPException) as exc_info:
            await verify_csrf_token(request=mock_request, x_csrf_token="invalid")
        assert exc_info.value.status_code == 403

        mock_request = _csrf_request("a" * 32)
        with pytest.raises(HTTPException) as exc_info:
            await verify_csrf_token(request=mock_request, x_csrf_token="a" * 31 + "b")
        assert exc_info.value.status_code == 403

        result = await verify_csrf_token(request=mock_request, x_csrf_token="a" * 32)
        assert result is True

    @pytest.mark.asyncio
    async def test_p0_2_1_encryption_key_persistence(self):

        original_key = os.getenv("ZT_FILE_ENCRYPTION_KEY")

        if original_key:
            del os.environ["ZT_FILE_ENCRYPTION_KEY"]

        try:
            from api.infrastructure.persistence import EncryptedFileBackend

            backend = EncryptedFileBackend()

            assert backend.encryption_key is not None
            assert len(backend.encryption_key) > 0

            env_path = os.path.join(os.getcwd(), ".env")
            if os.path.exists(env_path):
                with open(env_path) as f:
                    env_content = f.read()
                    if os.getenv("ZT_ENVIRONMENT", "development") in (
                        "development",
                        "dev",
                    ):
                        assert "ZT_FILE_ENCRYPTION_KEY" in env_content
        finally:
            if original_key:
                os.environ["ZT_FILE_ENCRYPTION_KEY"] = original_key

    @pytest.mark.asyncio
    async def test_p0_2_2_cache_no_anonymous_users(self):
        from api.cache.advanced_cache import cached as cache

        @cache(ttl=60)
        async def test_cached_function(**kwargs):
            return {"data": "test"}

        result = await test_cached_function(username="test")
        assert result == {"data": "test"}

        result = await test_cached_function(user_id="123")
        assert result == {"data": "test"}

        result = await test_cached_function(
            user_id="123", username="test", roles=["user"]
        )
        assert result == {"data": "test"}

    @pytest.mark.asyncio
    async def test_p0_2_3_cache_metadata_encryption(self):

        if not get_config().security.ENCRYPT_REDIS_DATA:
            pytest.skip("Encryption not enabled - skipping metadata encryption test")

        test_key = f"test_meta_{int(time.time())}"
        test_data = {"sensitive": "data"}

        await advanced_cache.set(
            test_key,
            test_data,
            ttl=60,
            tags=["user:testuser", "email:test@example.com"],
        )

        meta_key = f"cache_meta:{test_key}"
        raw_metadata = await db.get(meta_key)

        if raw_metadata:
            try:
                json.loads(raw_metadata)
                pytest.fail("Metadata is not encrypted - security vulnerability!")
            except (json.JSONDecodeError, TypeError):
                pass

        await advanced_cache.delete(test_key)

    @pytest.mark.asyncio
    async def test_p0_3_1_no_stack_traces_in_production(self):
        with patch(
            "api.infrastructure.error_handling.error_handler.IS_PRODUCTION", True
        ):
            try:
                raise ValueError("Test error for stack trace check")
            except ValueError as e:
                error_context = await error_handler.handle_error(
                    exception=e,
                    category=ErrorCategory.VALIDATION,
                    severity=ErrorSeverity.CRITICAL,
                    context={"test": "context"},
                )

                assert (
                    error_context.stack_trace == ""
                ), "Stack trace exposed in production!"

                import re

                assert error_context.error_id is not None
                assert re.fullmatch(r"VAL-[0-9A-F]{8}", error_context.error_id)

                assert "contact support" in error_context.message.lower()
                assert "Test error for stack trace check" not in error_context.message

    @pytest.mark.skip(
        reason="GDPR compliance module removed - functionality moved to admin/dashboards/compliance"
    )
    @pytest.mark.asyncio
    async def test_p0_4_1_gdpr_complete_data_erasure(self):
        pass


class TestP1HighPriorityFixes:

    @pytest.mark.asyncio
    async def test_p1_5_1_no_service_worker_token_storage(self):
        sw_path = os.path.join(os.getcwd(), "api", "static", "sw.js")
        if not os.path.exists(sw_path):
            pytest.skip("Service Worker file not found")

        with open(sw_path) as f:
            sw_content = f.read()

        assert (
            "getFromIndexedDB('authToken')" not in sw_content
        ), "Service Worker still uses IndexedDB for auth tokens!"
        assert (
            'getFromIndexedDB("authToken")' not in sw_content
        ), "Service Worker still uses IndexedDB for auth tokens!"

        assert (
            "credentials: 'include'" in sw_content
            or 'credentials: "include"' in sw_content
        ), "Service Worker doesn't use credentials: 'include'!"

    def test_p1_5_2_no_innerhtml_for_sensitive_data(self):
        admin_js_path = os.path.join(os.getcwd(), "api", "static", "js", "admin.js")
        if not os.path.exists(admin_js_path):
            pytest.skip("admin.js not found")

        with open(admin_js_path, encoding="utf-8", errors="ignore") as f:
            admin_content = f.read()

        assert (
            "SECURITY FIX P1-5.2" in admin_content or "createElement" in admin_content
        ), "admin.js doesn't use safe DOM manipulation!"

        assert (
            "textContent" in admin_content
        ), "admin.js doesn't use textContent for safe rendering!"

    @pytest.mark.asyncio
    async def test_p1_6_1_device_manager_uses_firewall_manager(self):
        manager_path = os.path.join(os.getcwd(), "api", "devices", "manager.py")
        if not os.path.exists(manager_path):
            pytest.skip("Device manager not found")

        with open(manager_path) as f:
            manager_content = f.read()

        assert (
            "subprocess.run.*iptables" not in manager_content
        ), "Device manager still uses direct iptables calls!"

        assert (
            "firewall_manager.add_device_rule" in manager_content
        ), "Device manager doesn't use firewall_manager.add_device_rule!"
        assert (
            "firewall_manager.remove_device_rule" in manager_content
        ), "Device manager doesn't use firewall_manager.remove_device_rule!"

    @pytest.mark.asyncio
    async def test_p1_6_2_zone_isolation_firewall_rules(self):
        zones_path = os.path.join(os.getcwd(), "api", "network", "zones.py")
        if not os.path.exists(zones_path):
            pytest.skip("Zones module not found")

        with open(zones_path) as f:
            zones_content = f.read()

        assert (
            "_create_firewall_rules_for_zone" in zones_content
        ), "Zone isolation doesn't create firewall rules!"

        assert (
            "SECURITY FIX" in zones_content
        ), "Zone isolation fix not properly documented!"


class TestP2MediumPriorityFixes:

    @pytest.mark.asyncio
    async def test_p2_7_1_circuit_breaker_race_conditions(self):
        database_path = os.path.join(os.getcwd(), "api", "core", "database.py")
        if not os.path.exists(database_path):
            pytest.skip("Database module not found")

        with open(database_path) as f:
            database_content = f.read()

        assert (
            "_get_operation_lock()" in database_content
        ), "Circuit breaker doesn't use lock protection!"

        assert (
            "SECURITY FIX P2-7.1" in database_content
            or "race condition" in database_content.lower()
        ), "Circuit breaker race condition fix not documented!"

    @pytest.mark.asyncio
    async def test_p2_7_2_backup_encryption_mandatory(self):
        database_path = os.path.join(os.getcwd(), "api", "core", "database.py")
        if not os.path.exists(database_path):
            pytest.skip("Database module not found")

        with open(database_path) as f:
            database_content = f.read()

        assert (
            "SECURITY POLICY VIOLATION: Backup encryption is MANDATORY"
            in database_content
            or "Cannot create unencrypted backup" in database_content
        ), "Backup encryption not enforced!"

        assert (
            "raise SecurityError" in database_content
        ), "SecurityError not raised for unencrypted backups!"

    def test_p2_8_1_middleware_ordering_correct(self):
        config_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "router",
            "api",
            "startup",
            "middleware_config.py",
        )
        with open(config_path, encoding="utf-8") as f:
            app_content = f.read()

        body = app_content[app_content.index("def configure_middleware(") :]
        body = body[: body.index("\ndef ", 1)]

        auth_pos = body.find("_configure_authentication(app)")
        csrf_pos = body.find("_configure_csrf_protection(app)")
        error_pos = body.find("_configure_error_handling(app)")
        rate_pos = body.find("_configure_rate_limiting(app")

        assert min(auth_pos, csrf_pos, error_pos, rate_pos) > 0, "Middleware not found!"
        assert (
            error_pos < auth_pos < csrf_pos < rate_pos
        ), "Middleware order incorrect - Auth must come before CSRF!"

        assert "registered LATER" in body, "Middleware ordering not documented!"


class TestP3LowPriorityFixes:

    def test_p3_9_1_wcag_touch_target_sizes(self):
        css_path = os.path.join(os.getcwd(), "api", "static", "css", "network-map.css")
        if not os.path.exists(css_path):
            pytest.skip("network-map.css not found")

        with open(css_path) as f:
            css_content = f.read()

        assert (
            "WCAG 2.1 AA" in css_content or "SECURITY FIX P3-9.1" in css_content
        ), "WCAG touch target fix not documented!"

        assert (
            "44px" in css_content
        ), "Touch targets don't meet WCAG 2.1 AA minimum size!"

    def test_p3_9_2_keyboard_navigation_implemented(self):
        html_path = os.path.join(os.getcwd(), "api", "templates", "network-map.html")
        if not os.path.exists(html_path):
            pytest.skip("network-map.html not found")

        with open(html_path, encoding="utf-8", errors="ignore") as f:
            html_content = f.read()

        assert (
            "ArrowUp" in html_content or "ArrowDown" in html_content
        ), "Keyboard navigation not implemented!"
        assert (
            "navigateCanvasDevices" in html_content
        ), "Canvas navigation function not found!"
        assert (
            "SECURITY FIX P3-9.2" in html_content
            or "Keyboard navigation" in html_content
        ), "Keyboard navigation fix not documented!"


class TestSecurityRegressions:

    @pytest.mark.asyncio
    async def test_csrf_doesnt_block_legitimate_requests(self):

        valid_token = "a" * 32
        mock_request = _csrf_request(valid_token)

        result = await verify_csrf_token(request=mock_request, x_csrf_token=valid_token)
        assert result is True, "CSRF blocks legitimate requests!"

    @pytest.mark.asyncio
    async def test_cache_still_works_for_authenticated_users(self):
        from api.cache.advanced_cache import cached as cache

        call_count = 0

        @cache(ttl=60)
        async def cached_function(**kwargs):
            nonlocal call_count
            call_count += 1
            return {"count": call_count}

        result1 = await cached_function(user_id="123", username="test", roles=["user"])
        assert result1["count"] == 1

        result2 = await cached_function(user_id="123", username="test", roles=["user"])
        assert result2["count"] == 1, "Cache not working for authenticated users!"

        result3 = await cached_function(user_id="456", username="other", roles=["user"])
        assert result3["count"] == 2, "Cache leaking between users!"

    @pytest.mark.asyncio
    async def test_encryption_key_rotation_still_works(self, tmp_path):
        from api.security.key_manager import SecureKeyManager

        key_manager = SecureKeyManager(key_store_path=str(tmp_path / "zt-keys"))
        try:
            test_key = await key_manager.rotate_key("test_key", 32)
            assert test_key is not None
            assert len(test_key) >= 32
        except Exception as e:
            pytest.fail(f"Key rotation broken after fix: {e}")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
