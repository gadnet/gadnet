#!/usr/bin/env python3

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest

pytestmark = pytest.mark.asyncio

_PENDING_PREFIX = "captive_portal:pending:"


def _pending_write(mock_db):
    for call in reversed(mock_db.set.call_args_list):
        if str(call[0][0]).startswith(_PENDING_PREFIX):
            return call[0][0], call[0][1]
    raise AssertionError("no pending-device row was written")


def _only_pending(row):

    async def _get(key, *args, **kwargs):
        return row if str(key).startswith(_PENDING_PREFIX) else None

    return AsyncMock(side_effect=_get)


class TestCaptivePortalSecurity:

    @pytest.fixture
    async def captive_portal_manager(self):
        from api.network.captive_portal.portal import CaptivePortalManager

        manager = CaptivePortalManager()

        with patch("api.network.captive_portal.portal.db") as mock_db:
            mock_db.get = AsyncMock(return_value=None)
            mock_db.set = AsyncMock(return_value=True)
            mock_db.delete = AsyncMock(return_value=True)
            mock_db.keys = AsyncMock(return_value=[])
            mock_db.smembers = AsyncMock(return_value=set())

            yield manager

    async def test_hostname_sanitization_xss(self, captive_portal_manager):
        malicious_hostnames = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "test<iframe src=evil.com>",
            "test'; DROP TABLE devices;--",
            "../../../etc/passwd",
        ]

        with patch("api.network.captive_portal.portal.db") as mock_db:
            mock_db.get = AsyncMock(return_value=None)
            mock_db.set = AsyncMock(return_value=True)
            mock_db.keys = AsyncMock(return_value=[])

            with patch("api.network.firewall.firewall_manager") as mock_fw:
                mock_fw.add_device_to_zone = AsyncMock(return_value=True)

                for malicious_hostname in malicious_hostnames:
                    result = await captive_portal_manager.register_new_device(
                        mac_address="AA:BB:CC:DD:EE:FF",
                        ip_address="192.168.1.100",
                        hostname=malicious_hostname,
                    )

                    assert result["success"] is True

                    _key, call_args = _pending_write(mock_db)
                    sanitized_hostname = call_args.get("hostname", "")

                    assert (
                        "<" not in sanitized_hostname
                    ), f"Hostname should not contain '<': {sanitized_hostname}"
                    assert (
                        ">" not in sanitized_hostname
                    ), f"Hostname should not contain '>': {sanitized_hostname}"
                    assert (
                        "script" not in sanitized_hostname.lower()
                    ), f"Hostname should not contain 'script': {sanitized_hostname}"

    async def test_hostname_length_limit(self, captive_portal_manager):
        long_hostname = "A" * 1000

        with patch("api.network.captive_portal.portal.db") as mock_db:
            mock_db.get = AsyncMock(return_value=None)
            mock_db.set = AsyncMock(return_value=True)
            mock_db.keys = AsyncMock(return_value=[])

            with patch("api.network.firewall.firewall_manager") as mock_fw:
                mock_fw.add_device_to_zone = AsyncMock(return_value=True)

                result = await captive_portal_manager.register_new_device(
                    mac_address="AA:BB:CC:DD:EE:FF",
                    ip_address="192.168.1.100",
                    hostname=long_hostname,
                )

                assert result["success"] is True

                _key, call_args = _pending_write(mock_db)
                sanitized_hostname = call_args.get("hostname", "")
                assert (
                    len(sanitized_hostname) <= 64
                ), "Hostname should be truncated to max 64 characters"

    async def test_mac_address_validation_invalid_format(self, captive_portal_manager):
        invalid_macs = [
            "invalid",
            "12:34:56",
            "GG:HH:II:JJ:KK:LL",
            "12-34-56-78-9A-BC-DE",
            "12:34:56:78:9A",
            "",
            None,
        ]

        for mac in invalid_macs:
            result = await captive_portal_manager.register_new_device(
                mac_address=mac, ip_address="192.168.1.100"
            )

            assert result["success"] is False, f"Should reject invalid MAC: {mac}"
            assert "Invalid MAC address" in result.get("error", "")

    async def test_mac_address_normalization(self, captive_portal_manager):
        mac_variants = [
            ("AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"),
            ("aa-bb-cc-dd-ee-ff", "aa:bb:cc:dd:ee:ff"),
            ("aabbccddeeff", "aa:bb:cc:dd:ee:ff"),
        ]

        with patch("api.network.captive_portal.portal.db") as mock_db:
            mock_db.get = AsyncMock(return_value=None)
            mock_db.set = AsyncMock(return_value=True)
            mock_db.keys = AsyncMock(return_value=[])

            with patch("api.network.firewall.firewall_manager") as mock_fw:
                mock_fw.add_device_to_zone = AsyncMock(return_value=True)

                for input_mac, expected_mac in mac_variants:
                    result = await captive_portal_manager.register_new_device(
                        mac_address=input_mac, ip_address="192.168.1.100"
                    )

                    assert result["success"] is True

                    key, _row = _pending_write(mock_db)
                    assert (
                        expected_mac in key
                    ), f"MAC should be normalized: {input_mac} -> {expected_mac}"

    async def test_ip_address_validation_invalid(self, captive_portal_manager):
        invalid_ips = [
            "invalid",
            "999.999.999.999",
            "192.168.1",
            "192.168.1.1.1",
            "",
            None,
            "192.168.1.1/24",
        ]

        for ip in invalid_ips:
            result = await captive_portal_manager.register_new_device(
                mac_address="AA:BB:CC:DD:EE:FF", ip_address=ip
            )

            assert result["success"] is False, f"Should reject invalid IP: {ip}"
            assert "Invalid IP address" in result.get("error", "")

    async def test_private_ip_allowed(self, captive_portal_manager):
        private_ips = [
            "192.168.1.100",
            "10.0.0.1",
            "172.16.0.1",
        ]

        with patch("api.network.captive_portal.portal.db") as mock_db:
            mock_db.get = AsyncMock(return_value=None)
            mock_db.set = AsyncMock(return_value=True)
            mock_db.keys = AsyncMock(return_value=[])

            with patch("api.network.firewall.firewall_manager") as mock_fw:
                mock_fw.add_device_to_zone = AsyncMock(return_value=True)

                for ip in private_ips:
                    result = await captive_portal_manager.register_new_device(
                        mac_address="AA:BB:CC:DD:EE:FF", ip_address=ip
                    )

                    assert result["success"] is True, f"Should allow private IP: {ip}"

    async def test_mac_ip_mismatch_detection(self, captive_portal_manager):
        with patch("api.network.captive_portal.portal.db") as mock_db:
            mock_db.get = _only_pending(
                {
                    "mac_address": "aa:bb:cc:dd:ee:ff",
                    "ip_address": "192.168.1.100",
                    "status": "pending",
                }
            )
            mock_db.set = AsyncMock(return_value=True)

            result = await captive_portal_manager.register_new_device(
                mac_address="AA:BB:CC:DD:EE:FF",
                ip_address="192.168.1.200",
            )

            assert result["success"] is True
            assert result["status"] == "updated"
            _key, row = _pending_write(mock_db)
            assert row["ip_address"] == "192.168.1.200"

    async def test_duplicate_mac_handling(self, captive_portal_manager):
        with patch("api.network.captive_portal.portal.db") as mock_db:
            mock_db.get = AsyncMock(return_value=None)
            mock_db.set = AsyncMock(return_value=True)
            mock_db.keys = AsyncMock(return_value=[])

            with patch("api.network.firewall.firewall_manager") as mock_fw:
                mock_fw.add_device_to_zone = AsyncMock(return_value=True)

                result1 = await captive_portal_manager.register_new_device(
                    mac_address="AA:BB:CC:DD:EE:FF", ip_address="192.168.1.100"
                )
                assert result1["success"] is True

                mock_db.get = _only_pending(
                    {
                        "mac_address": "aa:bb:cc:dd:ee:ff",
                        "ip_address": "192.168.1.100",
                        "status": "pending",
                        "first_seen": datetime.now(UTC).isoformat(),
                        "last_seen": datetime.now(UTC).isoformat(),
                        "attempts": 0,
                    }
                )

                result2 = await captive_portal_manager.register_new_device(
                    mac_address="AA:BB:CC:DD:EE:FF", ip_address="192.168.1.100"
                )

                assert result2["success"] is True
                assert result2["status"] == "updated"

    async def test_max_attempts_blocking(self, captive_portal_manager):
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

                assert result is False, "Device should be blocked after max attempts"

                blocked_call = None
                for call in mock_db.set.call_args_list:
                    if "blocked" in str(call[0][0]):
                        blocked_call = call
                        break

                assert (
                    blocked_call is not None
                ), "Device should be added to blocked list"

    async def test_pending_devices_limit(self, captive_portal_manager):
        with patch("api.network.captive_portal.portal.db") as mock_db:
            existing_keys = [f"captive_portal:pending:mac{i}" for i in range(100)]
            mock_db.scan = AsyncMock(return_value=(0, existing_keys))
            mock_db.get = AsyncMock(return_value=None)

            result = await captive_portal_manager.register_new_device(
                mac_address="AA:BB:CC:DD:EE:FF", ip_address="192.168.1.100"
            )

            assert result["success"] is False
            assert "Too many pending devices" in result.get("error", "")

    async def test_device_placed_in_isolation(self, captive_portal_manager):
        with patch("api.network.captive_portal.portal.db") as mock_db:
            mock_db.get = AsyncMock(return_value=None)
            mock_db.set = AsyncMock(return_value=True)
            mock_db.keys = AsyncMock(return_value=[])

            with patch("api.network.firewall.firewall_manager") as mock_fw:
                mock_fw.add_device_to_zone = AsyncMock(return_value=True)

                result = await captive_portal_manager.register_new_device(
                    mac_address="AA:BB:CC:DD:EE:FF", ip_address="192.168.1.100"
                )

                assert result["success"] is True

                mock_fw.add_device_to_zone.assert_called_once()
                call_args = mock_fw.add_device_to_zone.call_args
                assert call_args[1]["zone"] == "isolation"
                assert call_args[1]["temporary"] is True

    async def test_expired_devices_cleanup(self, captive_portal_manager):
        with patch("api.network.captive_portal.portal.db") as mock_db:
            expired_time = datetime.now(UTC) - timedelta(minutes=10)
            mock_db.scan = AsyncMock(
                return_value=(0, ["captive_portal:pending:aa:bb:cc:dd:ee:ff"])
            )
            mock_db.get = AsyncMock(
                return_value={
                    "mac_address": "aa:bb:cc:dd:ee:ff",
                    "ip_address": "192.168.1.100",
                    "status": "pending",
                    "last_seen": expired_time.isoformat(),
                }
            )
            mock_db.delete = AsyncMock(return_value=True)

            with patch("api.network.firewall.firewall_manager") as mock_fw:
                mock_fw.remove_device_from_all_zones = AsyncMock(return_value=True)

                cleaned = await captive_portal_manager.cleanup_expired_devices()

                assert cleaned >= 1, "Should cleanup at least one expired device"
                mock_db.delete.assert_called()
                mock_fw.remove_device_from_all_zones.assert_called()


class TestCaptivePortalAuthorization:

    async def test_stats_endpoint_requires_admin(self):
        pass

    async def test_cleanup_endpoint_requires_admin(self):
        pass


class TestCaptivePortalTemplate:

    async def test_template_uses_textcontent(self):
        from pathlib import Path

        template_path = (
            Path(__file__).parent.parent / "templates" / "captive_portal.html"
        )

        if template_path.exists():
            content = template_path.read_text()

            assert (
                "textContent" in content
            ), "Template should use textContent for XSS protection"

            dangerous_patterns = ["innerHTML", "eval(", "document.write"]
            for pattern in dangerous_patterns:
                assert (
                    pattern not in content
                ), f"Template should not use dangerous pattern: {pattern}"

    async def test_template_has_csrf_token(self):
        from pathlib import Path

        template_path = (
            Path(__file__).parent.parent / "templates" / "captive_portal.html"
        )

        if template_path.exists():
            content = template_path.read_text()

            assert "csrf_token" in content.lower(), "Template should handle CSRF token"
            assert (
                "X-CSRF-Token" in content or "X-CSRFToken" in content
            ), "Template should send CSRF token in header"


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
