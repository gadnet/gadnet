#!/usr/bin/env python3

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.admin.routes.vm_simulator import (
    VMBrowseRequest,
    VMCommandRequest,
    VMSimulator,
)

@pytest.fixture
def simulator():
    return VMSimulator()


@pytest.fixture
def trusted_device():
    return {
        "mac_address": "AA:BB:CC:DD:EE:01",
        "name": "TrustedPC",
        "ip_address": "192.168.1.10",
        "zone": "trusted",
        "device_type": "desktop",
        "device_uuid": "uuid-trusted-01",
        "connection_type": "ethernet",
        "online": True,
    }


@pytest.fixture
def guest_device():
    return {
        "mac_address": "AA:BB:CC:DD:EE:02",
        "name": "GuestPhone",
        "ip_address": "192.168.2.20",
        "zone": "guest",
        "device_type": "smartphone",
        "device_uuid": "uuid-guest-02",
        "connection_type": "wifi",
        "online": True,
    }


@pytest.fixture
def iot_device():
    return {
        "mac_address": "AA:BB:CC:DD:EE:03",
        "name": "SmartSensor",
        "ip_address": "192.168.3.30",
        "zone": "iot",
        "device_type": "iot",
        "device_uuid": "uuid-iot-03",
        "connection_type": "wifi",
        "online": True,
    }


@pytest.fixture
def isolated_device():
    return {
        "mac_address": "AA:BB:CC:DD:EE:04",
        "name": "QuarantinedDevice",
        "ip_address": "192.168.4.40",
        "zone": "isolated",
        "device_type": "unknown",
        "device_uuid": "uuid-isolated-04",
        "connection_type": "ethernet",
        "online": True,
    }


class TestZoneCompatibility:
    def test_trusted_to_trusted_allowed(self, simulator):
        assert simulator.check_zone_compatibility("trusted", "trusted") is True

    def test_trusted_to_guest_allowed(self, simulator):
        assert simulator.check_zone_compatibility("trusted", "guest") is True

    def test_trusted_to_iot_allowed(self, simulator):
        assert simulator.check_zone_compatibility("trusted", "iot") is True

    def test_trusted_to_isolated_blocked(self, simulator):
        assert simulator.check_zone_compatibility("trusted", "isolated") is False

    def test_guest_to_trusted_blocked(self, simulator):
        assert simulator.check_zone_compatibility("guest", "trusted") is False

    def test_guest_to_guest_allowed(self, simulator):
        assert simulator.check_zone_compatibility("guest", "guest") is True

    def test_guest_to_iot_blocked(self, simulator):
        assert simulator.check_zone_compatibility("guest", "iot") is False

    def test_iot_to_iot_allowed(self, simulator):
        assert simulator.check_zone_compatibility("iot", "iot") is True

    def test_iot_to_trusted_blocked(self, simulator):
        assert simulator.check_zone_compatibility("iot", "trusted") is False

    def test_isolated_to_isolated_blocked(self, simulator):
        assert simulator.check_zone_compatibility("isolated", "isolated") is False

    def test_isolated_to_any_blocked(self, simulator):
        for zone in ["trusted", "guest", "iot", "isolated"]:
            assert simulator.check_zone_compatibility("isolated", zone) is False

    def test_unknown_zones_default_blocked(self, simulator):
        assert simulator.check_zone_compatibility("unknown", "trusted") is False


class TestPingSimulation:
    @pytest.mark.asyncio
    async def test_ping_same_zone_allowed(self, simulator, trusted_device):
        target_device = {
            "mac_address": "AA:BB:CC:DD:EE:FF",
            "ip_address": "192.168.1.20",
            "zone": "trusted",
        }

        with patch.object(
            simulator, "find_device_by_ip", new_callable=AsyncMock
        ) as mock_find:
            mock_find.return_value = target_device
            output = await simulator.simulate_ping(trusted_device, "192.168.1.20")

        assert "64 bytes from" in output
        assert "0% packet loss" in output

    @pytest.mark.asyncio
    async def test_ping_cross_zone_blocked(self, simulator, guest_device):
        target_device = {
            "mac_address": "AA:BB:CC:DD:EE:FF",
            "ip_address": "192.168.1.10",
            "zone": "trusted",
        }

        with patch.object(
            simulator, "find_device_by_ip", new_callable=AsyncMock
        ) as mock_find:
            mock_find.return_value = target_device
            output = await simulator.simulate_ping(guest_device, "192.168.1.10")

        assert "100% packet loss" in output
        assert "guest" in output.lower()
        assert "blocked" in output.lower()

    @pytest.mark.asyncio
    async def test_ping_isolated_always_blocked(self, simulator, isolated_device):
        target_device = {
            "mac_address": "AA:BB:CC:DD:EE:FF",
            "ip_address": "192.168.1.10",
            "zone": "trusted",
        }

        with patch.object(
            simulator, "find_device_by_ip", new_callable=AsyncMock
        ) as mock_find:
            mock_find.return_value = target_device
            output = await simulator.simulate_ping(isolated_device, "192.168.1.10")

        assert "100% packet loss" in output

    @pytest.mark.asyncio
    async def test_ping_unknown_target(self, simulator, trusted_device):
        with patch.object(
            simulator, "find_device_by_ip", new_callable=AsyncMock
        ) as mock_find:
            mock_find.return_value = None
            output = await simulator.simulate_ping(trusted_device, "10.0.0.99")

        assert "Destination Host Unreachable" in output


class TestDNSSimulation:
    @pytest.mark.asyncio
    async def test_nslookup_blocked_domain(self, simulator, guest_device):
        mock_result = MagicMock()
        mock_result.blocked = True
        mock_result.source = "blacklist"

        with patch("api.network.dns_filter.dns_filter_manager") as mock_mgr:
            mock_mgr.lookup_domain = AsyncMock(return_value=mock_result)

            output = await simulator.simulate_nslookup(
                guest_device, "malware.example.com"
            )

        assert "REFUSED" in output
        assert "blocked" in output.lower()

    @pytest.mark.asyncio
    async def test_nslookup_allowed_domain(self, simulator, trusted_device):
        mock_result = MagicMock()
        mock_result.blocked = False
        mock_result.source = None

        with patch("api.network.dns_filter.dns_filter_manager") as mock_mgr:
            mock_mgr.lookup_domain = AsyncMock(return_value=mock_result)

            output = await simulator.simulate_nslookup(trusted_device, "example.com")

        assert "Non-authoritative answer" in output
        assert "example.com" in output


class TestBrowserCheck:
    @pytest.mark.asyncio
    async def test_browser_blocked_by_dns(self, simulator, guest_device):
        mock_result = MagicMock()
        mock_result.blocked = True
        mock_result.source = "adult_content"

        with patch("api.network.dns_filter.dns_filter_manager") as mock_mgr:
            mock_mgr.lookup_domain = AsyncMock(return_value=mock_result)

            response = await simulator.check_url(
                guest_device, "https://blocked.example.com"
            )

        assert response.accessible is False
        assert response.blocked_by == "dns_filter"
        assert response.simulated is True

    @pytest.mark.asyncio
    async def test_browser_blocked_by_zone_policy(self, simulator, isolated_device):
        response = await simulator.check_url(isolated_device, "https://example.com")

        assert response.accessible is False
        assert response.blocked_by == "zone_policy"

    @pytest.mark.asyncio
    async def test_browser_accessible(self, simulator, trusted_device):
        mock_result = MagicMock()
        mock_result.blocked = False

        with patch("api.network.dns_filter.dns_filter_manager") as mock_mgr:
            mock_mgr.lookup_domain = AsyncMock(return_value=mock_result)

            response = await simulator.check_url(trusted_device, "https://example.com")

        assert response.accessible is True
        assert response.blocked_by is None


class TestCommandValidation:
    @pytest.mark.asyncio
    async def test_command_blocks_dangerous_chars(self, simulator, trusted_device):
        for pattern in [";", "|", "$", "`", "&"]:
            response = await simulator.execute_command(
                trusted_device, f"ping 1.1.1.1{pattern}ls"
            )
            assert response.success is False
            assert "Blocked character" in response.error

    @pytest.mark.asyncio
    async def test_unknown_command_rejected(self, simulator, trusted_device):
        response = await simulator.execute_command(trusted_device, "rm -rf /")
        assert response.success is False
        assert "Unknown command" in response.error

    @pytest.mark.asyncio
    async def test_help_command(self, simulator, trusted_device):
        response = await simulator.execute_command(trusted_device, "help")
        assert response.success is True
        assert "Available commands" in response.output

    @pytest.mark.asyncio
    async def test_whoami_command(self, simulator, trusted_device):
        response = await simulator.execute_command(trusted_device, "whoami")
        assert response.success is True
        assert "TrustedPC" in response.output
        assert "trusted" in response.output

    @pytest.mark.asyncio
    async def test_ifconfig_command(self, simulator, trusted_device):
        response = await simulator.execute_command(trusted_device, "ifconfig")
        assert response.success is True
        assert "eth0" in response.output
        assert trusted_device["ip_address"] in response.output

    @pytest.mark.asyncio
    async def test_simulated_flag_always_true(self, simulator, trusted_device):
        response = await simulator.execute_command(trusted_device, "whoami")
        assert response.simulated is True


class TestPydanticModels:
    def test_valid_mac_address(self):
        req = VMCommandRequest(device_mac="AA-BB-CC-DD-EE-FF", command="help")
        assert req.device_mac == "aa:bb:cc:dd:ee:ff"

    def test_invalid_mac_address(self):
        with pytest.raises(ValueError):
            VMCommandRequest(device_mac="not-a-mac", command="help")

    def test_command_too_long(self):
        with pytest.raises(ValueError):
            VMCommandRequest(device_mac="AA:BB:CC:DD:EE:FF", command="x" * 201)

    def test_empty_command(self):
        with pytest.raises(ValueError):
            VMCommandRequest(device_mac="AA:BB:CC:DD:EE:FF", command="")

    def test_valid_browse_request(self):
        req = VMBrowseRequest(device_mac="AA:BB:CC:DD:EE:FF", url="https://example.com")
        assert req.url == "https://example.com"

    def test_url_too_long(self):
        with pytest.raises(ValueError):
            VMBrowseRequest(device_mac="AA:BB:CC:DD:EE:FF", url="x" * 501)
