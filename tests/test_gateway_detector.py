#!/usr/bin/env python3

from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.gateway_detector import (
    GatewayDetector,
    GatewayInfo,
    gateway_detector,
    get_gadnet_mac,
)


@pytest.fixture(autouse=True)
def reset_detector():
    GatewayDetector._last_info = None
    yield
    GatewayDetector._last_info = None


class TestParseDefaultRoute:
    def test_standard_route(self):
        output = "default via 192.168.8.1 dev eth0 proto dhcp metric 100\n"
        ip, iface = GatewayDetector._parse_default_route(output)
        assert ip == "192.168.8.1"
        assert iface == "eth0"

    def test_minimal_route(self):
        output = "default via 10.0.0.1 dev wlan0\n"
        ip, iface = GatewayDetector._parse_default_route(output)
        assert ip == "10.0.0.1"
        assert iface == "wlan0"

    def test_multiple_defaults_picks_first(self):
        output = (
            "default via 192.168.1.1 dev eth0 metric 100\n"
            "default via 10.0.0.1 dev wlan0 metric 600\n"
        )
        ip, iface = GatewayDetector._parse_default_route(output)
        assert ip == "192.168.1.1"
        assert iface == "eth0"

    def test_no_default_route(self):
        output = "192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.100\n"
        ip, iface = GatewayDetector._parse_default_route(output)
        assert ip is None
        assert iface is None

    def test_empty_output(self):
        ip, iface = GatewayDetector._parse_default_route("")
        assert ip is None
        assert iface is None

    def test_default_without_via(self):
        output = "default dev ppp0 scope link\n"
        ip, iface = GatewayDetector._parse_default_route(output)
        assert ip is None
        assert iface is None

    def test_route_with_extra_fields(self):
        output = "default via 172.16.0.1 dev br-lan proto static scope global metric 0 mtu 1500\n"
        ip, iface = GatewayDetector._parse_default_route(output)
        assert ip == "172.16.0.1"
        assert iface == "br-lan"


class TestResolveMAC:
    @pytest.mark.asyncio
    async def test_mac_found_in_arp(self):
        arp_output = "192.168.8.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"

        with patch(
            "api.network.gateway_detector.execute_validated_network_command",
            new_callable=AsyncMock,
            return_value=(0, arp_output, ""),
        ):
            detector = GatewayDetector()
            mac = await detector._read_arp_mac("192.168.8.1")

        assert mac == "aa:bb:cc:dd:ee:ff"

    @pytest.mark.asyncio
    async def test_mac_uppercase_normalized(self):
        arp_output = "10.0.0.1 dev eth0 lladdr AA:BB:CC:DD:EE:FF STALE\n"

        with patch(
            "api.network.gateway_detector.execute_validated_network_command",
            new_callable=AsyncMock,
            return_value=(0, arp_output, ""),
        ):
            detector = GatewayDetector()
            mac = await detector._read_arp_mac("10.0.0.1")

        assert mac == "aa:bb:cc:dd:ee:ff"

    @pytest.mark.asyncio
    async def test_mac_not_in_arp(self):
        arp_output = "192.168.8.1 dev eth0 FAILED\n"

        with patch(
            "api.network.gateway_detector.execute_validated_network_command",
            new_callable=AsyncMock,
            return_value=(0, arp_output, ""),
        ):
            detector = GatewayDetector()
            mac = await detector._read_arp_mac("192.168.8.1")

        assert mac is None

    @pytest.mark.asyncio
    async def test_resolve_mac_with_ping_retry(self):
        call_count = 0

        async def mock_network_cmd(cmd, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count <= 1:
                return (0, "192.168.8.1 dev eth0 FAILED\n", "")
            return (0, "192.168.8.1 dev eth0 lladdr 11:22:33:44:55:66 REACHABLE\n", "")

        mock_ping_proc = AsyncMock()
        mock_ping_proc.wait = AsyncMock(return_value=0)

        with patch(
            "api.network.gateway_detector.execute_validated_network_command",
            side_effect=mock_network_cmd,
        ), patch("asyncio.create_subprocess_exec", return_value=mock_ping_proc):
            with patch("asyncio.sleep", new_callable=AsyncMock):
                detector = GatewayDetector()
                with patch("platform.system", return_value="Linux"):
                    mac = await detector._resolve_mac_for_ip("192.168.8.1")

        assert mac == "11:22:33:44:55:66"


class TestDetectLANBridge:
    @pytest.mark.asyncio
    async def test_bridge_detected(self):
        bridge_output = "4: br-lan: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n"

        with patch(
            "api.network.gateway_detector.execute_validated_network_command",
            new_callable=AsyncMock,
            return_value=(0, bridge_output, ""),
        ), patch("platform.system", return_value="Linux"):
            detector = GatewayDetector()
            bridge = await detector._detect_lan_bridge_interface()

        assert bridge == "br-lan"

    @pytest.mark.asyncio
    async def test_no_bridge_falls_back_to_config(self):
        with patch(
            "api.network.gateway_detector.execute_validated_network_command",
            new_callable=AsyncMock,
            return_value=(0, "", ""),
        ), patch("platform.system", return_value="Linux"), patch(
            "api.network.gateway_detector.GatewayDetector._get_config_lan_interface",
            return_value="eth1",
        ):
            detector = GatewayDetector()
            bridge = await detector._detect_lan_bridge_interface()

        assert bridge == "eth1"


class TestDetectGateway:
    @pytest.mark.asyncio
    async def test_full_detection(self):
        route_output = "default via 192.168.8.1 dev eth0 proto dhcp\n"
        arp_output = "192.168.8.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
        bridge_output = "4: br-lan: <BROADCAST,MULTICAST,UP>\n"

        async def mock_network_cmd(cmd, **kwargs):
            if cmd[0] == "ip" and cmd[1] == "route":
                return (0, route_output, "")
            if cmd[0] == "ip" and cmd[1] == "neigh":
                return (0, arp_output, "")
            if cmd[0] == "ip" and cmd[1] == "link":
                return (0, bridge_output, "")
            return (0, "", "")

        mock_addrs = {
            2: [{"addr": "192.168.8.100"}],
            17: [{"addr": "de:ad:be:ef:00:01"}],
        }

        with patch(
            "api.network.gateway_detector.execute_validated_network_command",
            side_effect=mock_network_cmd,
        ), patch("platform.system", return_value="Linux"), patch(
            "api.network.netifaces_compat.ifaddresses",
            return_value=mock_addrs,
        ), patch(
            "api.network.gateway_detector.db",
            new_callable=MagicMock,
        ) as mock_db:
            mock_db.set = AsyncMock()
            mock_db.get = AsyncMock(return_value=None)

            detector = GatewayDetector()
            info = await detector.detect_gateway()

        assert info is not None
        assert info.gateway_ip == "192.168.8.1"
        assert info.gateway_mac == "aa:bb:cc:dd:ee:ff"
        assert info.wan_interface == "eth0"
        assert info.detection_method == "ip_route"

    @pytest.mark.asyncio
    async def test_missing_default_route_returns_none(self):
        with patch(
            "api.network.gateway_detector.execute_validated_network_command",
            new_callable=AsyncMock,
            return_value=(0, "", ""),
        ), patch("platform.system", return_value="Linux"), patch(
            "api.network.netifaces_compat.default_gateway",
            return_value=None,
        ), patch(
            "api.network.gateway_detector.db",
            new_callable=MagicMock,
        ) as mock_db:
            mock_db.get = AsyncMock(return_value=None)

            detector = GatewayDetector()
            info = await detector.detect_gateway()

        assert info is None


class TestRefreshIfChanged:
    @pytest.mark.asyncio
    async def test_gateway_ip_change_logged(self):
        old_info = GatewayInfo(
            gateway_ip="192.168.8.1",
            gateway_mac="aa:bb:cc:dd:ee:ff",
            wan_interface="eth0",
            detected_at=datetime.now(UTC),
            detection_method="ip_route",
        )
        new_info = GatewayInfo(
            gateway_ip="10.0.0.1",
            gateway_mac="aa:bb:cc:dd:ee:ff",
            wan_interface="eth0",
            detected_at=datetime.now(UTC),
            detection_method="ip_route",
        )

        detector = GatewayDetector()
        detector._last_info = old_info

        with patch.object(
            detector, "detect_gateway", new_callable=AsyncMock, return_value=new_info
        ), patch("api.network.gateway_detector.db", new_callable=MagicMock) as mock_db:
            mock_db.delete = AsyncMock()
            mock_db.keys = AsyncMock(return_value=[])

            changed = await detector.refresh_if_changed()

        assert changed is True

    @pytest.mark.asyncio
    async def test_gateway_mac_change_detected(self):
        old_info = GatewayInfo(
            gateway_ip="192.168.8.1",
            gateway_mac="aa:bb:cc:dd:ee:ff",
            wan_interface="eth0",
            detected_at=datetime.now(UTC),
            detection_method="ip_route",
        )
        new_info = GatewayInfo(
            gateway_ip="192.168.8.1",
            gateway_mac="11:22:33:44:55:66",
            wan_interface="eth0",
            detected_at=datetime.now(UTC),
            detection_method="ip_route",
        )

        detector = GatewayDetector()
        detector._last_info = old_info

        with patch.object(
            detector, "detect_gateway", new_callable=AsyncMock, return_value=new_info
        ), patch("api.network.gateway_detector.db", new_callable=MagicMock) as mock_db:
            mock_db.delete = AsyncMock()
            mock_db.keys = AsyncMock(return_value=[])

            changed = await detector.refresh_if_changed()

        assert changed is True

    @pytest.mark.asyncio
    async def test_no_change_returns_false(self):
        info = GatewayInfo(
            gateway_ip="192.168.8.1",
            gateway_mac="aa:bb:cc:dd:ee:ff",
            wan_interface="eth0",
            detected_at=datetime.now(UTC),
            detection_method="ip_route",
        )

        detector = GatewayDetector()
        detector._last_info = info

        with patch.object(
            detector, "detect_gateway", new_callable=AsyncMock, return_value=info
        ):
            changed = await detector.refresh_if_changed()

        assert changed is False


class TestGetGadnetMac:
    @pytest.mark.asyncio
    async def test_returns_detected_mac(self):
        info = GatewayInfo(
            gateway_ip="192.168.8.1",
            gateway_mac="aa:bb:cc:dd:ee:ff",
            wan_interface="eth0",
            gadnet_lan_mac="de:ad:be:ef:00:01",
            detected_at=datetime.now(UTC),
            detection_method="ip_route",
        )

        with patch.object(
            gateway_detector,
            "get_cached_gateway",
            new_callable=AsyncMock,
            return_value=info,
        ):
            mac = await get_gadnet_mac()

        assert mac == "de:ad:be:ef:00:01"

    @pytest.mark.asyncio
    async def test_returns_fallback_when_no_info(self):
        with patch.object(
            gateway_detector,
            "get_cached_gateway",
            new_callable=AsyncMock,
            return_value=None,
        ):
            mac = await get_gadnet_mac()

        assert mac == "00:00:00:00:00:01"

    @pytest.mark.asyncio
    async def test_returns_fallback_when_no_lan_mac(self):
        info = GatewayInfo(
            gateway_ip="192.168.8.1",
            wan_interface="eth0",
            gadnet_lan_mac=None,
            detected_at=datetime.now(UTC),
            detection_method="ip_route",
        )

        with patch.object(
            gateway_detector,
            "get_cached_gateway",
            new_callable=AsyncMock,
            return_value=info,
        ):
            mac = await get_gadnet_mac()

        assert mac == "00:00:00:00:00:01"
