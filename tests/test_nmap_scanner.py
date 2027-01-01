#!/usr/bin/env python3

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.devices.scanner import (
    NetworkScanStatus,
    NmapScanner,
    NmapScanResult,
    PortInfo,
    ScanProfile,
    _normalize_mac,
    _validate_scan_target,
)
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus
from api.infrastructure.system.command_executor import CommandExecutor


@pytest.fixture(autouse=True)
def _init_db_proxy():
    from api.core.database import get_db, set_db

    try:
        set_db(get_db())
    except Exception:
        pass


SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1705315800">
  <host starttime="1705315800" endtime="1705315810">
    <status state="up" reason="arp-response"/>
    <address addr="192.168.1.100" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:01" addrtype="mac" vendor="Dell"/>
    <hostnames>
      <hostname name="desktop-pc" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.9"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.18"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="closed" reason="reset"/>
        <service name="https"/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 5.4" accuracy="95"/>
      <osmatch name="Linux 4.15" accuracy="80"/>
    </os>
  </host>
  <host starttime="1705315800" endtime="1705315810">
    <status state="up" reason="arp-response"/>
    <address addr="192.168.1.101" addrtype="ipv4"/>
    <address addr="BB:CC:DD:EE:FF:02" addrtype="mac" vendor="Apple"/>
    <hostnames>
      <hostname name="iPhone-Jan" type="PTR"/>
    </hostnames>
    <os>
      <osmatch name="Apple iOS 16" accuracy="90"/>
    </os>
  </host>
  <host starttime="1705315800" endtime="1705315810">
    <status state="down" reason="no-response"/>
    <address addr="192.168.1.200" addrtype="ipv4"/>
  </host>
</nmaprun>"""

SAMPLE_PING_SCAN_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1705315800">
  <host>
    <status state="up" reason="arp-response"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <address addr="AA:BB:CC:11:22:33" addrtype="mac"/>
  </host>
  <host>
    <status state="up" reason="arp-response"/>
    <address addr="192.168.1.2" addrtype="ipv4"/>
    <address addr="AA:BB:CC:44:55:66" addrtype="mac"/>
  </host>
</nmaprun>"""


class TestTargetValidation:

    def test_valid_private_ips(self):
        assert _validate_scan_target("192.168.1.1") is True
        assert _validate_scan_target("192.168.0.0/24") is True
        assert _validate_scan_target("10.0.0.1") is True
        assert _validate_scan_target("10.0.0.0/16") is True
        assert _validate_scan_target("172.16.0.1") is True
        assert _validate_scan_target("172.16.0.0/16") is True

    def test_reject_public_ips(self):
        assert _validate_scan_target("8.8.8.8") is False
        assert _validate_scan_target("1.1.1.1") is False
        assert _validate_scan_target("142.250.80.46") is False
        assert _validate_scan_target("8.8.8.0/24") is False

    def test_reject_invalid_formats(self):
        assert _validate_scan_target("") is False
        assert _validate_scan_target("not-an-ip") is False
        assert _validate_scan_target("192.168.1.1; rm -rf /") is False
        assert _validate_scan_target("192.168.1.1 && echo pwned") is False
        assert _validate_scan_target("google.com") is False

    def test_reject_injection_attempts(self):
        assert _validate_scan_target("192.168.1.1; cat /etc/passwd") is False
        assert _validate_scan_target("$(whoami)") is False
        assert _validate_scan_target("`id`") is False

    def test_reject_cidr_mask_bypass(self):
        assert _validate_scan_target("192.168.1.1/0") is False
        assert _validate_scan_target("192.168.1.1/4") is False
        assert _validate_scan_target("192.168.1.1/8") is False
        assert _validate_scan_target("10.0.0.1/4") is False
        assert _validate_scan_target("172.16.0.1/4") is False
        assert _validate_scan_target("10.0.0.0/15") is False

    def test_accept_legitimate_private_subnets(self):
        assert _validate_scan_target("10.0.0.0/16") is True
        assert _validate_scan_target("172.16.0.0/16") is True
        assert _validate_scan_target("192.168.0.0/24") is True
        assert _validate_scan_target("192.168.1.0/24") is True
        assert _validate_scan_target("192.168.1.1/32") is True

    def test_reject_link_local_and_loopback(self):
        assert _validate_scan_target("169.254.0.0/16") is False
        assert _validate_scan_target("169.254.1.1") is False
        assert _validate_scan_target("127.0.0.1") is False
        assert _validate_scan_target("127.0.0.0/24") is False


class TestMacNormalization:

    def test_normalize_uppercase(self):
        assert _normalize_mac("aa:bb:cc:dd:ee:ff") == "AA:BB:CC:DD:EE:FF"

    def test_normalize_dashes(self):
        assert _normalize_mac("AA-BB-CC-DD-EE-FF") == "AA:BB:CC:DD:EE:FF"


class TestNmapXmlParsing:

    def setup_method(self):
        self.scanner = NmapScanner()

    def test_parse_standard_scan(self):
        results = self.scanner._parse_nmap_xml(SAMPLE_NMAP_XML)
        assert len(results) == 2

    def test_parse_host_details(self):
        results = self.scanner._parse_nmap_xml(SAMPLE_NMAP_XML)
        host1 = results[0]

        assert host1.ip == "192.168.1.100"
        assert host1.mac == "AA:BB:CC:DD:EE:01"
        assert host1.hostname_nmap == "desktop-pc"

    def test_parse_os_detection(self):
        results = self.scanner._parse_nmap_xml(SAMPLE_NMAP_XML)
        host1 = results[0]

        assert host1.os_detection == "Linux 5.4"
        assert host1.os_accuracy == 95
        assert host1.device_type_nmap == "unknown"

    def test_parse_open_ports_only(self):
        results = self.scanner._parse_nmap_xml(SAMPLE_NMAP_XML)
        host1 = results[0]

        assert len(host1.open_ports) == 2
        ports = [p.port for p in host1.open_ports]
        assert 22 in ports
        assert 80 in ports
        assert 443 not in ports

    def test_parse_services(self):
        results = self.scanner._parse_nmap_xml(SAMPLE_NMAP_XML)
        host1 = results[0]

        assert "ssh 8.9" in host1.services
        assert "http 1.18" in host1.services

    def test_parse_ios_device(self):
        results = self.scanner._parse_nmap_xml(SAMPLE_NMAP_XML)
        host2 = results[1]

        assert host2.ip == "192.168.1.101"
        assert host2.mac == "BB:CC:DD:EE:FF:02"
        assert host2.os_detection == "Apple iOS 16"
        assert host2.device_type_nmap == "mobile"
        assert len(host2.open_ports) == 0

    def test_skip_down_hosts(self):
        results = self.scanner._parse_nmap_xml(SAMPLE_NMAP_XML)
        ips = [r.ip for r in results]
        assert "192.168.1.200" not in ips

    def test_parse_ping_scan(self):
        results = self.scanner._parse_nmap_xml(SAMPLE_PING_SCAN_XML)
        assert len(results) == 2
        assert results[0].ip == "192.168.1.1"
        assert results[1].ip == "192.168.1.2"

    def test_parse_invalid_xml(self):
        results = self.scanner._parse_nmap_xml("not xml at all")
        assert results == []

    def test_parse_empty_xml(self):
        results = self.scanner._parse_nmap_xml(
            '<?xml version="1.0"?><nmaprun></nmaprun>'
        )
        assert results == []


class TestOsToDeviceType:

    def test_windows(self):
        assert NmapScanner._os_to_device_type("Microsoft Windows 10") == "desktop"
        assert NmapScanner._os_to_device_type("Windows Server 2019") == "server"

    def test_ios(self):
        assert NmapScanner._os_to_device_type("Apple iOS 16") == "mobile"

    def test_android(self):
        assert NmapScanner._os_to_device_type("Android 13") == "mobile"

    def test_macos(self):
        assert NmapScanner._os_to_device_type("Mac OS X 13.0") == "desktop"

    def test_linux(self):
        assert NmapScanner._os_to_device_type("Linux 5.4") == "unknown"

    def test_printer(self):
        assert NmapScanner._os_to_device_type("HP Printer firmware") == "printer"

    @pytest.mark.parametrize(
        "description,expected",
        [
            ("Linux 4.4 HP Printer", "printer"),
            ("Linux IP camera", "camera"),
            ("Synology DiskStation Linux", "nas"),
            ("QNAP Linux NAS", "nas"),
            ("Linux 6.1 embedded", "unknown"),
        ],
    )
    def test_embedded_os_does_not_hide_device_role(self, description, expected):
        assert NmapScanner._os_to_device_type(description) == expected

    def test_router(self):
        assert NmapScanner._os_to_device_type("Cisco Router IOS") == "router"

    def test_camera(self):
        assert NmapScanner._os_to_device_type("Camera NVR system") == "camera"

    def test_unknown(self):
        assert NmapScanner._os_to_device_type("SomeRandomOS") == "unknown"


class TestNmapCommandBuilding:

    def setup_method(self):
        self.scanner = NmapScanner()

    def test_quick_profile(self):
        cmd = self.scanner._build_nmap_command("192.168.1.0/24", ScanProfile.QUICK)
        assert cmd[0] == "nmap"
        assert "-sn" in cmd
        assert "-oX" in cmd
        assert "-" in cmd
        assert "192.168.1.0/24" in cmd

    def test_standard_profile(self):
        cmd = self.scanner._build_nmap_command("192.168.1.0/24", ScanProfile.STANDARD)
        assert "-sT" in cmd
        assert "-sV" in cmd
        assert "--top-ports" in cmd
        assert "100" in cmd
        assert "-T4" in cmd

    def test_detailed_profile(self):
        cmd = self.scanner._build_nmap_command("192.168.1.0/24", ScanProfile.DETAILED)
        assert "-sT" in cmd
        assert "-sV" in cmd
        assert "-O" in cmd
        assert "--top-ports" in cmd
        assert "1000" in cmd
        assert "-T3" in cmd

    def test_xml_output_always_present(self):
        for profile in ScanProfile:
            cmd = self.scanner._build_nmap_command("192.168.1.1", profile)
            assert "-oX" in cmd
            assert "--no-stylesheet" in cmd


class TestScanModels:

    def test_port_info(self):
        port = PortInfo(port=80, protocol="tcp", state="open", service="http")
        assert port.port == 80

    def test_scan_result_defaults(self):
        result = NmapScanResult()
        assert result.mac == ""
        assert result.open_ports == []
        assert result.os_accuracy == 0

    def test_scan_status(self):
        status = NetworkScanStatus(scan_id="test123", status="running")
        assert status.scan_id == "test123"
        assert status.devices_found == 0


@pytest.mark.asyncio
class TestScanConcurrencyControl:

    async def test_reject_concurrent_scans(self):
        scanner = NmapScanner()

        mock_task = MagicMock()
        mock_task.done.return_value = False
        scanner._active_scans["existing"] = mock_task

        with patch.object(scanner, "_execute_scan", new_callable=AsyncMock):
            with pytest.raises(RuntimeError, match="Maximum concurrent scans"):
                with patch("api.devices.scanner.db") as mock_db:
                    mock_db.set = AsyncMock()
                    await scanner.start_scan("192.168.1.0/24", ScanProfile.QUICK)

    async def test_invalid_target_rejected(self):
        scanner = NmapScanner()
        with pytest.raises(ValueError, match="Invalid scan target"):
            await scanner.start_scan("8.8.8.8", ScanProfile.QUICK)

    async def test_allow_scan_when_none_active(self):
        scanner = NmapScanner()

        with patch("api.devices.scanner.db") as mock_db:
            mock_db.set = AsyncMock()
            mock_db.get = AsyncMock(return_value=None)
            with patch.object(scanner, "_execute_scan", new_callable=AsyncMock):
                scan_id = await scanner.start_scan("192.168.1.0/24", ScanProfile.QUICK)
                assert scan_id is not None
                assert len(scan_id) == 8

    async def test_start_scan_accepts_plain_string_profile(self):
        scanner = NmapScanner()

        captured: dict[str, object] = {}

        async def _fake_set(key, value, **kwargs):
            captured[key] = value

        with patch("api.devices.scanner.db") as mock_db:
            mock_db.set = AsyncMock(side_effect=_fake_set)
            mock_db.get = AsyncMock(return_value=None)
            with patch.object(scanner, "_execute_scan", new_callable=AsyncMock):
                scan_id = await scanner.start_scan("192.168.1.0/24", "quick")

        assert scan_id is not None and len(scan_id) == 8
        stored = next(iter(captured.values()))
        assert stored["profile"] == "quick"

    async def test_start_scan_rejects_unknown_profile(self):
        scanner = NmapScanner()
        with patch("api.devices.scanner.db") as mock_db:
            mock_db.set = AsyncMock()
            with pytest.raises(ValueError):
                await scanner.start_scan("192.168.1.0/24", "bogus")


@pytest.mark.asyncio
class TestScanExecution:

    async def test_execute_scan_success(self):
        scanner = NmapScanner()

        mock_result = MagicMock()
        mock_result.return_code = 0
        mock_result.stdout = SAMPLE_NMAP_XML
        mock_result.stderr = ""

        with patch("api.devices.scanner.db") as mock_db:
            mock_db.set = AsyncMock()
            mock_db.get = AsyncMock(
                return_value={
                    "scan_id": "test1",
                    "status": "running",
                    "profile": "standard",
                    "target": "192.168.1.0/24",
                    "started_at": "2025-01-15T10:30:00Z",
                    "completed_at": "",
                    "devices_found": 0,
                    "error": "",
                }
            )

            with patch.object(
                CommandExecutor,
                "execute_validated_command",
                new_callable=AsyncMock,
                return_value=mock_result,
            ):
                await scanner._execute_scan(
                    "test1", "192.168.1.0/24", ScanProfile.STANDARD
                )

        set_calls = mock_db.set.call_args_list
        assert len(set_calls) >= 2

    async def test_execute_scan_failure(self):
        scanner = NmapScanner()

        mock_result = MagicMock()
        mock_result.return_code = 1
        mock_result.stdout = ""
        mock_result.stderr = "nmap: command not found"

        with patch("api.devices.scanner.db") as mock_db:
            mock_db.set = AsyncMock()
            mock_db.get = AsyncMock(
                return_value={
                    "scan_id": "test2",
                    "status": "running",
                    "profile": "quick",
                    "target": "192.168.1.0/24",
                    "started_at": "2025-01-15T10:30:00Z",
                    "completed_at": "",
                    "devices_found": 0,
                    "error": "",
                }
            )

            with patch.object(
                CommandExecutor,
                "execute_validated_command",
                new_callable=AsyncMock,
                return_value=mock_result,
            ):
                await scanner._execute_scan(
                    "test2", "192.168.1.0/24", ScanProfile.QUICK
                )

        last_set_call = mock_db.set.call_args_list[-1]
        stored_data = last_set_call[0][1]
        assert stored_data["status"] == "failed"


@pytest.mark.asyncio
class TestScanResultRetrieval:

    async def test_get_scan_results_found(self):
        scanner = NmapScanner()
        mock_data = {
            "mac": "AA:BB:CC:DD:EE:01",
            "ip": "192.168.1.100",
            "os_detection": "Linux 5.4",
            "os_accuracy": 95,
            "open_ports": [
                {
                    "port": 22,
                    "protocol": "tcp",
                    "state": "open",
                    "service": "ssh",
                    "version": "",
                }
            ],
            "services": ["ssh"],
            "hostname_nmap": "server1",
            "device_type_nmap": "server",
            "scan_timestamp": "2025-01-15T10:30:00Z",
            "scan_duration": 120.5,
        }

        with patch("api.devices.scanner.db") as mock_db:
            mock_db.get = AsyncMock(return_value=mock_data)
            result = await scanner.get_scan_results("AA:BB:CC:DD:EE:01")

        assert result is not None
        assert result.mac == "AA:BB:CC:DD:EE:01"
        assert result.os_detection == "Linux 5.4"
        assert len(result.open_ports) == 1

    async def test_get_scan_results_not_found(self):
        scanner = NmapScanner()

        with patch("api.devices.scanner.db") as mock_db:
            mock_db.get = AsyncMock(return_value=None)
            result = await scanner.get_scan_results("AA:BB:CC:DD:EE:99")

        assert result is None

    async def test_get_scan_status(self):
        scanner = NmapScanner()
        mock_status = {
            "scan_id": "abc12345",
            "status": "completed",
            "profile": "standard",
            "target": "192.168.1.0/24",
            "started_at": "2025-01-15T10:30:00Z",
            "completed_at": "2025-01-15T10:33:45Z",
            "devices_found": 5,
            "error": "",
        }

        with patch("api.devices.scanner.db") as mock_db:
            mock_db.get = AsyncMock(return_value=mock_status)
            status = await scanner.get_scan_status("abc12345")

        assert status is not None
        assert status.status == "completed"
        assert status.devices_found == 5


class TestScanTargetDefaulting:

    @pytest.mark.asyncio
    async def test_omitted_target_uses_router_subnet(self):
        from api.admin.models.requests import ScanRequest
        from api.admin.routes import devices as devices_route

        request = ScanRequest(profile="quick")
        assert request.target is None

        current_user = MagicMock()
        current_user.username = "admin"

        cfg = MagicMock()
        cfg.network.ROUTER_SUBNET = "192.168.1.0/24"

        with (
            patch.object(
                devices_route.redis_rate_limiter,
                "check_rate_limit",
                new=AsyncMock(return_value=(RateLimitStatus.ALLOWED, {})),
            ),
            patch.object(
                devices_route.nmap_scanner,
                "start_scan",
                new=AsyncMock(return_value="scan-abc"),
            ) as mock_start,
            patch("api.core.config.get_config", return_value=cfg),
        ):
            result = await devices_route.start_network_scan(
                request=request, current_user=current_user
            )

        assert result["success"] is True
        assert result["scan_id"] == "scan-abc"
        mock_start.assert_awaited_once_with("192.168.1.0/24", "quick")

    @pytest.mark.asyncio
    async def test_explicit_target_is_honored(self):
        from api.admin.models.requests import ScanRequest
        from api.admin.routes import devices as devices_route

        request = ScanRequest(profile="standard", target="10.0.0.0/24")
        assert request.target == "10.0.0.0/24"

        current_user = MagicMock()
        current_user.username = "admin"

        cfg = MagicMock()
        cfg.network.ROUTER_SUBNET = "192.168.1.0/24"

        with (
            patch.object(
                devices_route.redis_rate_limiter,
                "check_rate_limit",
                new=AsyncMock(return_value=(RateLimitStatus.ALLOWED, {})),
            ),
            patch.object(
                devices_route.nmap_scanner,
                "start_scan",
                new=AsyncMock(return_value="scan-xyz"),
            ) as mock_start,
            patch("api.core.config.get_config", return_value=cfg),
        ):
            result = await devices_route.start_network_scan(
                request=request, current_user=current_user
            )

        assert result["scan_id"] == "scan-xyz"
        mock_start.assert_awaited_once_with("10.0.0.0/24", "standard")
