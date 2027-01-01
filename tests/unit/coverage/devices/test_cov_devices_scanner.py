from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_devices_helpers import FakeDb

from api.devices import scanner
from api.devices.scanner import (
    NmapScanner,
    ScanProfile,
    _validate_scan_target,
)
from api.infrastructure.system.command_executor import CommandExecutor

HOST_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.168.1.50" addrtype="ipv4"/>
    <address addr="aa-bb-cc-dd-ee-50" addrtype="mac"/>
    <hostnames><hostname name="nas.lan"/></hostnames>
    <os>
      <osmatch name="Linux 5.X" accuracy="bad"/>
      <osmatch name="Linux 6.X" accuracy="91"/>
    </os>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/>
        <service name="ssh" version="9.6"/></port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="192.168.1.51" addrtype="ipv4"/>
    <address addr="aa:bb:cc:dd:ee:51" addrtype="mac"/>
    <os><osmatch name="Microsoft Windows 11" accuracy="97"/></os>
  </host>
</nmaprun>"""

KEY50 = "device_info:aa:bb:cc:dd:ee:50"
KEY51 = "device_info:aa:bb:cc:dd:ee:51"


def _result(rc, stdout="", stderr=""):
    return SimpleNamespace(return_code=rc, stdout=stdout, stderr=stderr)


@pytest.fixture
def fdb(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(scanner, "db", db)
    return db


@pytest.fixture
def audit(monkeypatch):
    fake = SimpleNamespace(log_security_event=AsyncMock())
    monkeypatch.setattr("api.infrastructure.logging.audit_logger.audit_logger", fake)
    return fake


def _status(fdb, scan_id="s1", **extra):
    fdb.kv[f"nmap_scan_status:{scan_id}"] = {
        "scan_id": scan_id,
        "status": "running",
        **extra,
    }
    return f"nmap_scan_status:{scan_id}"


class TestExecuteScan:
    async def test_success_creates_and_updates_records(self, monkeypatch, fdb, audit):
        key = _status(fdb)
        fdb.kv[KEY51] = {"mac_address": "AA:BB:CC:DD:EE:51", "hostname": "unknown"}
        monkeypatch.setattr(
            CommandExecutor,
            "execute_validated_command",
            AsyncMock(return_value=_result(0, HOST_XML, "Starting Nmap")),
        )
        await NmapScanner()._execute_scan("s1", "192.168.1.0/24", ScanProfile.DEVICE)

        created = fdb.kv[KEY50]
        assert created["zone"] == "isolation"
        assert created["hostname"] == "nas.lan"
        assert created["os"] == "Linux 6.X"
        assert created["identity_confidence"] == 0.91
        assert created["device_type"] == "unknown"
        assert KEY50 in fdb.sets["index:device_info"]
        updated = fdb.kv[KEY51]
        assert updated["os"] == "Microsoft Windows 11"
        assert updated["device_type"] == "desktop"
        assert updated["ip_address"] == "192.168.1.51"
        assert fdb.kv[key]["status"] == "completed"
        assert fdb.kv[key]["devices_found"] == 2
        details = audit.log_security_event.await_args.kwargs["details"]
        assert details["outcome"] == "success"
        assert details["devices_found"] == 2

    async def test_quick_scan_falls_back_to_tcp_connect(self, monkeypatch, fdb, audit):
        _status(fdb)
        calls = []

        async def _exec(cmd, **kwargs):
            calls.append(cmd)
            if "-sn" in cmd:
                return _result(1, "", "Operation not permitted")
            return _result(0, "<nmaprun/>")

        monkeypatch.setattr(CommandExecutor, "execute_validated_command", _exec)
        await NmapScanner()._execute_scan("s1", "192.168.1.0/24", ScanProfile.QUICK)
        assert calls[1][:3] == ["nmap", "-sT", "-Pn"]
        assert fdb.kv["nmap_scan_status:s1"]["status"] == "completed"

    async def test_failing_nmap_marks_scan_failed(self, monkeypatch, fdb, audit):
        _status(fdb)
        monkeypatch.setattr(
            CommandExecutor,
            "execute_validated_command",
            AsyncMock(return_value=_result(2, "", "")),
        )
        audit.log_security_event.side_effect = RuntimeError("audit down")
        await NmapScanner()._execute_scan("s1", "192.168.1.5", ScanProfile.STANDARD)
        status = fdb.kv["nmap_scan_status:s1"]
        assert status["status"] == "failed"
        assert "no error output" in status["error"]

    async def test_timeout_marks_scan_failed(self, monkeypatch, fdb, audit):
        _status(fdb)
        monkeypatch.setattr(
            CommandExecutor,
            "execute_validated_command",
            AsyncMock(side_effect=TimeoutError("600 s")),
        )
        await NmapScanner()._execute_scan("s1", "192.168.1.5", ScanProfile.DETAILED)
        status = fdb.kv["nmap_scan_status:s1"]
        assert status["status"] == "failed"
        assert status["error"] == "timeout: 600 s"
        assert audit.log_security_event.await_args.kwargs["severity"] == "medium"

    async def test_device_info_write_failure_is_tolerated(
        self, monkeypatch, fdb, audit
    ):
        _status(fdb)
        monkeypatch.setattr(
            CommandExecutor,
            "execute_validated_command",
            AsyncMock(return_value=_result(0, HOST_XML)),
        )
        original_get = fdb.get

        async def _get(key, default=None):
            if key.startswith("device_info:"):
                raise RuntimeError("store")
            return await original_get(key, default)

        monkeypatch.setattr(fdb, "get", _get)
        await NmapScanner()._execute_scan("s1", "192.168.1.0/24", ScanProfile.DEVICE)
        assert "nmap_scan:aa:bb:cc:dd:ee:50" in fdb.kv
        assert fdb.kv["nmap_scan_status:s1"]["status"] == "completed"


class TestLookupsAndValidation:
    def test_ipv6_target_is_refused(self):
        assert _validate_scan_target("fd00::/64") is False

    async def test_status_and_results(self, fdb):
        s = NmapScanner()
        assert await s.get_scan_status("none") is None
        _status(fdb, "abc", profile="quick")
        assert (await s.get_scan_status("abc")).profile == "quick"
        fdb.kv["nmap_scan:aa:bb:cc:dd:ee:01"] = {"os_detection": "Linux"}
        result = await s.get_scan_results("aa-bb-cc-dd-ee-01")
        assert result.os_detection == "Linux"

    async def test_single_device_scan_validates_ip(self, monkeypatch):
        s = NmapScanner()
        with pytest.raises(ValueError, match="Invalid IP"):
            await s.scan_single_device("8.8.8.8", "aa:bb:cc:dd:ee:01")
        monkeypatch.setattr(s, "start_scan", AsyncMock(return_value="sid"))
        assert await s.scan_single_device("192.168.1.9", "m") == "sid"
        s.start_scan.assert_awaited_once_with("192.168.1.9", ScanProfile.DEVICE)

    def test_port_with_bad_id_parses_as_zero(self):
        xml = (
            '<nmaprun><host><status state="up"/><ports>'
            '<port portid="x"><state state="open"/></port>'
            "</ports></host></nmaprun>"
        )
        hosts = NmapScanner()._parse_nmap_xml(xml)
        assert hosts[0].open_ports[0].port == 0
        assert hosts[0].services == []
