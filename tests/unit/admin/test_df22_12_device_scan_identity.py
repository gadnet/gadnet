from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.devices.dhcp_fingerprint_db import (
    SOURCE_NMAP,
    SOURCE_PARAM_LIST,
    SOURCE_RANK,
    SOURCE_USER_AGENT,
    SOURCE_VENDOR_CLASS,
    apply_fingerprint_hints,
)
from api.devices.scanner import NmapScanner, ScanProfile
from api.devices.ua_identity import os_from_headers, record_user_agent_os

MAC = "ee:d4:4b:00:53:e7"
IP = "192.168.1.10"
ANDROID_UA = (
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/152.0.0.0 Mobile Safari/537.36"
)


def test_device_profile_runs_os_detection():
    cmd = NmapScanner()._build_nmap_command(IP, ScanProfile.DEVICE)
    assert "-O" in cmd and "--osscan-guess" in cmd
    assert "-sV" in cmd and "--top-ports" in cmd and "100" in cmd
    assert cmd[-1] == IP


@pytest.mark.asyncio
async def test_scan_single_device_uses_the_device_profile():
    scanner = NmapScanner()
    with patch.object(scanner, "start_scan", AsyncMock(return_value="scan-1")) as start:
        assert await scanner.scan_single_device(IP, MAC) == "scan-1"
    start.assert_awaited_once_with(IP, ScanProfile.DEVICE)


def _device_info():
    return {
        "mac_address": MAC,
        "ip_address": IP,
        "hostname": "Mi-10T",
        "hostname_source": "dhcp",
        "device_type": "mobile",
        "os": "Android",
        "identity_source": SOURCE_VENDOR_CLASS,
        "identity_confidence": 0.85,
        "fingerprint": {
            "dhcp_vendor_class": "android-dhcp-12",
            "dhcp_param_list": "1,3,6,15,26,28,51,58,59,43",
            "dhcp_fp": "abc",
            "dhcp_client_id_present": True,
        },
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("has_scan", [False, True])
async def test_scan_results_include_identity(has_scan):
    from api.admin.routes import devices as devices_route
    from api.devices.identity import build_identity

    identity = build_identity(MAC, _device_info(), None)
    scan = (
        SimpleNamespace(model_dump=lambda: {"mac": MAC, "ip": IP, "open_ports": []})
        if has_scan
        else None
    )
    with (
        patch.object(
            devices_route.nmap_scanner, "get_scan_results", AsyncMock(return_value=scan)
        ),
        patch(
            "api.devices.identity.resolve_identities",
            AsyncMock(return_value={MAC: identity}),
        ),
        patch.object(devices_route.db, "get", AsyncMock(return_value=_device_info())),
    ):
        payload = await devices_route.get_device_scan_results(
            MAC, current_user=MagicMock()
        )

    assert payload["success"] is True
    assert (payload["result"] is not None) is has_scan
    ident = payload["identity"]
    assert ident["hostname"] == "Mi-10T"
    assert ident["hostname_source"] == "dhcp"
    assert ident["os"] == "Android"
    assert ident["device_type"] == "mobile"
    assert ident["identity_source"] == SOURCE_VENDOR_CLASS
    assert ident["fingerprint"] == {
        "dhcp_vendor_class": "android-dhcp-12",
        "dhcp_param_list": "1,3,6,15,26,28,51,58,59,43",
        "dhcp_fp": "abc",
    }


def test_user_agent_outranks_dhcp_but_not_nmap():
    assert (
        SOURCE_RANK[SOURCE_NMAP]
        > SOURCE_RANK[SOURCE_USER_AGENT]
        > SOURCE_RANK[SOURCE_PARAM_LIST]
    )
    record = {
        "device_type": "mobile",
        "os": "Android 12",
        "identity_source": SOURCE_USER_AGENT,
        "identity_confidence": 0.95,
        "fingerprint": {"dhcp_vendor_class": "android-dhcp-12"},
    }
    assert apply_fingerprint_hints(record) is False
    assert record["os"] == "Android 12"


def test_reduced_android_ua_does_not_invent_a_version():
    assert os_from_headers({"User-Agent": ANDROID_UA}) == "Android"
    assert (
        os_from_headers(
            {"user-agent": ANDROID_UA, "sec-ch-ua-platform-version": '"12.0.0"'}
        )
        == "Android 12"
    )
    assert (
        os_from_headers(
            {"user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X)"}
        )
        == "iOS 17"
    )
    assert os_from_headers({}) == ""


class _Db:
    def __init__(self, info):
        self.store = {f"device_info:{MAC}": info} if info is not None else {}

    async def get(self, key, **kw):
        return self.store.get(key)

    async def set(self, key, value, **kw):
        self.store[key] = value
        return True


@pytest.mark.asyncio
async def test_ua_os_upgrades_a_dhcp_hint_and_throttles():
    db = _Db(_device_info())
    with (
        patch("api.devices.ua_identity.db", db),
        patch("api.network.utilities.get_mac_from_ip", AsyncMock(return_value=MAC)),
    ):
        assert await record_user_agent_os(IP, {"user-agent": ANDROID_UA}) is True
        row = db.store[f"device_info:{MAC}"]
        assert row["os"] == "Android"
        assert row["identity_source"] == SOURCE_USER_AGENT
        assert row["hostname"] == "Mi-10T"
        assert f"ua_os_recorded:{MAC}" in db.store
        assert await record_user_agent_os(IP, {"user-agent": ANDROID_UA}) is False


@pytest.mark.asyncio
async def test_ua_os_never_overrides_nmap():
    info = _device_info() | {
        "os": "Android 11 (Linux 4.14)",
        "identity_source": SOURCE_NMAP,
    }
    db = _Db(info)
    with (
        patch("api.devices.ua_identity.db", db),
        patch("api.network.utilities.get_mac_from_ip", AsyncMock(return_value=MAC)),
    ):
        assert await record_user_agent_os(IP, {"user-agent": ANDROID_UA}) is False
    assert db.store[f"device_info:{MAC}"]["os"] == "Android 11 (Linux 4.14)"


@pytest.mark.asyncio
async def test_ua_os_without_a_device_row_is_not_throttled():
    db = _Db(None)
    with (
        patch("api.devices.ua_identity.db", db),
        patch("api.network.utilities.get_mac_from_ip", AsyncMock(return_value=MAC)),
    ):
        assert await record_user_agent_os(IP, {"user-agent": ANDROID_UA}) is False
    assert db.store == {}
