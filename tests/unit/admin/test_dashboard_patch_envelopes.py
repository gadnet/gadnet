from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.admin.routes import websocket as ws_module


@pytest.fixture(autouse=True)
def _clean_sse_state():
    saved_buffers = {
        ch: ws_module._channel_buffers[ch].copy()
        for ch in list(ws_module._channel_buffers)
    }
    saved_counter = ws_module._event_counter
    for ch in list(ws_module._channel_buffers):
        ws_module._channel_buffers[ch].clear()
    ws_module._event_counter = 0
    yield
    for ch in list(ws_module._channel_buffers):
        ws_module._channel_buffers[ch].clear()
    for ch, buf in saved_buffers.items():
        ws_module._channel_buffers[ch] = buf
    ws_module._event_counter = saved_counter


@pytest.mark.asyncio
async def test_notify_device_change_enriches_payload_with_totals():
    fake_stats = {"total_devices": 7, "online_devices": 4, "active_sessions": 9}

    fake_db = AsyncMock()
    fake_db.get = AsyncMock(return_value=12)

    fake_manager = AsyncMock()
    fake_manager.get_device_stats = AsyncMock(return_value=fake_stats)

    with patch("api.devices.manager.device_manager", fake_manager), patch(
        "api.core.database.db", fake_db
    ), patch.object(ws_module, "_blocked_connections_24h", AsyncMock(return_value=12)):
        await ws_module.notify_device_change(
            "device_added", "aa:bb:cc:dd:ee:ff", {"hostname": "h1"}
        )

    buf = ws_module._channel_buffers["devices"]
    assert len(buf) == 1, "exactly one device event should be buffered"
    envelope = buf[0]
    payload = envelope["data"]
    assert payload["mac_address"] == "aa:bb:cc:dd:ee:ff"
    assert payload["hostname"] == "h1"
    assert payload["total_devices"] == 7
    assert payload["online_devices"] == 4
    assert payload["blocked_today"] == 12


@pytest.mark.asyncio
async def test_notify_device_change_enrichment_failure_is_silent():
    fake_manager = AsyncMock()
    fake_manager.get_device_stats = AsyncMock(side_effect=RuntimeError("boom"))

    fake_db = AsyncMock()
    fake_db.get = AsyncMock(side_effect=RuntimeError("boom"))

    with patch("api.devices.manager.device_manager", fake_manager), patch(
        "api.core.database.db", fake_db
    ):
        await ws_module.notify_device_change(
            "device_removed", "aa:bb:cc:dd:ee:ff", None
        )

    buf = ws_module._channel_buffers["devices"]
    assert len(buf) == 1
    envelope = buf[0]
    assert envelope["data"]["mac_address"] == "aa:bb:cc:dd:ee:ff"
    assert "total_devices" not in envelope["data"]


@pytest.mark.asyncio
async def test_notify_device_change_does_not_overwrite_caller_fields():
    fake_stats = {"total_devices": 7, "online_devices": 4, "active_sessions": 9}
    fake_db = AsyncMock()
    fake_db.get = AsyncMock(return_value=99)
    fake_manager = AsyncMock()
    fake_manager.get_device_stats = AsyncMock(return_value=fake_stats)

    with patch("api.devices.manager.device_manager", fake_manager), patch(
        "api.core.database.db", fake_db
    ), patch.object(ws_module, "_blocked_connections_24h", AsyncMock(return_value=99)):
        await ws_module.notify_device_change(
            "device_added",
            "aa:bb",
            {"total_devices": 100, "blocked_today": 5},
        )

    payload = ws_module._channel_buffers["devices"][0]["data"]
    assert payload["total_devices"] == 100
    assert payload["blocked_today"] == 5
    assert payload["online_devices"] == 4


@pytest.mark.asyncio
async def test_notify_firewall_change_routes_to_firewall_channel():
    await ws_module.notify_firewall_change(
        "firewall_rule_added",
        {"rule_id": "rule_1", "action": "ACCEPT", "total_rules": 42},
    )
    buf = ws_module._channel_buffers["firewall"]
    assert len(buf) == 1
    envelope = buf[0]
    assert envelope["channel"] == "firewall"
    assert envelope["event"] == "firewall_rule_added"
    assert envelope["data"]["total_rules"] == 42


@pytest.mark.asyncio
async def test_notify_cert_change_routes_to_certs_channel():
    await ws_module.notify_cert_change(
        "cert_revoked", {"serial": "abc123", "total_active": 17}
    )
    buf = ws_module._channel_buffers["certs"]
    assert len(buf) == 1
    envelope = buf[0]
    assert envelope["channel"] == "certs"
    assert envelope["event"] == "cert_revoked"
    assert envelope["data"]["total_active"] == 17


@pytest.mark.asyncio
async def test_notify_helpers_handle_none_payload():
    await ws_module.notify_firewall_change("firewall_rule_added", None)  # type: ignore[arg-type]
    await ws_module.notify_cert_change("cert_issued", None)  # type: ignore[arg-type]
    assert len(ws_module._channel_buffers["firewall"]) == 1
    assert len(ws_module._channel_buffers["certs"]) == 1
