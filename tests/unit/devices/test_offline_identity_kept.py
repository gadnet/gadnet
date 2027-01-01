from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest
from tests.database_pipeline_mock import configure_pipeline_mock

from api.devices.identity import build_identity
from api.devices.manager import DeviceInfo, DeviceManager

MAC = "aa:bb:cc:dd:ee:02"
IP = "192.0.2.20"

STORED = {
    "mac_address": MAC,
    "ip_address": IP,
    "hostname": "Office-Laptop",
    "hostname_source": "dhcp",
    "mdns_name": "office-laptop.local",
    "vendor": "Dell",
    "nic_vendor": "Intel",
    "device_type": "computer",
    "first_seen": "2026-01-01T00:00:00+00:00",
    "last_seen": "2026-10-01T08:00:00+00:00",
    "is_online": True,
}


async def _store(device: DeviceInfo, stored: dict | None = None) -> dict:
    writes: list[dict] = []
    record = dict(stored or STORED)
    with patch("api.devices.manager.db") as mock_db:
        mock_db.get = AsyncMock(
            side_effect=lambda key: (
                dict(record) if key == f"device_info:{MAC}" else None
            )
        )
        mock_db.set = AsyncMock(side_effect=lambda key, value: writes.append(value))
        mock_db.sadd = AsyncMock(return_value=1)
        mock_db.zadd = AsyncMock(return_value=1)
        configure_pipeline_mock(mock_db)
        await DeviceManager()._store_device_info(device)
    assert len(writes) == 1
    return writes[0]


def _offline_oui_tick() -> DeviceInfo:
    return DeviceInfo(
        mac_address=MAC,
        ip_address=IP,
        hostname="",
        vendor="Sonos",
        nic_vendor="Intel",
        device_type="iot",
        is_online=False,
    )


def _name(record: dict) -> str:
    return build_identity(MAC, record, None, ip=IP).name


@pytest.mark.asyncio
async def test_offline_tick_keeps_name_and_description():
    written = await _store(_offline_oui_tick())
    assert written["is_online"] is False
    assert written["hostname"] == "Office-Laptop"
    assert written["mdns_name"] == "office-laptop.local"
    assert written["vendor"] == "Dell"
    assert written["device_type"] == "computer"
    assert _name(written) == _name(STORED)


@pytest.mark.asyncio
async def test_offline_tick_does_not_refresh_last_seen():
    written = await _store(_offline_oui_tick())
    assert written["last_seen"] == datetime(2026, 10, 1, 8, 0, tzinfo=UTC)


@pytest.mark.asyncio
async def test_offline_tick_keeps_a_vendor_fallback_name():
    stored = {**STORED, "hostname": "iPhone", "mdns_name": None}
    written = await _store(_offline_oui_tick(), stored)
    assert _name(written) == _name(stored)


@pytest.mark.asyncio
async def test_online_tick_may_update_the_description():
    tick = DeviceInfo(
        mac_address=MAC,
        ip_address=IP,
        hostname="Office-Laptop-2",
        vendor="Lenovo",
        nic_vendor="Intel",
        device_type="computer",
        is_online=True,
    )
    written = await _store(tick)
    assert written["hostname"] == "Office-Laptop-2"
    assert written["vendor"] == "Lenovo"


@pytest.mark.asyncio
async def test_online_tick_never_trades_a_real_name_for_a_generic_one():
    tick = DeviceInfo(
        mac_address=MAC,
        ip_address=IP,
        hostname="android-1a2b",
        nic_vendor="Intel",
        device_type="computer",
        is_online=True,
    )
    written = await _store(tick)
    assert written["hostname"] == "Office-Laptop"
