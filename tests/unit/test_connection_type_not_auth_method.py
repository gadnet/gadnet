from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.devices.manager import DeviceInfo, DeviceManager, normalize_connection_type

MAC = "AA:BB:CC:DD:EE:01"
IP = "192.0.2.10"


@pytest.fixture(autouse=True)
def _init_db_proxy():
    from api.core.database import get_db, set_db

    try:
        set_db(get_db())
    except Exception:
        pass


@pytest.mark.parametrize(
    ("conn", "iface", "expected"),
    [
        ("wifi", None, "wifi"),
        ("ethernet", "br-lan", "unknown"),
        ("ethernet", "eth0", "ethernet"),
        ("certificate", "wlan0", "wifi"),
        ("certificate", "eth0", "ethernet"),
        ("certificate", "br-lan", "unknown"),
        ("certificate", None, "unknown"),
        (None, None, "unknown"),
        ("unknown", "wlan1", "wifi"),
    ],
)
def test_normalize_connection_type(conn, iface, expected) -> None:
    assert normalize_connection_type(conn, iface) == expected


def _stored_wifi_phone(**over) -> dict:
    record = {
        "mac_address": MAC,
        "ip_address": IP,
        "hostname": "admin-phone",
        "device_type": "mobile",
        "connection_type": "wifi",
        "connection_interface": "wlan0",
        "is_online": True,
        "zone": "admin",
    }
    record.update(over)
    return record


async def _all_devices(stored: dict, bindings: list) -> list[dict]:
    from api.certificates.network.ip_binding import cert_ip_binding_manager

    pipeline = MagicMock()
    pipeline.get = MagicMock()
    pipeline.execute = AsyncMock(return_value=[stored])
    with (
        patch("api.devices.manager.db") as mock_db,
        patch.object(
            cert_ip_binding_manager,
            "get_all_bindings",
            new=AsyncMock(return_value=(bindings, 0)),
        ),
    ):
        mock_db.smembers = AsyncMock(return_value=[f"device_info:{MAC}"])
        mock_db.pipeline = MagicMock(return_value=pipeline)
        mock_db.get = AsyncMock(return_value=None)
        mock_db.keys = AsyncMock(return_value=[])
        mock_db.sadd = AsyncMock(return_value=1)
        return await DeviceManager().get_all_devices(force_refresh=True)


def _binding() -> SimpleNamespace:
    return SimpleNamespace(
        expires_at=None,
        mac_address=MAC,
        ip_address=IP,
        username="admin",
        hostname=None,
        device_name=None,
        device_type=None,
    )


@pytest.mark.asyncio
async def test_cert_binding_keeps_the_detected_wifi_link() -> None:
    devices = await _all_devices(_stored_wifi_phone(), [_binding()])
    phone = next(d for d in devices if d.get("mac_address") == MAC)
    assert phone["zone"] == "admin"
    assert phone["connection_type"] == "wifi"
    assert phone["auth_method"] == "certificate"


@pytest.mark.asyncio
async def test_legacy_certificate_label_reads_from_the_interface() -> None:
    stored = _stored_wifi_phone(connection_type="certificate")
    devices = await _all_devices(stored, [])
    phone = next(d for d in devices if d.get("mac_address") == MAC)
    assert phone["connection_type"] == "wifi"


@pytest.mark.asyncio
async def test_stats_never_count_certificate_as_a_link_class() -> None:
    manager = DeviceManager()
    devices = [
        _stored_wifi_phone(connection_type="certificate"),
        _stored_wifi_phone(
            mac_address="AA:BB:CC:DD:EE:02",
            connection_type="certificate",
            connection_interface=None,
        ),
        _stored_wifi_phone(mac_address="AA:BB:CC:DD:EE:03", connection_type="ethernet"),
    ]
    with (
        patch("api.devices.manager.db") as mock_db,
        patch.object(manager, "get_all_devices", AsyncMock(return_value=devices)),
    ):
        mock_db.get = AsyncMock(return_value=None)
        mock_db.keys = AsyncMock(return_value=[])
        mock_db.zrevrangebyscore = AsyncMock(return_value=[])
        mock_db.pipeline = lambda: mock_db
        mock_db.execute = AsyncMock(return_value=[])
        stats = await manager.get_device_stats()
    assert stats.devices_by_connection_type == {"wifi": 1, "unknown": 1, "ethernet": 1}


@pytest.mark.asyncio
async def test_certificate_does_not_turn_disconnected_device_online() -> None:
    devices = await _all_devices(_stored_wifi_phone(is_online=False), [_binding()])
    assert len(devices) == 1
    assert devices[0]["auth_method"] == "certificate"
    assert devices[0]["is_online"] is False


@pytest.mark.asyncio
async def test_old_discovery_evidence_expires_even_with_certificate() -> None:
    from datetime import UTC, datetime, timedelta

    devices = await _all_devices(
        _stored_wifi_phone(
            last_seen=(datetime.now(UTC) - timedelta(days=2)).isoformat()
        ),
        [_binding()],
    )
    assert devices[0]["is_online"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("online", [False, True])
async def test_presence_change_invalidates_cache_and_notifies_once(online) -> None:
    manager = DeviceManager()
    manager._all_devices_cache = (0, [{"is_online": not online}])
    stored = _stored_wifi_phone(is_online=not online)
    with (
        patch("api.devices.manager.db") as db,
        patch(
            "api.admin.routes.websocket.notify_device_change", new=AsyncMock()
        ) as notify,
    ):
        db.get = AsyncMock(return_value=stored)
        db.set = AsyncMock()
        db.sadd = AsyncMock()
        db.zadd = AsyncMock()
        device = DeviceInfo(mac_address=MAC, ip_address=IP, is_online=online)
        await manager._store_device_info(device)
        assert manager._all_devices_cache is None
        notify.assert_awaited_once()
        assert notify.call_args.args[0] == "device_updated"
        assert notify.call_args.args[2]["is_online"] is online
        stored["is_online"] = online
        await manager._store_device_info(device)
        notify.assert_awaited_once()


@pytest.mark.asyncio
async def test_detection_replaces_a_legacy_certificate_label() -> None:
    stored = _stored_wifi_phone(
        connection_type="certificate", connection_interface=None
    )
    writes: list[dict] = []
    with patch("api.devices.manager.db") as mock_db:
        mock_db.get = AsyncMock(
            side_effect=lambda key: (
                dict(stored) if key.lower() == f"device_info:{MAC}".lower() else None
            )
        )
        mock_db.set = AsyncMock(side_effect=lambda key, value: writes.append(value))
        mock_db.sadd = AsyncMock(return_value=1)
        mock_db.zadd = AsyncMock(return_value=1)
        await DeviceManager()._store_device_info(
            DeviceInfo(mac_address=MAC, ip_address=IP, connection_type="unknown")
        )
    assert writes and writes[0]["connection_type"] == "unknown"


@pytest.mark.asyncio
async def test_a_real_label_still_survives_a_failed_detection() -> None:
    stored = _stored_wifi_phone(connection_interface=None)
    writes: list[dict] = []
    with patch("api.devices.manager.db") as mock_db:
        mock_db.get = AsyncMock(
            side_effect=lambda key: (
                dict(stored) if key.lower() == f"device_info:{MAC}".lower() else None
            )
        )
        mock_db.set = AsyncMock(side_effect=lambda key, value: writes.append(value))
        mock_db.sadd = AsyncMock(return_value=1)
        mock_db.zadd = AsyncMock(return_value=1)
        await DeviceManager()._store_device_info(
            DeviceInfo(mac_address=MAC, ip_address=IP, connection_type="unknown")
        )
    assert writes and writes[0]["connection_type"] == "wifi"
