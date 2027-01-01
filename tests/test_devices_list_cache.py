from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from tests.database_pipeline_mock import configure_pipeline_mock

from api.devices.manager import DeviceManager


@pytest.mark.asyncio
class TestDevicesListCache:
    @pytest_asyncio.fixture
    def mock_db(self):
        from api.core.database import get_db, set_db

        try:
            set_db(get_db())
        except Exception:
            pass
        with patch("api.devices.manager.db") as mock:
            mock.get = AsyncMock(return_value=None)
            mock.set = AsyncMock(return_value=True)
            mock.keys = AsyncMock(return_value=[])
            mock.smembers = AsyncMock(return_value=set())
            mock.sadd = AsyncMock(return_value=1)
            mock.zadd = AsyncMock(return_value=1)
            mock.zrevrangebyscore = AsyncMock(return_value=[])
            mock.scan = AsyncMock(return_value=(0, []))
            configure_pipeline_mock(mock)
            yield mock

    @pytest_asyncio.fixture
    def device_manager(self, mock_db):
        return DeviceManager()

    async def test_ttl_reads_system_conf_knob(self, device_manager, monkeypatch):
        import api.core.config as config_module

        seen: list[str] = []
        original = config_module._get_system_value

        def spy(key, default=None, value_type=str):
            seen.append(key)
            if key == "DEVICES_LIST_CACHE_TTL_SEC":
                return 42
            return original(key, default, value_type)

        monkeypatch.setattr(config_module, "_get_system_value", spy)

        assert device_manager._all_devices_cache_ttl() == 42.0
        assert "DEVICES_LIST_CACHE_TTL_SEC" in seen

    async def test_empty_merge_with_nonempty_index_is_not_cached(
        self, device_manager, mock_db
    ):
        mock_db.smembers = AsyncMock(
            side_effect=lambda key: (
                {"device_info:aa:bb:cc:dd:ee:ff"}
                if key == "index:device_info"
                else set()
            )
        )

        devices = await device_manager.get_all_devices()

        assert devices == []
        assert device_manager._all_devices_cache is None

    async def test_truly_empty_network_is_cached(self, device_manager, mock_db):
        devices = await device_manager.get_all_devices()

        assert devices == []
        assert device_manager._all_devices_cache is not None
        cached_at, cached_devices = device_manager._all_devices_cache
        assert cached_devices == []

    async def test_invalidate_devices_cache_drops_entry(self, device_manager, mock_db):
        await device_manager.get_all_devices()
        assert device_manager._all_devices_cache is not None

        device_manager.invalidate_devices_cache()

        assert device_manager._all_devices_cache is None

    async def test_get_device_stats_uses_auth_index_not_scan(
        self, device_manager, mock_db
    ):
        from api.infrastructure.logging.audit_logger import AUDIT_INDEX_AUTH

        mock_db.scan = AsyncMock(return_value=(0, []))
        with patch.object(
            device_manager, "get_all_devices", AsyncMock(return_value=[])
        ):
            await device_manager.get_device_stats()

        index_reads = [
            call
            for call in mock_db.zrevrangebyscore.call_args_list
            if call.args and call.args[0] == AUDIT_INDEX_AUTH
        ]
        assert index_reads, "stats must read the auth-attempt time index"
        scanned_patterns = [
            call.kwargs.get("match") or (call.args[1] if len(call.args) > 1 else None)
            for call in mock_db.scan.call_args_list
        ]
        assert not any(
            p and "auth_attempt" in str(p) for p in scanned_patterns
        ), "auth_attempt:* keyspace scan must be gone"
