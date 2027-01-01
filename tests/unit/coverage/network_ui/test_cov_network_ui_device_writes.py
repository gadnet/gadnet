from __future__ import annotations

import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_network_ui_helpers import (  # noqa: F401
    audit,
    event_types,
    fake_db,
    put_device,
    service,
)

from api.core.database_keys import DatabaseKeys
from api.network.ui import network_map as nm

MAC_A = "aa:00:00:00:00:01"
MAC_B = "aa:00:00:00:00:02"
_CONFIG_STORE = "api.infrastructure.configuration.config_store"


@pytest.fixture
def tag_catalogue(monkeypatch):
    config_store = importlib.import_module(_CONFIG_STORE)

    store = SimpleNamespace(
        get_device_tags=AsyncMock(
            return_value=[{"value": "family"}, {"value": "work"}, {"label": "x"}, "y"]
        )
    )
    monkeypatch.setattr(config_store, "get_config_store", lambda: store)
    return store


@pytest.fixture
def devices_cache(monkeypatch):
    import api.devices as devices_pkg

    fake = SimpleNamespace(invalidate_devices_cache=MagicMock())
    monkeypatch.setattr(devices_pkg, "device_manager", fake, raising=False)
    return fake


class TestUpdateDevice:
    async def test_name_tags_type_written_to_right_records(
        self,
        fake_db,
        audit,
        tag_catalogue,
        devices_cache,  # noqa: F811
        monkeypatch,
    ):
        update_fields = AsyncMock(wraps=fake_db.update_fields_atomic)
        monkeypatch.setattr(fake_db, "update_fields_atomic", update_fields)
        key = put_device(fake_db, MAC_A, zone="trusted", name="legacy", fp="keep")
        fake_db.store["network_map:x"] = {"cached": True}
        fake_db.sets["index:network_map_cache"] = {"network_map:x"}
        req = nm.DeviceUpdateRequest(
            name="  Living room TV ",
            description="Samsung",
            device_type="smart_tv",
            tags=["family", " family "],
        )
        device = await service().update_device(
            MAC_A, req, "admin1", admin_ip="10.0.0.2"
        )
        assert device.name == "Living room TV"
        assert device.tags == ["family"]
        stored = fake_db.store[key]
        assert "name" not in stored
        assert stored["fp"] == "keep"
        assert stored["description"] == "Samsung"
        assert stored["device_type"] == "tv"
        assert stored["device_type_manual"] is True
        assert stored["device_type_set_by"] == "admin1"
        custom = fake_db.store[DatabaseKeys.device_key(MAC_A)]
        assert custom["name"] == "Living room TV"
        assert custom["tags"] == ["family"]
        assert custom["tags_updated_by"] == "admin1"
        update_fields.assert_awaited_once()
        devices_cache.invalidate_devices_cache.assert_called_once_with()
        assert "network_map:x" not in fake_db.store
        call = audit.log_security_event.call_args
        assert call.kwargs["event_type"] == "device_update"
        details = call.kwargs["details"]
        assert details["audit_metadata"]["admin_ip"] == "10.0.0.2"
        assert "personal_data_modification" in (
            details["audit_metadata"]["compliance_flags"]
        )

    async def test_audit_reports_type_change(self, fake_db, audit):  # noqa: F811
        put_device(fake_db, MAC_A, zone="trusted", device_type="laptop")
        await service().update_device(
            MAC_A, nm.DeviceUpdateRequest(device_type="tv"), "admin1"
        )
        context = audit.log_security_event.call_args.kwargs["details"][
            "security_context"
        ]
        assert "type_change:laptop->tv" in context["critical_changes"]

    async def test_unknown_type_hands_field_back(self, fake_db, audit):  # noqa: F811
        key = put_device(fake_db, MAC_A, zone="trusted", device_type="laptop")
        await service().update_device(
            MAC_A, nm.DeviceUpdateRequest(device_type="unknown"), "admin1"
        )
        assert fake_db.store[key]["device_type_manual"] is False
        assert "device_type_set_by" not in fake_db.store[key]

    async def test_unknown_tag_rejected(self, fake_db, tag_catalogue):  # noqa: F811
        put_device(fake_db, MAC_A, zone="trusted")
        with pytest.raises(nm.HTTPValidationError) as exc:
            await service().update_device(
                MAC_A, nm.DeviceUpdateRequest(tags=["family", "zz", "aa"]), "admin1"
            )
        assert "aa, zz" in str(exc.value.detail)
        assert DatabaseKeys.device_key(MAC_A) not in fake_db.store

    async def test_empty_tags_skip_catalogue(
        self, fake_db, audit, monkeypatch
    ):  # noqa: F811
        config_store = importlib.import_module(_CONFIG_STORE)

        def _never():
            raise AssertionError("catalogue must not be read for empty tags")

        monkeypatch.setattr(config_store, "get_config_store", _never)
        put_device(fake_db, MAC_A, zone="trusted")
        device = await service().update_device(
            MAC_A, nm.DeviceUpdateRequest(tags=[]), "admin1"
        )
        assert device.tags == []
        assert fake_db.store[DatabaseKeys.device_key(MAC_A)]["tags"] == []

    async def test_missing_device_404(self, fake_db):  # noqa: F811
        with pytest.raises(nm.HTTPNotFoundError):
            await service().update_device(
                MAC_A, nm.DeviceUpdateRequest(description="x"), "admin1"
            )

    async def test_backend_error_becomes_500(self, fake_db):  # noqa: F811
        fake_db.fail.add("get")
        with pytest.raises(nm.HTTPInternalError):
            await service().update_device(
                MAC_A, nm.DeviceUpdateRequest(description="x"), "admin1"
            )

    async def test_log_device_update_without_record(self, fake_db, audit):  # noqa: F811
        await service()._log_device_update(MAC_A, {"description": "x"}, "admin1")
        details = audit.log_security_event.call_args.kwargs["details"]
        assert details["device_name"] == "Unknown"
        assert details["security_context"]["critical_changes"] == [
            "new_device_creation"
        ]
        fake_db.fail.add("get")
        audit.log_security_event.reset_mock()
        await service()._log_device_update(MAC_A, {}, "admin1")
        audit.log_security_event.assert_not_called()


class TestPositions:
    async def test_single_position_locks(self, fake_db, audit):  # noqa: F811
        key = put_device(fake_db, MAC_A, zone="trusted")
        ok = await service().update_device_position(
            MAC_A, nm.Position(x=12, y=34), "admin1"
        )
        assert ok is True
        assert fake_db.store[key]["position"] == {"x": 12, "y": 34}
        assert fake_db.store[key]["position_locked"] is True
        audit.enqueue_security_event.assert_awaited_once()
        assert audit.enqueue_security_event.call_args.kwargs["severity"] == "low"

        audit.enqueue_security_event.side_effect = RuntimeError("down")
        assert await service().update_device_position(
            MAC_A, nm.Position(x=1, y=1), "admin1"
        )
        with pytest.raises(nm.HTTPNotFoundError):
            await service().update_device_position(
                MAC_B, nm.Position(x=1, y=1), "admin1"
            )

    async def test_bulk_positions(self, fake_db, audit):  # noqa: F811
        key = put_device(fake_db, MAC_A, zone="trusted")
        updates = [
            nm.DevicePositionUpdate(mac_address=MAC_A, position=nm.Position(x=5, y=6)),
            nm.DevicePositionUpdate(mac_address=MAC_B, position=nm.Position(x=1, y=1)),
        ]
        result = await service().bulk_update_positions(updates, "admin1")
        assert result.updated_devices == [MAC_A]
        assert result.failed_updates == {MAC_B: "Device not found"}
        assert fake_db.store[key]["position_locked"] is True
        details = audit.log_security_event.call_args.kwargs["details"]
        assert details == {"count": 2, "succeeded": 1, "failed": 1}

        audit.log_security_event.side_effect = RuntimeError("down")
        again = await service().bulk_update_positions([], "admin1")
        assert again.updated_count == 0

    async def test_reset_positions(self, fake_db, audit):  # noqa: F811
        locked = put_device(
            fake_db, MAC_A, position={"x": 1, "y": 2}, position_locked=True
        )
        free = put_device(fake_db, MAC_B, position={"x": 3, "y": 4})
        result = await service().reset_positions("admin1")
        assert result.updated_devices == [MAC_A]
        assert "position" not in fake_db.store[locked]
        assert "position_locked" not in fake_db.store[locked]
        assert fake_db.store[free]["position"] == {"x": 3, "y": 4}
        assert audit.log_security_event.call_args.kwargs["details"] == {"count": 1}

        fake_db.sets.clear()
        audit.log_security_event.side_effect = RuntimeError("down")
        assert (await service().reset_positions("admin1")).updated_count == 0

    async def test_flush_write_behind(self, fake_db):  # noqa: F811
        put_device(fake_db, MAC_A, zone="isolation")
        put_device(fake_db, MAC_B, position={"x": 0, "y": 0}, position_locked=True)
        fake_db.store["device_info:c"] = {"position": {"x": 9, "y": 9}}
        fake_db.store["device_info:d"] = {"position": {"x": 0, "y": 0}}
        pending = {
            f"device_info:{MAC_A}": {"zone": "trusted", "position": {"x": 1, "y": 1}},
            f"device_info:{MAC_B}": {"position": {"x": 2, "y": 2}},
            "device_info:c": {"position": {"x": 3, "y": 3}},
            "device_info:d": {"position": {"x": 4, "y": 4}},
            "device_info:gone": {"zone": "iot"},
        }
        written = await nm.NetworkMapService._flush_write_behind(fake_db, pending)
        assert written == 2
        assert fake_db.store[f"device_info:{MAC_A}"]["zone"] == "trusted"
        assert fake_db.store[f"device_info:{MAC_B}"]["position"] == {"x": 0, "y": 0}
        assert fake_db.store["device_info:c"]["position"] == {"x": 9, "y": 9}
        assert fake_db.store["device_info:d"]["position"] == {"x": 4, "y": 4}
        assert "device_info:d" in fake_db.sets["index:device_info"]
        assert await nm.NetworkMapService._flush_write_behind(fake_db, {}) == 0


class TestCacheHelpers:
    async def test_cache_write_and_invalidate_failures(self, fake_db):  # noqa: F811
        svc = service()
        fake_db.fail.add("set")
        await svc._cache_network_map_result("network_map:k", {"a": 1})
        assert "network_map:k" not in fake_db.store
        fake_db.fail = {"smembers"}
        await svc._invalidate_network_map_cache()
        fake_db.fail = set()
        fake_db.sets["index:network_map_cache"] = {b"network_map:b"}
        fake_db.store["network_map:b"] = 1
        await svc._invalidate_network_map_cache()
        assert "network_map:b" not in fake_db.store

    def test_cache_ttl_from_config(self, monkeypatch):
        monkeypatch.setattr(
            "api.core.config._get_system_value", lambda key, default, cast: "17"
        )
        assert nm.NetworkMapService._network_map_cache_ttl() == 17
