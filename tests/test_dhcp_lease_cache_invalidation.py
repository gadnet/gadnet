from __future__ import annotations

import logging
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.infrastructure import dhcp_events
from api.network.infrastructure.dhcp_events import DHCPEventHandler

_MAC = "aa:bb:cc:dd:ee:01"
_IP = "192.0.2.42"
_OLD_IP = "192.0.2.41"


class _FakeDB:

    def __init__(self, values: dict | None = None) -> None:
        self._values = dict(values or {})
        self.sets: dict = {}
        self.sadds: list[tuple[str, str]] = []

    async def get(self, key, *args, **kwargs):
        return self._values.get(key)

    async def set(self, key, value, *args, **kwargs):
        self.sets[key] = value
        self._values[key] = value
        return True

    async def sadd(self, key, member, *args, **kwargs):
        self.sadds.append((key, member))
        return 1

    async def delete(self, key, *args, **kwargs):
        self._values.pop(key, None)


def _stub_downstream(handler: DHCPEventHandler, monkeypatch) -> None:
    for name in (
        "_apply_mac_ip_pinning",
        "_match_isolation_fingerprint",
        "_auto_isolate_device",
        "_process_zone_transitions",
        "_refresh_returning_device_neighbor",
    ):
        monkeypatch.setattr(handler, name, AsyncMock(return_value=None))
    monkeypatch.setattr(
        handler, "_find_certificate_for_mac", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(handler, "_is_setup_ap_ip", lambda ip: False)

    def _swallow_spawn(coro, name):
        coro.close()
        return MagicMock()

    monkeypatch.setattr(dhcp_events, "_spawn_bg", _swallow_spawn)


def test_helper_invalidates_list_even_when_panel_invalidation_raises(caplog):
    from api.devices import device_manager

    with (
        patch.object(device_manager, "invalidate_devices_cache") as invalidate,
        patch(
            "api.admin.pwa.invalidate_dashboard_cache",
            side_effect=RuntimeError("panel cache down"),
        ),
        caplog.at_level(logging.WARNING),
    ):
        dhcp_events._invalidate_device_caches()

    invalidate.assert_called_once()
    assert any(
        "device_stats panel invalidation failed" in record.message
        for record in caplog.records
    )


def test_helper_survives_device_manager_failure(caplog):
    from api.devices import device_manager

    with (
        patch.object(
            device_manager,
            "invalidate_devices_cache",
            side_effect=RuntimeError("boom"),
        ),
        patch("api.admin.pwa.invalidate_dashboard_cache") as panel,
        caplog.at_level(logging.WARNING),
    ):
        dhcp_events._invalidate_device_caches()

    panel.assert_called_once_with(panels=["device_stats"])
    assert any(
        "device-list cache invalidation failed" in record.message
        for record in caplog.records
    )


@pytest.mark.asyncio
async def test_new_device_lease_invalidates_despite_sse_failure(monkeypatch):
    fake_db = _FakeDB()
    monkeypatch.setattr(dhcp_events, "db", fake_db)
    handler = DHCPEventHandler()
    _stub_downstream(handler, monkeypatch)

    async def _first_boot(_database):
        return True

    monkeypatch.setattr("api.core.admin_state.pre_admin_access_confirmed", _first_boot)
    monkeypatch.setattr(
        "api.admin.routes.websocket.notify_device_change",
        AsyncMock(side_effect=RuntimeError("SSE broadcast down")),
    )

    spy = MagicMock()
    monkeypatch.setattr(dhcp_events, "_invalidate_device_caches", spy)

    await handler._handle_lease(_MAC, _IP, "Mi-10T")

    device_info_key = dhcp_events.DatabaseKeys.device_info_key(_MAC)
    assert device_info_key in fake_db.sets, "device_info must be created"
    assert ("index:device_info", device_info_key) in fake_db.sadds
    spy.assert_called_once()


@pytest.mark.asyncio
async def test_ip_change_lease_invalidates_caches(monkeypatch):
    device_info_key = dhcp_events.DatabaseKeys.device_info_key(_MAC)
    fake_db = _FakeDB(
        {
            device_info_key: {
                "mac_address": _MAC,
                "ip_address": _OLD_IP,
                "hostname": "Mi-10T",
                "zone": "trusted",
            }
        }
    )
    monkeypatch.setattr(dhcp_events, "db", fake_db)
    handler = DHCPEventHandler()
    _stub_downstream(handler, monkeypatch)

    spy = MagicMock()
    monkeypatch.setattr(dhcp_events, "_invalidate_device_caches", spy)

    await handler._handle_lease(_MAC, _IP, "Mi-10T")

    assert fake_db.sets[device_info_key]["ip_address"] == _IP
    spy.assert_called_once()
