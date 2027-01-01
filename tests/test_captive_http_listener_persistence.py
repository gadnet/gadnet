#!/usr/bin/env python3

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.captive_portal.server_manager import HTTPServerStatus

pytestmark = pytest.mark.asyncio


def _zone(internet_access: bool) -> MagicMock:
    zone = MagicMock()
    zone.internet_access = internet_access
    return zone


class _Listener:

    def __init__(self, running: bool = False, start_ok: bool = True):
        self.is_running = running
        self._start_ok = start_ok
        self.start_calls = 0
        self.status = HTTPServerStatus.RUNNING if running else HTTPServerStatus.STOPPED

    async def start(self, *args, **kwargs) -> bool:
        self.start_calls += 1
        if self._start_ok:
            self.is_running = True
            self.status = HTTPServerStatus.RUNNING
        else:
            self.status = HTTPServerStatus.ERROR
        return self._start_ok


def _patched(listener: _Listener, zones: dict):
    zone_manager = MagicMock()
    zone_manager.zones = zones
    return (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.config.IS_DEVELOPMENT", False),
        patch("api.network.zone_manager", zone_manager),
        patch(
            "api.network.captive_portal.server_manager.http_server_manager",
            listener,
        ),
    )


async def _run(listener: _Listener, zones: dict) -> bool:
    from api.network.captive_portal.server_manager import (
        ensure_captive_http_listener,
    )

    patches = _patched(listener, zones)
    for p in patches:
        p.start()
    try:
        return await ensure_captive_http_listener()
    finally:
        for p in patches:
            p.stop()


class TestEnsureCaptiveHttpListener:
    async def test_starts_when_a_quarantined_zone_exists(self):
        listener = _Listener(running=False)
        result = await _run(listener, {"isolation": _zone(internet_access=False)})

        assert result is True
        assert listener.is_running is True
        assert listener.start_calls == 1

    async def test_no_start_when_every_zone_has_internet(self):
        listener = _Listener(running=False)
        result = await _run(
            listener,
            {"admin": _zone(internet_access=True), "trusted": _zone(True)},
        )

        assert result is False
        assert listener.is_running is False
        assert listener.start_calls == 0

    async def test_idempotent_when_already_running(self):
        listener = _Listener(running=True)
        result = await _run(listener, {"isolation": _zone(internet_access=False)})

        assert result is True
        assert listener.start_calls == 0

    async def test_reports_failure_when_bind_fails(self):
        listener = _Listener(running=False, start_ok=False)
        result = await _run(listener, {"isolation": _zone(internet_access=False)})

        assert result is False
        assert listener.start_calls == 1

    async def test_survives_a_stop_then_ensure_cycle(self):
        listener = _Listener(running=True)
        zones = {"isolation": _zone(internet_access=False)}

        listener.is_running = False

        assert await _run(listener, zones) is True
        assert listener.is_running is True


class TestStopSetupApRestoresTheListener:

    async def test_teardown_re_evaluates_the_captive_listener(self):
        from api.core.database import get_db, set_db
        from api.network.wireless.setup_ap import APStatus, SetupAPManager

        try:
            set_db(get_db())
        except Exception:
            pass

        manager = SetupAPManager()
        manager.setup_interface = "wlan0"
        manager.ap_info = MagicMock()
        manager.ap_info.status = APStatus.RUNNING
        manager.ap_info.to_dict = MagicMock(return_value={})
        manager.monitor_task = None

        ensure = AsyncMock(return_value=True)
        listener = MagicMock()
        listener.is_running = True
        listener.stop = AsyncMock(return_value=True)

        with (
            patch(
                "api.network.wireless.setup_ap.run_command_with_timeout",
                AsyncMock(return_value=(0, b"", b"")),
            ),
            patch("api.network.wireless.setup_ap.db") as mock_db,
            patch(
                "api.network.captive_portal.server_manager.http_server_manager",
                listener,
            ),
            patch(
                "api.network.captive_portal.server_manager.ensure_captive_http_listener",
                ensure,
            ),
            patch.object(
                SetupAPManager, "_execute_ap_control", AsyncMock(return_value=True)
            ),
        ):
            mock_db.set = AsyncMock(return_value=True)
            mock_db.get = AsyncMock(return_value=None)
            mock_db.delete = AsyncMock(return_value=True)
            mock_db.keys = AsyncMock(return_value=[])

            await manager.stop_setup_ap(reason="admin_configured")

        assert listener.stop.await_count == 1, "Setup AP must retire its own listener"
        assert ensure.await_count == 1, (
            "stop_setup_ap must re-evaluate the captive listener — leaving :80 down "
            "reinstates the 2026-08-30 ECONNREFUSED regression"
        )
