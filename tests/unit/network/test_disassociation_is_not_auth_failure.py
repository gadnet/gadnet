from __future__ import annotations

import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.network.wireless import router_disassoc
from api.network.zones.services.dhcp_service import disassociate_station

hlm = importlib.import_module("api.network.wireless.hostapd_log_monitor")

MAC = "c2:a8:21:00:53:c2"
LINE = f"Oct  1 18:38:01 gadnet daemon.info hostapd: wlan0: STA {MAC} IEEE 802.11: disassociated"
EXEC = "api.infrastructure.system.command_executor.CommandExecutor.execute_validated_command"


class _FakeDB:
    def __init__(self) -> None:
        self.values: dict = {}
        self.expire: dict = {}

    async def get(self, key, *a, **k):
        return self.values.get(key)

    async def set(self, key, value, expire=None, **k):
        self.values[key] = value
        self.expire[key] = expire
        return True


@pytest.fixture
def fake_db(monkeypatch):
    db = _FakeDB()
    monkeypatch.setattr("api.core.database.db", db)
    return db


@pytest.fixture
def monitor(monkeypatch, tmp_path):
    security = SimpleNamespace(
        record_auth_attempt=AsyncMock(),
        record_client_cannot_authenticate=AsyncMock(),
        _hash_pii=lambda v: "h",
    )
    monkeypatch.setattr(hlm, "_get_wifi_security_monitor", lambda: security)
    mon = hlm.HostapdLogMonitor()
    mon.log_dir = tmp_path
    mon.wifi_log_file = tmp_path / "wifi-connections.log"
    return mon, security


@pytest.mark.asyncio
async def test_ten_disassociations_record_no_failed_auth(monitor, fake_db):
    mon, security = monitor
    for _ in range(10):
        await mon._process_log_line(LINE)
    failures = [
        c
        for c in security.record_auth_attempt.await_args_list
        if c.kwargs.get("success") is False
    ]
    assert failures == []


@pytest.mark.asyncio
async def test_real_auth_failure_is_still_counted(monitor, fake_db):
    mon, security = monitor
    await mon._handle_event("auth_failed", "wlan0", MAC.upper(), "bad psk", "")
    security.record_auth_attempt.assert_awaited_once()
    assert security.record_auth_attempt.await_args.kwargs["success"] is False


@pytest.mark.asyncio
async def test_router_initiated_disassociation_is_logged_as_such(monitor, fake_db):
    mon, security = monitor
    await router_disassoc.mark_router_disassociation(MAC, reason="test")
    await mon._process_log_line(LINE)
    text = mon.wifi_log_file.read_text(encoding="utf-8")
    assert "router_initiated" in text
    security.record_auth_attempt.assert_not_awaited()


@pytest.mark.asyncio
async def test_disassociate_station_marks_before_running_hostapd_cli(fake_db):
    seen_marker_at_exec: list[bool] = []

    async def _exec(**kwargs):
        seen_marker_at_exec.append(
            await router_disassoc.is_router_disassociation(MAC.upper())
        )
        return SimpleNamespace(return_code=0, stdout="OK\n", stderr="")

    with patch(EXEC, new=AsyncMock(side_effect=_exec)):
        assert await disassociate_station(MAC) is True
    assert seen_marker_at_exec == [True]
    (key,) = fake_db.values
    assert 0 < fake_db.expire[key] <= 300


@pytest.mark.asyncio
async def test_marker_absent_means_not_router_initiated(fake_db):
    assert await router_disassoc.is_router_disassociation(MAC) is False
