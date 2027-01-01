from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from aiohttp import web

from api.core import admin_state
from api.network.switch import boot_refresh as br
from api.network.switch.drivers import tplink_easy_smart as tp
from api.network.switch.orchestrator import SwitchOrchestrator

pytestmark = pytest.mark.asyncio

A, B = "AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02"


class _Orchestrator:
    def __init__(self, live, known=None, fails=0):
        self.live, self.known = set(live), set(known or live)
        self.fails, self.calls, self.reconnects = fails, [], 0

    def restartable_macs(self):
        return set(self.live)

    async def restart_switch(self, mac):
        self.calls.append(mac)
        self.fails -= 1
        return self.fails < 0

    async def reconnect_missing(self):
        self.reconnects += 1
        self.live = set(self.known)

    async def get_all_switches(self):
        return [SimpleNamespace(mac=m) for m in self.known]


@pytest.fixture
def boot(monkeypatch, tmp_path):
    conf: dict[str, str] = {}
    uptime = tmp_path / "uptime"
    uptime.write_text("90.5 100.0\n")
    monkeypatch.setattr(br, "BOOT_MARKER", tmp_path / "marker")
    monkeypatch.setattr(br, "UPTIME_FILE", uptime)
    monkeypatch.setattr(br, "_get_system_value", lambda k, d=None: conf.get(k, d))
    monkeypatch.setattr(br, "_audit", AsyncMock())
    sleeps: list[float] = []

    async def _sleep(seconds):
        sleeps.append(seconds)

    monkeypatch.setattr(
        br, "asyncio", SimpleNamespace(sleep=_sleep, to_thread=asyncio.to_thread)
    )
    admin = AsyncMock(return_value=True)
    monkeypatch.setattr(admin_state, "is_admin_configured", admin)
    return SimpleNamespace(conf=conf, uptime=uptime, sleeps=sleeps, admin=admin)


async def test_restarts_each_switch_once_per_boot(boot):
    orch = _Orchestrator({A, B})
    assert sorted(await br.refresh_after_boot(orch)) == [A, B]
    assert boot.sleeps == [60]
    assert await br.refresh_after_boot(orch) == []
    assert sorted(orch.calls) == [A, B]


async def test_service_restart_long_after_boot_restarts_nothing(boot):
    boot.uptime.write_text("90000.0 1.0\n")
    orch = _Orchestrator({A})
    assert await br.refresh_after_boot(orch) == []
    assert orch.calls == []


@pytest.mark.parametrize("case", ["off", "stage1"])
async def test_switched_off_or_no_admin(boot, case):
    if case == "off":
        boot.conf["SWITCH_RESTART_AFTER_BOOT"] = "false"
    else:
        boot.admin.return_value = False
    orch = _Orchestrator({A})
    assert await br.refresh_after_boot(orch) == []
    assert orch.calls == [] and not br.BOOT_MARKER.exists()


async def test_late_and_failing_switch_is_retried(boot):
    orch = _Orchestrator(set(), known={A}, fails=1)
    assert await br.refresh_after_boot(orch) == [A]
    assert orch.calls == [A, A] and orch.reconnects == 2


async def test_gives_up_on_a_switch_that_never_restarts(boot):
    orch = _Orchestrator({A}, fails=99)
    assert await br.refresh_after_boot(orch) == []
    assert len(orch.calls) == br.ATTEMPTS


async def _switch(monkeypatch, accepts, save_ok=True, modern=True):
    seen: list[tuple[str, str | None]] = []
    down = asyncio.Event()

    async def reboot(request):
        fields = request.query if request.method == "GET" else await request.post()
        seen.append((request.method, fields.get("reboot_op")))
        if seen[-1] == accepts:
            down.set()
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_route("*", "/reboot.cgi", reboot)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    real_open = asyncio.open_connection

    async def _open(_host, _port):
        if down.is_set():
            raise ConnectionRefusedError
        return await real_open("127.0.0.1", port)

    async def _sleep(_seconds):
        return None

    monkeypatch.setattr(
        tp,
        "asyncio",
        SimpleNamespace(sleep=_sleep, wait_for=asyncio.wait_for, open_connection=_open),
    )
    driver = tp.TPLinkEasySmartDriver()
    driver._ip = f"127.0.0.1:{port}"
    driver._bitmap_vlan = modern
    driver._session = tp.aiohttp.ClientSession()
    monkeypatch.setattr(driver, "apply_config", AsyncMock(return_value=save_ok))
    return driver, seen, runner


MODERN, LEGACY = ("GET", "1"), ("POST", "reboot")


@pytest.mark.parametrize(
    ("accepts", "modern", "expected"),
    [
        (MODERN, True, [MODERN]),
        (LEGACY, False, [LEGACY]),
        (LEGACY, True, [MODERN, LEGACY]),
    ],
)
async def test_driver_restart_is_judged_by_its_effect(
    monkeypatch, accepts, modern, expected
):
    driver, seen, runner = await _switch(monkeypatch, accepts, modern=modern)
    try:
        assert await driver.restart() is True
        assert seen == expected
        assert driver.connected is False
    finally:
        await driver.disconnect()
        await runner.cleanup()


@pytest.mark.parametrize(("save_ok", "sent"), [(True, 2), (False, 0)])
async def test_driver_restart_refused(monkeypatch, save_ok, sent):
    driver, seen, runner = await _switch(monkeypatch, None, save_ok=save_ok)
    try:
        assert await driver.restart() is False
        assert len(seen) == sent
    finally:
        await driver.disconnect()
        await runner.cleanup()


async def test_orchestrator_restarts_only_drivers_that_can():
    orch = SwitchOrchestrator()
    driver = tp.TPLinkEasySmartDriver()
    driver._session = object()
    driver.restart = AsyncMock(side_effect=[True, RuntimeError("boom")])
    orch._drivers = {A: driver, B: SimpleNamespace(connected=True)}
    assert orch.restartable_macs() == {A}
    assert await orch.restart_switch(A.lower()) is True
    assert await orch.restart_switch(A) is False
    assert await orch.restart_switch(B) is False
