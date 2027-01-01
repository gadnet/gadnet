import asyncio
import os
import signal
import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from api.auth.security_lock import ADDRESS_RECONCILIATION_LOCK_KEY, security_lock
from api.network.captive_portal.server_manager import (
    HTTPServerManager,
    HTTPServerStatus,
)
from api.network.services import topology_detector as topology


@pytest.fixture(autouse=True)
def reset_pending_topology_publication(monkeypatch):
    monkeypatch.setattr(topology.TopologyDetector, "_pending_publication", None)


@pytest.fixture
def zone_state(monkeypatch, tmp_path):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    manager = SimpleNamespace(live_topology=None, topology_recovery_required=False)
    monkeypatch.setattr("api.network.zones.zone_manager", manager)
    return manager


@pytest.mark.parametrize("state", list(topology.MonitorState))
async def test_topology_survives_thirty_minutes_without_carrier_changes(
    monkeypatch, state
):
    monitor = topology.TopologyMonitor()
    monitor._running = True
    monitor._state = state
    monitor._current_topology = topology.NetworkTopology.FLAT_NETWORK
    now = 0
    expires_at = topology.TOPOLOGY_CACHE_TTL

    async def expire(key, ttl):
        nonlocal expires_at
        assert key == topology.TOPOLOGY_REDIS_KEY
        assert now < expires_at, "DHCP lost its topology before the next tick"
        expires_at = now + ttl
        return True

    async def sleep(seconds):
        nonlocal now
        now += seconds
        if now >= 1800:
            monitor._running = False

    fake_db = SimpleNamespace(expire=AsyncMock(side_effect=expire))
    monkeypatch.setattr(topology, "db", fake_db)
    monkeypatch.setattr(topology.asyncio, "sleep", sleep)
    monkeypatch.setattr(
        topology.TopologyDetector,
        "_interface_has_carrier",
        AsyncMock(return_value=False),
    )
    await monitor._monitor_loop()
    assert fake_db.expire.await_count > 20
    assert expires_at > now


async def test_monitor_restores_expired_mode_without_vlan_probing(
    monkeypatch, zone_state
):
    monitor = topology.TopologyMonitor()
    monitor._current_topology = topology.NetworkTopology.FLAT_NETWORK
    monkeypatch.setattr(
        topology, "db", SimpleNamespace(expire=AsyncMock(return_value=False))
    )
    cache = AsyncMock()
    detect = AsyncMock()
    monkeypatch.setattr(topology.TopologyDetector, "publish_applied_topology", cache)
    monkeypatch.setattr(topology.TopologyDetector, "detect", detect)
    await monitor._refresh_cache()
    cache.assert_awaited_once_with(
        topology.NetworkTopology.FLAT_NETWORK, "monitor_cache_restored"
    )
    detect.assert_not_awaited()


async def test_redetect_reports_candidate_without_republishing_mode(monkeypatch):
    detector = topology.TopologyDetector
    monkeypatch.setattr(topology, "_get_system_value", lambda *_: "auto")
    monkeypatch.setattr(topology, "resolve_vlan_base_interface", lambda: "eth1")
    monkeypatch.setattr(detector, "_interface_exists", AsyncMock(return_value=True))
    monkeypatch.setattr(detector, "_probe_vlan_support", AsyncMock(return_value=None))
    monkeypatch.setattr(detector, "_check_tagged_traffic", AsyncMock(return_value=True))
    publish = AsyncMock()
    monkeypatch.setattr(detector, "publish_applied_topology", publish)

    assert await detector.redetect() == topology.NetworkTopology.VLAN_MANAGED
    publish.assert_not_awaited()
    assert await detector.detect() == topology.NetworkTopology.VLAN_MANAGED
    publish.assert_awaited_once_with(
        topology.NetworkTopology.VLAN_MANAGED, "tagged_traffic_detected"
    )


@pytest.mark.skipif(os.name != "posix", reason="runtime file is published on POSIX")
@pytest.mark.parametrize("replace_fails", [False, True])
async def test_runtime_topology_publication_is_atomic_and_finishes_on_cancellation(
    monkeypatch, tmp_path, replace_fails
):
    path = tmp_path / "network_mode"
    path.write_text("flat")
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    resume = threading.Event()
    replace = os.replace

    def paused_replace(source, target):
        if target != path:
            return replace(source, target)
        loop.call_soon_threadsafe(started.set)
        if not resume.wait(5):
            raise TimeoutError("replacement was not released")
        if replace_fails:
            raise OSError("replacement refused")
        return replace(source, target)

    store = SimpleNamespace(set=AsyncMock(return_value=True))
    monkeypatch.setattr(topology, "db", store)
    monkeypatch.setattr(topology, "TOPOLOGY_RUNTIME_FILE", str(path))
    monkeypatch.setattr(os, "replace", paused_replace)
    task = asyncio.create_task(
        topology.TopologyDetector.publish_applied_topology(
            topology.NetworkTopology.VLAN_MANAGED, "admin_apply:vlan"
        )
    )
    try:
        await asyncio.wait_for(started.wait(), timeout=5)
        assert path.read_text() == "flat"
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
    finally:
        resume.set()
        (outcome,) = await asyncio.wait_for(
            asyncio.gather(task, return_exceptions=True), timeout=5
        )

    assert isinstance(outcome, asyncio.CancelledError)
    assert path.read_text() == ("flat" if replace_fails else "vlan")
    assert list(tmp_path.iterdir()) == [path]
    assert store.set.await_args.args[1]["mode"] == "vlan"


@pytest.mark.skipif(os.name != "posix", reason="runtime file is published on POSIX")
@pytest.mark.parametrize("unavailable", ["file", "redis"])
async def test_monitor_retries_only_unconfirmed_topology_destination(
    tmp_path, monkeypatch, zone_state, unavailable
):
    path = tmp_path / "network_mode"
    path.write_text("vlan")
    mode = topology.NetworkTopology.FLAT_NETWORK
    zone_state.live_topology = mode
    monitor = topology.TopologyMonitor()
    monitor._current_topology = mode
    replace = topology.write_override_atomic
    written = []

    def write(path, content):
        written.append(content)
        if unavailable == "file" and len(written) == 1:
            raise PermissionError("temporary failure")
        replace(path, content)

    store = SimpleNamespace(
        expire=AsyncMock(return_value=True),
        set=AsyncMock(side_effect=[False, True] if unavailable == "redis" else [True]),
    )
    monkeypatch.setattr(topology, "db", store)
    monkeypatch.setattr(topology, "TOPOLOGY_RUNTIME_FILE", str(path))
    monkeypatch.setattr(topology, "write_override_atomic", write)

    await topology.TopologyDetector.publish_applied_topology(mode, "admin_apply:auto")
    assert topology.TopologyDetector._pending_publication is not None
    assert path.read_text() == ("vlan" if unavailable == "file" else "flat")

    await monitor._refresh_cache()
    await monitor._refresh_cache()

    assert topology.TopologyDetector._pending_publication is None
    assert path.read_text() == "flat"
    assert written == (["flat", "flat"] if unavailable == "file" else ["flat"])
    assert store.set.await_count == (2 if unavailable == "redis" else 1)
    assert store.set.await_args.args[1]["reason"] == "admin_apply:auto"
    assert store.expire.await_count == 3


@pytest.mark.parametrize("dhcp_trigger", [False, True])
async def test_monitor_expiry_restores_applied_mode_after_detecting_vlan(
    monkeypatch, zone_state, dhcp_trigger
):
    monitor = topology.TopologyMonitor()
    monitor._current_topology = topology.NetworkTopology.FLAT_NETWORK
    store = SimpleNamespace(expire=AsyncMock(return_value=False), set=AsyncMock())
    publish = AsyncMock()
    monkeypatch.setattr(topology, "db", store)
    monkeypatch.setattr(topology.TopologyDetector, "publish_applied_topology", publish)
    monkeypatch.setattr(
        topology.TopologyDetector,
        "probe",
        AsyncMock(
            return_value=(
                topology.NetworkTopology.VLAN_MANAGED,
                "tagged_traffic_detected",
            )
        ),
    )

    if dhcp_trigger:
        monitor._state = topology.MonitorState.DETECTING
        await monitor.trigger_redetect()
    else:
        await monitor._handle_no_carrier(True)

    assert monitor.state == topology.MonitorState.CONFIRMED.value
    publish.assert_not_awaited()
    assert store.set.await_args.args[0] == "system:topology_upgrade_available"
    assert store.set.await_args.args[1]["current_mode"] == "flat"
    assert store.set.await_args.args[1]["suggested_mode"] == "vlan"

    await monitor._refresh_cache()
    publish.assert_awaited_once_with(
        topology.NetworkTopology.FLAT_NETWORK, "monitor_cache_restored"
    )


@pytest.mark.parametrize("already_published", [False, True])
async def test_monitor_cannot_restore_old_mode_while_switching(
    monkeypatch, zone_state, already_published
):
    monitor = topology.TopologyMonitor()
    monitor._current_topology = topology.NetworkTopology.FLAT_NETWORK
    expire = AsyncMock(side_effect=[False, False, already_published])
    publish = AsyncMock()
    monkeypatch.setattr(topology, "db", SimpleNamespace(expire=expire))
    monkeypatch.setattr(topology.TopologyDetector, "publish_applied_topology", publish)

    async with security_lock(ADDRESS_RECONCILIATION_LOCK_KEY):
        await asyncio.create_task(monitor._refresh_cache())
        publish.assert_not_awaited()
        zone_state.live_topology = topology.NetworkTopology.VLAN_MANAGED

    await monitor._refresh_cache()
    assert expire.await_count == 3
    if already_published:
        publish.assert_not_awaited()
    else:
        publish.assert_awaited_once_with(
            topology.NetworkTopology.VLAN_MANAGED, "monitor_cache_restored"
        )


async def test_monitor_does_not_restore_mode_while_topology_needs_recovery(
    monkeypatch, zone_state
):
    monitor = topology.TopologyMonitor()
    monitor._current_topology = topology.NetworkTopology.FLAT_NETWORK
    zone_state.topology_recovery_required = True
    expire = AsyncMock(return_value=False)
    publish = AsyncMock()
    monkeypatch.setattr(topology, "db", SimpleNamespace(expire=expire))
    monkeypatch.setattr(topology.TopologyDetector, "publish_applied_topology", publish)

    await monitor._refresh_cache()
    expire.assert_awaited_once()
    publish.assert_not_awaited()


async def test_vlan_support_probe_leaves_preexisting_interface(monkeypatch):
    command = AsyncMock(
        side_effect=[
            SimpleNamespace(return_code=0, stderr=""),
            SimpleNamespace(return_code=2, stderr="RTNETLINK answers: File exists"),
        ]
    )
    monkeypatch.setattr(topology.CommandExecutor, "execute_validated_command", command)
    assert await topology.TopologyDetector._probe_vlan_support("eth1") is None
    assert command.await_count == 2
    assert command.await_args.kwargs["cmd"][:3] == ["ip", "link", "add"]


async def _wait_until_serving(manager):
    for _ in range(200):
        if manager._server and manager._server.started:
            return True
        if manager._task.done():
            return False
        await asyncio.sleep(0.01)
    return False


async def test_http_request_uses_primary_loop_and_leaves_signals_alone(monkeypatch):
    from api.network.captive_portal import http_app

    owner_loop = asyncio.get_running_loop()
    loop_bound = owner_loop.create_future()

    async def endpoint(request):
        owner_loop.call_soon(loop_bound.set_result, "configured")
        return JSONResponse({"admin": await loop_bound})

    monkeypatch.setattr(
        http_app, "http_captive_app", Starlette(routes=[Route("/state", endpoint)])
    )
    manager = HTTPServerManager()
    handlers = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        assert await manager.start(host="127.0.0.1", port=0)
        assert await manager.start(host="127.0.0.1", port=0)
        port = manager._server.servers[0].sockets[0].getsockname()[1]
        async with httpx.AsyncClient(trust_env=False) as client:
            response = await client.get(f"http://127.0.0.1:{port}/state")
        assert response.status_code == 200
        assert response.json() == {"admin": "configured"}
        assert {s: signal.getsignal(s) for s in handlers} == handlers
    finally:
        assert await manager.stop()
    assert manager.status is HTTPServerStatus.STOPPED
    assert manager._task is None


async def test_bind_failure_does_not_exit_primary_process(monkeypatch):
    import uvicorn

    manager = HTTPServerManager()

    async def refuse_bind(server):
        raise SystemExit(1)

    monkeypatch.setattr(uvicorn.Server, "serve", refuse_bind)
    monkeypatch.setattr(
        manager, "_verify_server_listening", lambda port: _wait_until_serving(manager)
    )
    assert not await manager.start()
    assert manager.status is HTTPServerStatus.ERROR
    assert manager._task is None


async def test_failed_readiness_stops_listener_and_allows_retry(monkeypatch):
    import uvicorn

    manager = HTTPServerManager()
    exited = asyncio.Event()

    async def serve(server):
        while not server.should_exit:
            await asyncio.sleep(0)
        exited.set()

    async def not_ready(port):
        while manager._server is None:
            await asyncio.sleep(0)
        return False

    monkeypatch.setattr(uvicorn.Server, "serve", serve)
    monkeypatch.setattr(manager, "_verify_server_listening", not_ready)
    manager._READY_GIVE_UP_SECONDS = 0.2
    assert not await manager.start()
    assert manager.status is HTTPServerStatus.STARTING
    await asyncio.wait_for(manager._watch_task, timeout=5)
    assert exited.is_set()
    assert manager._task is None
    assert manager.status is HTTPServerStatus.ERROR


async def test_forced_stop_closes_listener_socket(monkeypatch):
    from api.network.captive_portal import http_app

    monkeypatch.setattr(http_app, "http_captive_app", Starlette())
    manager = HTTPServerManager()
    assert await manager.start(host="127.0.0.1", port=0)
    port = manager._server.servers[0].sockets[0].getsockname()[1]
    assert await manager.stop(timeout=0.001)
    with pytest.raises(OSError):
        await asyncio.open_connection("127.0.0.1", port)
    assert manager._task is None


def test_listener_started_on_a_loop_that_closes_releases_its_port(monkeypatch):
    import socket

    import uvicorn

    from api.network.captive_portal import http_app

    monkeypatch.setattr(http_app, "http_captive_app", Starlette())
    real_shutdown = uvicorn.Server.shutdown
    shutdowns: list[int] = []

    async def spy_shutdown(self, sockets=None):
        shutdowns.append(self.config.port)
        return await real_shutdown(self, sockets=sockets)

    monkeypatch.setattr(uvicorn.Server, "shutdown", spy_shutdown)
    manager = HTTPServerManager()

    async def start_and_leave_the_loop():
        assert await manager.start(host="127.0.0.1", port=0)
        return manager._server.servers[0].sockets[0].getsockname()[1]

    port = asyncio.run(start_and_leave_the_loop())

    assert shutdowns, "cancellation never shut the listener down - its port stays bound"
    assert manager.status is not HTTPServerStatus.RUNNING
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", port))
