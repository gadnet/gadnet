import asyncio
import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.admin.voice import maintenance, service
from api.admin.voice.assistant_context import Inventory, load_context_counts
from api.admin.voice.assistant_models import RoutineCommand, RoutinePlan


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    monkeypatch.setattr("api.admin.voice.presence.active_count", lambda: 1)
    monkeypatch.setattr(maintenance, "latest", {})
    monkeypatch.setattr(maintenance, "_measurement", None)
    monkeypatch.setattr(maintenance, "_last_measurement", 0)
    monkeypatch.setattr(maintenance, "_last_interactive", 0)
    monkeypatch.setattr(maintenance, "_wake_up", asyncio.Event())
    monkeypatch.setattr(service, "is_enabled", lambda: True)
    monkeypatch.setattr(service, "keep_in_memory", lambda: False)
    monkeypatch.setattr(service, "command_lock", asyncio.Lock())
    monkeypatch.setattr(service, "speech_lock", asyncio.Lock())
    monkeypatch.setattr(
        maintenance, "_get_system_value", lambda key, default, kind: default
    )


@pytest.mark.asyncio
async def test_disabled_assistant_does_not_collect_or_measure(monkeypatch):
    monkeypatch.setattr(service, "is_enabled", lambda: False)
    load = AsyncMock()
    monkeypatch.setattr(maintenance, "load_context_counts", load)
    maintenance.latest["context"] = {"private": "data"}
    await maintenance.tick()
    load.assert_not_awaited()
    assert maintenance.status() == {}


@pytest.mark.asyncio
async def test_counts_refresh_while_busy_without_retaining_inventory(monkeypatch):
    counts = {"devices": 1, "users": 2, "zones": 5, "policies": 2}
    load = AsyncMock(return_value=counts)
    monkeypatch.setattr(maintenance, "load_context_counts", load)
    measure = AsyncMock()
    monkeypatch.setattr(maintenance, "_measure", measure)
    async with service.speech_lock:
        await maintenance.tick()
    assert maintenance.status()["counts"] == counts
    assert "context" not in maintenance.status()
    assert "context" not in maintenance.latest
    load.assert_awaited_once_with()
    measure.assert_not_awaited()


@pytest.mark.asyncio
async def test_probe_measures_device_intent_without_executing_actions(monkeypatch):
    monkeypatch.setattr(maintenance, "load_context_counts", AsyncMock(return_value={}))
    interpret = MagicMock(
        return_value=RoutinePlan(
            steps=[RoutineCommand(operation="get_device", target="office laptop")]
        )
    )
    unload = MagicMock()
    monkeypatch.setattr(
        service,
        "engine",
        SimpleNamespace(classify_device_read=interpret, unload_model=unload),
    )
    await maintenance.tick()
    assert interpret.call_args.kwargs["cancel_event"] is not None
    assert maintenance.status()["benchmark"]["success"] is True
    assert maintenance.status()["benchmark"]["mode"] == "device_read"
    unload.assert_called_once()
    await maintenance.tick()
    interpret.assert_called_once()


@pytest.mark.asyncio
async def test_context_counts_match_the_planning_device_projection(monkeypatch):
    from api.admin.voice import assistant_context
    from api.devices.manager import device_manager
    from api.network.zones.manager import zone_manager

    devices = [
        {"uuid": "v4-only", "ip_address": "192.0.2.7"},
        {"mac": "02:00:00:00:00:01"},
        {"mac_address": "02:00:00:00:00:02", "uuid": "known"},
    ]
    monkeypatch.setattr(
        device_manager, "get_all_devices", AsyncMock(return_value=devices)
    )
    monkeypatch.setattr(
        assistant_context,
        "read_primary_user_rows",
        AsyncMock(return_value=[{"id": "admin"}]),
    )
    monkeypatch.setattr(
        zone_manager,
        "list_zone_definitions",
        AsyncMock(return_value=[object(), object()]),
    )
    monkeypatch.setattr(
        assistant_context._planning_catalog, "policy_count", AsyncMock(return_value=3)
    )
    assert await load_context_counts() == {
        "devices": len(assistant_context._device_rows(devices)),
        "users": 1,
        "zones": 2,
        "policies": 3,
    }


@pytest.mark.asyncio
async def test_context_users_fall_back_only_for_an_unavailable_directory(
    monkeypatch,
):
    from api.admin.voice import assistant_context
    from api.core.exceptions import StorageError

    monkeypatch.setattr(
        assistant_context,
        "read_primary_user_rows",
        AsyncMock(side_effect=[[], StorageError("unavailable")]),
    )
    saved = AsyncMock(return_value=[{"id": "admin"}])
    monkeypatch.setattr(assistant_context, "_read_user_rows", saved)
    inventory = Inventory()
    await assistant_context._load_users(inventory)
    assert inventory.users == []
    saved.assert_not_awaited()
    await assistant_context._load_users(inventory)
    assert inventory.users == [{"id": "admin"}]
    saved.assert_awaited_once()


@pytest.mark.asyncio
async def test_foreground_waits_for_warmup_without_restarting_model(monkeypatch):
    entered = threading.Event()
    finish = threading.Event()

    def warm(cancel_event):
        entered.set()
        assert finish.wait(5)
        assert not cancel_event.is_set()

    unload = MagicMock()
    warm_planner = MagicMock(side_effect=warm)
    monkeypatch.setattr(service, "keep_in_memory", lambda: True)
    monkeypatch.setattr(
        service,
        "engine",
        SimpleNamespace(
            is_available=lambda: True,
            is_planner_warm=lambda: finish.is_set(),
            warm_planner=warm_planner,
            unload_model=unload,
        ),
    )
    task = asyncio.create_task(maintenance.run())
    try:
        maintenance.request_warmup()
        assert await asyncio.to_thread(entered.wait, 2)
        foreground = asyncio.create_task(maintenance.foreground_started())
        await asyncio.sleep(0)
        assert not foreground.done()
        finish.set()
        await asyncio.wait_for(foreground, 2)
        assert not service.command_lock.locked()
        assert maintenance._measurement is None
        maintenance.request_warmup()
        assert not maintenance._wake_up.is_set()
        warm_planner.assert_called_once()
        unload.assert_not_called()
    finally:
        finish.set()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_started_task_is_registered_for_lifespan_cleanup():
    ctx = SimpleNamespace(web_side_job_tasks=[])
    maintenance.start(ctx)
    assert {task.get_name() for task in ctx.web_side_job_tasks} == {
        "gadnet_voice_maintenance",
        "gadnet_voice_presence",
    }
    for task in ctx.web_side_job_tasks:
        task.cancel()
    await asyncio.gather(*ctx.web_side_job_tasks, return_exceptions=True)
