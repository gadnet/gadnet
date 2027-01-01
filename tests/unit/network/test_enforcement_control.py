from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.network.dns_filter import enforcement_control as ec


@pytest.fixture
def _redis(monkeypatch):
    client = MagicMock()
    client.publish = AsyncMock(return_value=1)
    monkeypatch.setattr(ec, "_client", lambda: client)
    return client


@pytest.mark.asyncio
async def test_publish_command_sends_json_on_the_channel(_redis):
    ok = await ec.publish_command(ec.ACTION_ACTIVATE, rule_id="r1", zone_id="admin")

    assert ok is True
    channel, payload = _redis.publish.await_args.args
    assert channel == ec.ENFORCEMENT_CONTROL_CHANNEL
    assert json.loads(payload) == {
        "action": "activate",
        "rule_id": "r1",
        "zone_id": "admin",
    }


@pytest.mark.asyncio
async def test_publish_returns_false_when_redis_is_unavailable(monkeypatch, caplog):
    monkeypatch.setattr(ec, "_client", lambda: None)

    with caplog.at_level("WARNING"):
        assert await ec.publish_command(ec.ACTION_RESYNC) is False

    assert any("not published" in r.message for r in caplog.records)


@pytest.mark.asyncio
async def test_publish_returns_false_when_the_publish_raises(_redis):
    _redis.publish = AsyncMock(side_effect=ConnectionError("gone"))

    assert await ec.publish_command(ec.ACTION_RESYNC) is False


@pytest.mark.asyncio
async def test_deactivation_without_subscribers_is_not_confirmed(_redis):
    _redis.publish.return_value = 0
    _redis.get = AsyncMock()

    with pytest.raises(ec.DeactivationUnconfirmedError, match="No enforcer"):
        await ec.request_deactivation("act-1", timeout=1)

    _redis.get.assert_not_awaited()


@pytest.mark.asyncio
async def test_deactivation_without_its_own_reply_times_out(_redis):
    _redis.get = AsyncMock(return_value=None)

    with pytest.raises(
        ec.DeactivationUnconfirmedError, match="acknowledgement unavailable"
    ):
        await ec.request_deactivation("act-1", timeout=0.03)

    command = json.loads(_redis.publish.await_args.args[1])
    _redis.get.assert_awaited_once_with(
        ec._DEACTIVATION_RESULT_PREFIX + command["request_id"]
    )


@pytest.mark.parametrize("worker_confirmed", [True, False])
@pytest.mark.asyncio
async def test_deactivation_waits_for_worker_result(_redis, worker_confirmed):
    started = asyncio.Event()
    release_worker = asyncio.Event()
    replies = {}

    async def run_deactivation(_activation_id):
        started.set()
        await release_worker.wait()
        return worker_confirmed

    manager = MagicMock(deactivate=AsyncMock(side_effect=run_deactivation))
    worker_tasks = []

    async def publish(_channel, payload):
        worker_tasks.append(
            asyncio.create_task(ec._apply_command(manager, json.loads(payload)))
        )
        return 1

    async def save_reply(key, value, *, ex, nx):
        assert ex == ec._DEACTIVATION_RESULT_TTL
        assert nx is True
        replies[key] = value.encode()

    _redis.publish = AsyncMock(side_effect=publish)
    _redis.set = AsyncMock(side_effect=save_reply)
    _redis.get = AsyncMock(side_effect=replies.get)
    requester = asyncio.create_task(ec.request_deactivation("act-1", timeout=2))
    try:
        await asyncio.wait_for(started.wait(), timeout=1)
        assert not requester.done()
        assert replies == {}
    finally:
        release_worker.set()
    if worker_confirmed:
        await requester
    else:
        with pytest.raises(ec.DeactivationUnconfirmedError, match="did not complete"):
            await requester
    await asyncio.gather(*worker_tasks)
    manager.deactivate.assert_awaited_once_with("act-1")


@pytest.mark.asyncio
async def test_resync_command_reapplies_on_disk_state():
    manager = MagicMock()
    manager.resync_enforcement = AsyncMock()

    await ec._apply_command(manager, {"action": ec.ACTION_RESYNC})

    manager.resync_enforcement.assert_awaited_once()


@pytest.mark.asyncio
async def test_activate_command_forwards_every_field():
    manager = MagicMock()
    manager.activate_rule = AsyncMock()

    await ec._apply_command(
        manager,
        {
            "action": ec.ACTION_ACTIVATE,
            "rule_id": "r1",
            "zone_id": "admin",
            "source_ip": "192.168.1.8",
            "trigger_domain": "mbank.pl",
        },
    )

    manager.activate_rule.assert_awaited_once_with(
        "r1", "admin", "192.168.1.8", "mbank.pl"
    )


@pytest.mark.asyncio
async def test_activate_command_defaults_missing_optional_fields():
    manager = MagicMock()
    manager.activate_rule = AsyncMock()

    await ec._apply_command(manager, {"action": ec.ACTION_ACTIVATE, "rule_id": "r1"})

    manager.activate_rule.assert_awaited_once_with("r1", "default", "", "manual")


@pytest.mark.asyncio
async def test_deactivate_command_forwards_the_activation_id():
    manager = MagicMock()
    manager.deactivate = AsyncMock()

    await ec._apply_command(
        manager, {"action": ec.ACTION_DEACTIVATE, "activation_id": "act-1"}
    )

    manager.deactivate.assert_awaited_once_with("act-1")


@pytest.mark.asyncio
async def test_unknown_action_is_logged_and_ignored(caplog):
    manager = MagicMock()
    manager.resync_enforcement = AsyncMock()
    manager.activate_rule = AsyncMock()
    manager.deactivate = AsyncMock()

    with caplog.at_level("WARNING"):
        await ec._apply_command(manager, {"action": "nuke"})

    assert any("unknown action" in r.message for r in caplog.records)
    manager.resync_enforcement.assert_not_awaited()
    manager.activate_rule.assert_not_awaited()
    manager.deactivate.assert_not_awaited()


@pytest.mark.asyncio
async def test_source_refresh_request_is_sent_to_dns_owner(monkeypatch, _redis):
    from api.core import enforcer_mode

    monkeypatch.setattr(enforcer_mode, "is_separate_enforcer_mode", lambda: True)
    assert await ec.request_source_refreshes(["source-1"])
    message = json.loads(_redis.publish.await_args.args[1])
    assert message == {"action": "refresh_sources", "source_ids": ["source-1"]}


@pytest.mark.asyncio
async def test_owner_dispatch_schedules_instead_of_fetching_in_subscriber(monkeypatch):
    from api.network.dns_filter import scheduler_tasks as st

    queue = AsyncMock(return_value=1)
    monkeypatch.setattr(st, "schedule_catalogue_refreshes", queue)
    await ec._apply_command(
        None, {"action": "refresh_sources", "source_ids": ["source-1"]}
    )
    queue.assert_awaited_once_with(["source-1"])
    with pytest.raises(ValueError):
        await ec._apply_command(
            None, {"action": "refresh_sources", "source_ids": ["../bad"]}
        )
