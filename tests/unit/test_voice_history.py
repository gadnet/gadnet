import asyncio
import copy
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import Request

from api.admin.voice.history import HISTORY_TTL, VoiceHistoryStore
from api.core.db_utils.constants import SENSITIVE_KEY_PREFIXES


class Backend:
    def __init__(self):
        self.data = {}
        self.ttls = {}

    async def get(self, key):
        return copy.deepcopy(self.data.get(key))

    async def set(self, key, value, expire):
        self.data[key] = copy.deepcopy(value)
        self.ttls[key] = expire
        return True

    async def delete_confirmed(self, key):
        self.data.pop(key, None)
        return True


@pytest.mark.asyncio
async def test_history_survives_restart_and_is_bounded_per_admin():
    backend = Backend()
    store = VoiceHistoryStore(backend)
    await store.record("other", {"prompt": "private"})
    for index in range(12):
        await store.record("admin", {"prompt": str(index)})
    restarted = VoiceHistoryStore(backend)
    rows = await restarted.list("admin")
    assert [row["prompt"] for row in rows] == [str(i) for i in range(11, 1, -1)]
    assert (await restarted.list("other"))[0]["prompt"] == "private"
    assert backend.ttls[store.key("admin")] == HISTORY_TTL
    assert any(
        store.key("admin").startswith(prefix) for prefix in SENSITIVE_KEY_PREFIXES
    )


@pytest.mark.asyncio
async def test_repeated_queries_and_confirmation_updates_are_distinct():
    store = VoiceHistoryStore(Backend())
    first = await store.record("admin", {"prompt": "devices"})
    second = await store.record("admin", {"prompt": "devices"})
    assert first != second
    await store.record("admin", {"success": True, "speech_text": "2"}, first)
    rows = await store.list("admin")
    assert len(rows) == 2
    assert rows[1]["success"] is True
    assert rows[1]["prompt"] == "devices"
    assert await store.clear("admin") is True
    await store.record("admin", {"success": True}, first)
    assert await store.list("admin") == []


@pytest.mark.asyncio
async def test_expired_entries_are_not_extended_by_new_queries():
    backend = Backend()
    store = VoiceHistoryStore(backend)
    backend.data[store.key("admin")] = [
        {"created_at": time.time() - HISTORY_TTL - 1, "prompt": "expired"}
    ]
    await store.record("admin", {"prompt": "current"})
    assert [row["prompt"] for row in await store.list("admin")] == ["current"]


@pytest.mark.asyncio
async def test_history_clear_reports_unconfirmed_deletion(monkeypatch):
    async def unavailable(key):
        return False

    backend = Backend()
    store = VoiceHistoryStore(backend)
    await store.record("admin", {"prompt": "keep until deletion is confirmed"})
    monkeypatch.setattr(backend, "delete_confirmed", unavailable)

    assert await store.clear("admin") is False
    assert len(await VoiceHistoryStore(backend).list("admin")) == 1


async def test_history_generation_survives_failed_clear_and_only_retires_one_account(
    monkeypatch,
):
    backend = Backend()
    store = VoiceHistoryStore(backend)
    admin, other = (store.generation(name) for name in ("admin", "other"))
    assert store.generation("admin") is admin
    with monkeypatch.context() as override:
        override.setattr(backend, "delete_confirmed", AsyncMock(return_value=False))
        assert not await store.clear("admin")
        await store.record("admin", {"prompt": "keep"}, generation=admin)
    assert await store.clear("admin")
    await store.record("admin", {"prompt": "old"}, generation=admin)
    await store.record("other", {"prompt": "other admin"}, generation=other)
    assert not await store.list("admin")
    assert (await store.list("other"))[0]["prompt"] == "other admin"
    await store.record("admin", {"prompt": "new"}, generation=store.generation("admin"))
    assert [row["prompt"] for row in await store.list("admin")] == ["new"]


async def test_clear_history_during_status_read_does_not_restore_transcript(
    monkeypatch,
):
    from api.admin.routes import voice
    from api.admin.voice import assistant_session
    from api.admin.voice.dispatcher import ExecutionResult

    store = VoiceHistoryStore(Backend())
    started, release = asyncio.Event(), asyncio.Event()

    async def read(operation, language, **kwargs):
        started.set()
        await release.wait()
        return ExecutionResult(
            action=operation,
            success=True,
            message="read completed",
            speech_text="read completed",
        )

    monkeypatch.setattr(voice, "voice_history", store)
    monkeypatch.setattr(voice, "_authorize_voice", AsyncMock())
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: False)
    monkeypatch.setattr(assistant_session, "read_status", read)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    user = SimpleNamespace(username="history-read-clear")
    request = Request({"type": "http", "headers": [], "client": ("192.0.2.9", 1234)})
    payload = voice.AssistantRequest(
        prompt="What is the WAN IP?", conversation_id=uuid4()
    )
    in_flight = asyncio.create_task(voice.plan_assistant_action(payload, request, user))
    try:
        await asyncio.wait_for(started.wait(), timeout=2)
        assert (await voice.clear_voice_history(request, user))["success"]
    finally:
        release.set()
        assert (await asyncio.wait_for(in_flight, timeout=2))["success"]
    assert not await store.list(user.username)
    assert (await voice.plan_assistant_action(payload, request, user))["success"]
    assert len(await store.list(user.username)) == 1


async def test_clear_history_during_plan_preparation_does_not_restore_confirmation(
    monkeypatch,
):
    from api.admin.routes import voice
    from api.admin.voice import assistant_session
    from api.admin.voice.assistant_actions import PreparedStep
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.assistant_models import RoutineCommand

    started, release = asyncio.Event(), asyncio.Event()

    async def prepare(*args, **kwargs):
        started.set()
        await release.wait()
        return [PreparedStep(operation="rename_device", label="Rename device")]

    monkeypatch.setattr(voice, "voice_history", VoiceHistoryStore(Backend()))
    monkeypatch.setattr(voice, "_authorize_voice", AsyncMock())
    monkeypatch.setattr(voice._dispatcher, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=Inventory())
    )
    monkeypatch.setattr(assistant_session, "_prepare_plan_steps", prepare)
    user = SimpleNamespace(username="history-confirm-clear")
    request = Request({"type": "http", "headers": [], "client": ("192.0.2.9", 1234)})
    command = RoutineCommand(
        operation="rename_device", target="device", name="New name"
    )
    identifier = uuid4()
    in_flight = asyncio.create_task(
        assistant_session.plan(
            None, "Rename device", identifier, request, user, "en", direct=command
        )
    )
    try:
        await asyncio.wait_for(started.wait(), timeout=2)
        assert (await voice.clear_voice_history(request, user))["success"]
    finally:
        release.set()
        reply = await asyncio.wait_for(in_flight, timeout=2)
    assert reply["needs_clarification"]
    assert "confirmation_token" not in reply
    assert not any(
        pending.owner[0] == user.username
        for pending in assistant_session._pending.values()
    )
