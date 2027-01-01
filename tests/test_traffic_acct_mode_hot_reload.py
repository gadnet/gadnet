#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import inspect

import pytest

from api.core import config_hot_reload as hot_reload

def _mode() -> str:
    from api.core.config import get_config

    return get_config().monitoring.TRAFFIC_ACCT_MODE


@pytest.fixture
def _restore_mode():
    original = _mode()
    yield
    hot_reload.apply_traffic_acct_mode_live(original)


@pytest.mark.parametrize("mode", ["off", "aggregate", "per-device"])
def test_apply_sets_the_live_mode(_restore_mode, mode):
    hot_reload.apply_traffic_acct_mode_live(mode)
    assert _mode() == mode


def test_apply_keeps_enabled_flag_consistent(_restore_mode):
    from api.core.config import get_config

    hot_reload.apply_traffic_acct_mode_live("off")
    assert get_config().monitoring.TRAFFIC_ACCT_ENABLED is False

    hot_reload.apply_traffic_acct_mode_live("per-device")
    assert get_config().monitoring.TRAFFIC_ACCT_ENABLED is True


def test_garbage_mode_does_not_wedge_the_collector(_restore_mode):
    hot_reload.apply_traffic_acct_mode_live("per-device")
    hot_reload.apply_traffic_acct_mode_live("not-a-mode")
    assert _mode() in {"off", "aggregate", "per-device"}


class _FakePubSub:
    def __init__(self, messages):
        self._messages = messages
        self.subscribed = []
        self.unsubscribed = []

    async def subscribe(self, channel):
        self.subscribed.append(channel)

    async def unsubscribe(self, channel):
        self.unsubscribed.append(channel)

    async def aclose(self):
        pass


class _FakeClient:
    def __init__(self, pubsub):
        self._pubsub = pubsub

    def pubsub(self):
        return self._pubsub


async def _drive_listener(monkeypatch, tmp_path, messages, *, persisted_mode, **kwargs):
    pubsub = _FakePubSub(messages)
    client = _FakeClient(pubsub)

    class _FakeBackend:
        pass

    backend = _FakeBackend()
    backend.client = client

    class _FakeDb:
        pass

    fake_db = _FakeDb()
    fake_db.redis_backend = backend

    from api.core import config
    from api.core import database as db_module

    monkeypatch.setattr(db_module, "db", fake_db, raising=False)
    monkeypatch.setattr(config, "SYSTEM_CONFIG", dict(config.SYSTEM_CONFIG))
    system_conf = tmp_path / "system.conf"
    system_conf.write_text(f"TRAFFIC_ACCT_MODE={_mode()}\n", encoding="utf-8")
    monkeypatch.setattr(config, "_find_system_conf_path", lambda: str(system_conf))

    delivered = asyncio.Event()

    async def _fake_iter(_pubsub, *, on_idle=None):
        system_conf.write_text(
            f"TRAFFIC_ACCT_MODE={persisted_mode}\n", encoding="utf-8"
        )
        for message in messages:
            yield message
        delivered.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(hot_reload, "iter_pubsub_messages", _fake_iter, raising=False)
    from api.core import pubsub_utils

    monkeypatch.setattr(pubsub_utils, "iter_pubsub_messages", _fake_iter)

    task = asyncio.create_task(hot_reload.traffic_acct_mode_pubsub_listener(**kwargs))
    try:
        await asyncio.wait_for(delivered.wait(), timeout=5)
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    return pubsub


@pytest.mark.asyncio
async def test_listener_applies_disk_mode_instead_of_message_value(
    monkeypatch, tmp_path, _restore_mode
):
    hot_reload.apply_traffic_acct_mode_live("aggregate")
    pubsub = await _drive_listener(
        monkeypatch, tmp_path, [{"data": b"off"}], persisted_mode="per-device"
    )

    assert hot_reload.TRAFFIC_ACCT_MODE_PUBSUB_CHANNEL in pubsub.subscribed
    assert _mode() == "per-device", "the published mode never reached this process"


@pytest.mark.asyncio
async def test_listener_kicks_the_poll_only_when_it_owns_the_scheduler(
    monkeypatch, tmp_path, _restore_mode
):
    kicks = []
    monkeypatch.setattr(
        hot_reload, "_kick_traffic_poll_job", lambda: kicks.append(1), raising=False
    )

    await _drive_listener(
        monkeypatch, tmp_path, [{"data": b"off"}], persisted_mode="off"
    )
    assert kicks == [], "the web-side listener must not try to kick the poll"

    await _drive_listener(
        monkeypatch,
        tmp_path,
        [{"data": b"per-device"}],
        persisted_mode="per-device",
        kick_poll_job=True,
    )
    assert kicks == [1], "the scheduler owner reschedules the poll to run now"


def test_worker_subscribes_to_the_mode_channel():
    import api.worker as worker_module

    lifecycle = inspect.getsource(worker_module._run)
    assert "_start_background_consumers(services)" in lifecycle
    src = inspect.getsource(worker_module._start_background_consumers)
    assert "traffic_acct_mode_pubsub_listener" in src, (
        "the worker owns the conntrack collector, so it must subscribe to the "
        "mode channel — otherwise a mode switch is invisible to it until restart"
    )
    assert "kick_poll_job=True" in src, (
        "the worker owns the scheduler, so it is the process that can shorten "
        "the wait to the next poll"
    )


def test_listener_module_does_not_import_the_web_lifespan():
    import ast

    tree = ast.parse(inspect.getsource(hot_reload))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            modules.add(node.module or "")
    assert not any(
        "lifespan" in name for name in modules
    ), f"config_hot_reload must not depend on the web lifespan; imports: {modules}"
