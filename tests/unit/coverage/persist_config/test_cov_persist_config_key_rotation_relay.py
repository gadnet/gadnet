from __future__ import annotations

import asyncio
import sys
import types

import pytest

from api.core import database
from api.infrastructure.persistence import encrypted_file_backend as efb_mod
from api.infrastructure.persistence import key_rotation_relay as krr


class FakePubSub:
    def __init__(self, messages, fail_subscribe=False, aclose_fails=False):
        self.messages = list(messages)
        self.fail_subscribe = fail_subscribe
        self.aclose_fails = aclose_fails
        self.subscribed = []
        self.closed = []

    async def subscribe(self, channel):
        if self.fail_subscribe:
            raise ConnectionError("down")
        self.subscribed.append(channel)

    async def get_message(self, ignore_subscribe_messages=True, timeout=None):
        if not self.messages:
            raise asyncio.CancelledError()
        item = self.messages.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    async def aclose(self):
        if self.aclose_fails:
            raise RuntimeError("aclose")
        self.closed.append("aclose")

    async def close(self):
        self.closed.append("close")
        if self.aclose_fails == "both":
            raise RuntimeError("close")


class FakeClient:
    def __init__(self, pubsubs=(), publish_error=None):
        self.pubsubs = list(pubsubs)
        self.published = []
        self.publish_error = publish_error

    def pubsub(self):
        return self.pubsubs.pop(0)

    async def publish(self, channel, payload):
        if self.publish_error:
            raise self.publish_error
        self.published.append((channel, payload))


def _set_client(monkeypatch, client):
    monkeypatch.setattr(krr, "_redis_client", lambda: client)


def test_redis_client_reads_db_backend(monkeypatch):
    sentinel = object()
    fake_db = types.SimpleNamespace(
        redis_backend=types.SimpleNamespace(client=sentinel)
    )
    monkeypatch.setattr(database, "db", fake_db)
    assert krr._redis_client() is sentinel


def test_redis_client_missing_backend(monkeypatch):
    monkeypatch.setattr(database, "db", types.SimpleNamespace())
    assert krr._redis_client() is None


async def test_publish(monkeypatch):
    client = FakeClient()
    _set_client(monkeypatch, client)
    await krr.publish_keys_rotated()
    assert client.published == [(krr.KEYS_ROTATED_CHANNEL, "1")]


async def test_publish_without_client_and_with_error(monkeypatch):
    _set_client(monkeypatch, None)
    await krr.publish_keys_rotated()
    client = FakeClient(publish_error=RuntimeError("redis"))
    _set_client(monkeypatch, client)
    await krr.publish_keys_rotated()
    assert client.published == []


@pytest.fixture
def key_env(tmp_path, monkeypatch):
    reloaded = []
    fake_backend = types.SimpleNamespace(
        reload_encryption_key=lambda k: reloaded.append(k)
    )
    monkeypatch.setattr(efb_mod, "encrypted_file_backend", fake_backend)
    requested = []

    def get_or_create_key(name):
        requested.append(name)
        return "new-master-key"

    km = types.SimpleNamespace(
        key_store_path=tmp_path, get_or_create_key=get_or_create_key
    )
    fake_module = types.ModuleType("api.security.key_manager")
    fake_module.key_manager = km
    monkeypatch.setitem(sys.modules, "api.security.key_manager", fake_module)
    return types.SimpleNamespace(dir=tmp_path, reloaded=reloaded, requested=requested)


async def test_apply_missing_key_file(key_env):
    await krr._apply_keys_rotated()
    assert key_env.reloaded == [] and key_env.requested == []


async def test_apply_reloads_key(key_env):
    (key_env.dir / "encryption_master.key").write_bytes(b"x")
    await krr._apply_keys_rotated()
    assert key_env.requested == ["encryption_master"]
    assert key_env.reloaded == ["new-master-key"]


async def test_subscriber_applies_each_message(monkeypatch):
    msg = {"type": "message", "data": "1"}
    ps = FakePubSub([None, {"type": "subscribe"}, msg, msg])
    _set_client(monkeypatch, FakeClient([ps]))
    applied = []

    async def apply():
        applied.append(1)
        if len(applied) == 1:
            raise RuntimeError("apply failed once")

    monkeypatch.setattr(krr, "_apply_keys_rotated", apply)
    with pytest.raises(asyncio.CancelledError):
        await krr.keys_rotated_subscriber()
    assert applied == [1, 1]
    assert ps.subscribed == [krr.KEYS_ROTATED_CHANNEL]
    assert ps.closed == ["aclose"]


async def test_subscriber_backoff_and_reconnect(monkeypatch):
    sleeps = []

    async def sleep(seconds):
        sleeps.append(seconds)

    monkeypatch.setattr(krr.asyncio, "sleep", sleep)
    bad = FakePubSub([], fail_subscribe=True, aclose_fails=True)
    bad_both = FakePubSub([], fail_subscribe=True, aclose_fails="both")
    good = FakePubSub([])
    client = FakeClient([bad, bad_both, good])
    answers = [None, None, client, client, client]

    monkeypatch.setattr(krr, "_redis_client", lambda: answers.pop(0))
    with pytest.raises(asyncio.CancelledError):
        await krr.keys_rotated_subscriber()
    assert sleeps == [1.0, 2.0, 4.0, 8.0]
    assert bad.closed == ["close"]
    assert bad_both.closed == ["close"]
    assert good.closed == ["aclose"]
