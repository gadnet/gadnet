#!/usr/bin/env python3

import asyncio
import json
import os
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from redis.exceptions import WatchError

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../.."))

from api.auth.webauthn.atomic import AtomicKeyMissing, atomic_update_with_retry
from api.core.exceptions import WebAuthnError


class _FakeAtomicPipe:

    def __init__(self, raw):
        self.raw = raw
        self.read_keys = []
        self.result = [True]
        self.watch_keys: list[str] = []
        self.set_calls: list[tuple[str, object]] = []
        self.multi_called = False
        self.execute_called = False
        self.reset_count = 0

    async def watch(self, key):
        self.watch_keys.append(key)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        await self.reset()

    async def get(self, key):
        assert key in self.watch_keys
        self.read_keys.append(key)
        return self.raw

    def multi(self):
        self.multi_called = True

    def set(self, key, value, **options):
        self.set_calls.append((key, value, options))

    async def execute(self):
        self.execute_called = True
        return self.result

    async def reset(self):
        self.reset_count += 1


def _install_fake_db(monkeypatch, *, get_return):
    raw = json.dumps(get_return).encode() if get_return is not None else None
    pipe = _FakeAtomicPipe(raw)
    fake_db = MagicMock()
    fake_db.redis_backend = SimpleNamespace(
        client=SimpleNamespace(pipeline=MagicMock(return_value=pipe)),
        _decode_batch_value=AsyncMock(return_value=get_return),
    )
    fake_db.get = AsyncMock(
        side_effect=AssertionError("Unified read used in transaction")
    )
    fake_db.file_backend = None
    monkeypatch.setattr("api.auth.webauthn.atomic.db", fake_db)
    return pipe, fake_db


@pytest.mark.asyncio
async def test_callback_receives_dict_from_sensitive_prefix_read(monkeypatch):
    decoded = {
        "id": "cred-abc",
        "sign_count": 7,
        "last_used": "2026-01-01T00:00:00+00:00",
    }
    pipe, database = _install_fake_db(monkeypatch, get_return=decoded)

    seen: dict = {}

    def update_func(current_data):
        seen["type"] = type(current_data).__name__
        seen["value"] = current_data
        new = dict(current_data)
        new["sign_count"] = 8
        return b"encrypted:" + json.dumps(new).encode()

    result = await atomic_update_with_retry("webauthn_credential:cred-abc", update_func)

    assert seen["type"] == "dict"
    assert seen["value"] == decoded
    assert pipe.multi_called
    assert pipe.execute_called
    key = "webauthn_credential:cred-abc"
    assert pipe.set_calls == [(key, result, {"xx": True, "keepttl": True})]
    assert pipe.read_keys == [key]
    database.get.assert_not_awaited()
    database.redis_backend._decode_batch_value.assert_awaited_once_with(key, pipe.raw)
    assert result.startswith(b"encrypted:")
    assert pipe.reset_count == 1


@pytest.mark.asyncio
async def test_application_error_is_not_retried(monkeypatch):
    pipe, _ = _install_fake_db(
        monkeypatch, get_return={"id": "cred-abc", "sign_count": 1}
    )

    def buggy_callback(current_data):
        current_data.encode("utf-8")
        return b"unreachable"

    with pytest.raises(WebAuthnError) as exc_info:
        await atomic_update_with_retry("webauthn_credential:cred-abc", buggy_callback)

    assert exc_info.value.message == "Atomic WebAuthn update failed"
    assert isinstance(exc_info.value.__cause__, AttributeError)
    assert pipe.reset_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("unconfirmed", [[], [False], [None]])
async def test_unconfirmed_redis_write_is_not_mirrored(
    monkeypatch, tmp_path, unconfirmed
):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    pipe, database = _install_fake_db(monkeypatch, get_return=[])
    pipe.result = unconfirmed
    database.file_backend = SimpleNamespace(set=AsyncMock())
    update = MagicMock(return_value=[{"credential": "new"}])
    with pytest.raises(WebAuthnError, match="did not confirm"):
        await atomic_update_with_retry("user_webauthn_creds:test", update)
    update.assert_called_once_with([])
    database.file_backend.set.assert_not_awaited()
    assert pipe.reset_count == 1


@pytest.mark.asyncio
async def test_watch_conflict_rereads_and_mirrors_only_acknowledged_value(
    monkeypatch, tmp_path
):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    first, database = _install_fake_db(monkeypatch, get_return={"counter": 1})
    second = _FakeAtomicPipe(b'{"counter": 7}')
    first.execute = AsyncMock(side_effect=WatchError)
    database.redis_backend.client.pipeline.side_effect = [first, second]
    database.redis_backend._decode_batch_value.side_effect = [
        {"counter": 1},
        {"counter": 7},
    ]
    database.file_backend = SimpleNamespace(set=AsyncMock(return_value=True))
    result = await atomic_update_with_retry(
        "webauthn_recovery:test",
        lambda current: {"counter": current["counter"] + 1},
        retry_delay_base=0,
    )
    assert result == {"counter": 8}
    database.file_backend.set.assert_awaited_once_with("webauthn_recovery:test", result)
    assert first.reset_count == second.reset_count == 1


@pytest.mark.asyncio
async def test_missing_key_does_not_invoke_callback(monkeypatch):
    pipe, database = _install_fake_db(monkeypatch, get_return=None)
    database.get = AsyncMock(return_value={"stale": True})
    called = {"count": 0}

    def update_func(_current_data):
        called["count"] += 1
        return b"unreachable"

    with pytest.raises(AtomicKeyMissing):
        await atomic_update_with_retry("webauthn_credential:missing", update_func)

    database.get.assert_not_awaited()
    database.redis_backend._decode_batch_value.assert_not_awaited()
    assert called["count"] == 0
    assert pipe.set_calls == []


@pytest.mark.parametrize("cancelled", [False, True])
async def test_failed_watched_attempt_returns_connection_to_pool(
    monkeypatch, cancelled
):
    from redis.asyncio.client import Pipeline
    from redis.asyncio.retry import Retry
    from redis.backoff import NoBackoff

    leased = set()
    pipelines = []

    async def acquire():
        connection = SimpleNamespace(
            retry=Retry(NoBackoff(), 0),
            send_command=AsyncMock(),
            read_response=AsyncMock(return_value=b"OK"),
            db=0,
        )
        leased.add(id(connection))
        return connection

    async def release(connection):
        leased.remove(id(connection))

    pool = SimpleNamespace(get_connection=acquire, release=release)

    def pipeline():
        pipe = Pipeline(pool, {}, transaction=True, shard_hint=None)
        pipelines.append(pipe)
        return pipe

    fake_db = SimpleNamespace(
        redis_backend=SimpleNamespace(
            client=SimpleNamespace(pipeline=pipeline),
            _decode_batch_value=AsyncMock(return_value={"id": "credential"}),
        ),
        file_backend=None,
    )
    monkeypatch.setattr("api.auth.webauthn.atomic.db", fake_db)

    async def backoff(delay):
        assert not leased, "retry backoff must not hold a watched connection"

    monkeypatch.setattr(
        "api.auth.webauthn.atomic.asyncio", SimpleNamespace(sleep=backoff)
    )

    def reject(current):
        if cancelled:
            raise asyncio.CancelledError()
        raise WebAuthnError("Credential changed during authentication")

    try:
        with pytest.raises(asyncio.CancelledError if cancelled else WebAuthnError):
            await atomic_update_with_retry(
                "webauthn_credential:test", reject, max_retries=2
            )
        assert leased == set()
    finally:
        for pipe in pipelines:
            await pipe.reset()
