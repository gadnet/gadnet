import asyncio
import json
import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from redis.exceptions import WatchError

from api.core import database as module
from api.core.database import RedisBackend
from api.infrastructure.security.crypto_utils import CryptoUtils


class WatchedRedis:
    def __init__(self, key, raw, deadline):
        self.clock = 1000.0
        self.values = {key: raw}
        self.deadlines = {} if deadline is None else {key: deadline}
        self.versions = {key: 0}
        self.before_commit = None
        self.writes = []

    def purge(self, key):
        if key in self.deadlines and self.clock >= self.deadlines[key]:
            self.remove(key)

    def remove(self, key):
        self.values.pop(key, None)
        self.deadlines.pop(key, None)
        self.versions[key] = self.versions.get(key, 0) + 1

    async def get(self, key):
        self.purge(key)
        return self.values.get(key)

    async def ttl(self, key):
        if await self.get(key) is None:
            return -2
        return int(self.deadlines[key] - self.clock) if key in self.deadlines else -1

    def apply_set(self, key, value, *, ex=None, xx=False, keepttl=False):
        self.purge(key)
        if xx and key not in self.values:
            return None
        self.values[key] = value.encode() if isinstance(value, str) else value
        if not keepttl:
            if ex is None:
                self.deadlines.pop(key, None)
            else:
                self.deadlines[key] = self.clock + ex
        self.versions[key] = self.versions.get(key, 0) + 1
        self.writes.append((key, value, ex, xx, keepttl))
        return True

    async def commit_hook(self):
        hook, self.before_commit = self.before_commit, None
        if hook is not None:
            hook()

    async def set(self, key, value, **options):
        await self.commit_hook()
        return self.apply_set(key, value, **options)

    def pipeline(self, transaction=True):
        assert transaction is True
        return WatchedPipeline(self)


class WatchedPipeline:
    def __init__(self, client):
        self.client = client
        self.watched = {}
        self.operations = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def watch(self, key):
        self.client.purge(key)
        self.watched[key] = self.client.versions.get(key, 0)

    async def get(self, key):
        return await self.client.get(key)

    def multi(self):
        pass

    def set(self, key, value, **options):
        self.operations.append((key, value, options))

    async def execute(self):
        await self.client.commit_hook()
        for key, version in self.watched.items():
            self.client.purge(key)
            if self.client.versions.get(key, 0) != version:
                raise WatchError("concurrent update")
        return [
            self.client.apply_set(key, value, **options)
            for key, value, options in self.operations
        ]


@pytest.fixture
def harness(monkeypatch):
    pending = []
    monkeypatch.setattr(module, "spawn_bg", lambda coro, **kwargs: pending.append(coro))
    monkeypatch.setattr(
        module,
        "get_config",
        lambda: SimpleNamespace(
            security=SimpleNamespace(ENCRYPT_REDIS_DATA=True), is_production=False
        ),
    )
    monkeypatch.setattr(module, "_crypto_offload_min_bytes", lambda: 10**6)

    def build(mode, key, deadline=1000.5):
        plain = json.dumps({"status": "active", "pin_hash": "old"})
        raw = plain.encode() if mode == "plaintext" else mode.encode()
        client = WatchedRedis(key, raw, deadline)
        backend = object.__new__(RedisBackend)
        backend.client = client
        backend._connect = AsyncMock()

        def decrypt(value, meta_out=None):
            if mode == "double" and value == "inner-envelope":
                return plain
            assert value == raw
            if mode == "double":
                return "inner-envelope"
            meta_out["legacy_kdf" if mode == "kdf" else "legacy_plaintext"] = (
                True if mode == "kdf" else "no_envelope"
            )
            return plain

        monkeypatch.setattr(CryptoUtils, "decrypt_data", staticmethod(decrypt))
        monkeypatch.setattr(
            CryptoUtils,
            "encrypt_data",
            staticmethod(lambda value: "encrypted:" + value),
        )
        return backend, client, raw

    yield build, pending
    for coroutine in pending:
        coroutine.close()


async def drain(pending):
    tasks = list(pending)
    pending.clear()
    await asyncio.gather(*tasks)


@pytest.mark.parametrize("mode", ["kdf", "plaintext", "double"])
@pytest.mark.parametrize(
    "key", ["cert_pin:legacy", "refresh_token:legacy", "webauthn_credential:legacy"]
)
@pytest.mark.parametrize("action", ["replace", "delete"])
async def test_queued_writeback_does_not_overwrite_or_resurrect(
    harness, mode, key, action
):
    build, pending = harness
    backend, client, raw = build(mode, key)
    assert await backend._decrypt_value(key, raw) == {
        "status": "active",
        "pin_hash": "old",
    }
    if action == "replace":
        client.apply_set(key, b"new-revoked-value", ex=20)
    else:
        client.remove(key)
    expected = await client.get(key)
    expected_deadline = client.deadlines.get(key)
    await drain(pending)
    assert await client.get(key) == expected
    assert client.deadlines.get(key) == expected_deadline


@pytest.mark.parametrize("mode", ["kdf", "plaintext", "double"])
@pytest.mark.parametrize(
    "key", ["cert_pin:legacy", "refresh_token:legacy", "webauthn_credential:legacy"]
)
@pytest.mark.parametrize("deadline", [None, 1000.5])
async def test_unchanged_writeback_keeps_exact_absolute_expiry(
    harness, mode, key, deadline
):
    build, pending = harness
    backend, client, raw = build(mode, key, deadline)
    await backend._decrypt_value(key, raw)
    client.clock += 0.1
    await drain(pending)
    assert client.values[key].startswith(b"encrypted:")
    assert client.deadlines.get(key) == deadline
    if deadline is not None:
        client.clock = deadline + 0.1
        assert await client.get(key) is None


@pytest.mark.parametrize("mode", ["kdf", "plaintext", "double"])
@pytest.mark.parametrize("action", ["replace", "delete", "expire"])
async def test_writeback_detects_change_between_watch_and_commit(harness, mode, action):
    build, pending = harness
    key = "cert_pin:legacy"
    backend, client, raw = build(mode, key)
    await backend._decrypt_value(key, raw)

    def mutate():
        if action == "replace":
            client.apply_set(key, b"new-revoked-value", ex=20)
        elif action == "delete":
            client.remove(key)
        else:
            client.clock = 1001.0
            client.purge(key)

    client.before_commit = mutate
    await drain(pending)
    assert await client.get(key) == (
        b"new-revoked-value" if action == "replace" else None
    )


@pytest.mark.parametrize("mode", ["kdf", "plaintext", "double"])
@pytest.mark.parametrize("offload", [False, True])
async def test_migration_encrypts_in_both_execution_paths(
    harness, monkeypatch, mode, offload
):
    build, pending = harness
    key = "cert_pin:legacy"
    backend, client, raw = build(mode, key)
    monkeypatch.setattr(
        module, "_crypto_offload_min_bytes", lambda: 1 if offload else 10**6
    )
    await backend._decrypt_value(key, raw)
    await drain(pending)
    payload = client.values[key].removeprefix(b"encrypted:")
    assert json.loads(payload) == {"status": "active", "pin_hash": "old"}
    assert client.deadlines[key] == 1000.5


@pytest.mark.parametrize("mode", ["kdf", "plaintext", "double"])
async def test_failed_migration_encryption_preserves_observation(
    harness, monkeypatch, mode
):
    build, pending = harness
    key = "cert_pin:legacy"
    backend, client, raw = build(mode, key)
    await backend._decrypt_value(key, raw)

    def fail(value):
        raise OSError("encryption unavailable")

    monkeypatch.setattr(CryptoUtils, "encrypt_data", staticmethod(fail))
    await drain(pending)
    assert client.values[key] == raw
    assert client.deadlines[key] == 1000.5
    assert not client.writes


@pytest.mark.parametrize("ack", [[False], [None], [1], [], [True, True], None])
async def test_ambiguous_exec_result_cannot_confirm_migration(
    harness, monkeypatch, ack
):
    build, pending = harness
    key = "cert_pin:legacy"
    backend, client, raw = build("kdf", key)
    pipe = WatchedPipeline(client)
    pipe.execute = AsyncMock(return_value=ack)
    monkeypatch.setattr(client, "pipeline", lambda transaction=True: pipe)
    assert (
        await backend._rewrite_observed_value(key, {"status": "active"}, raw) is False
    )
    assert pipe.operations[0][2] == {"xx": True, "keepttl": True}


async def test_migration_without_raw_observation_is_read_only(harness):
    build, pending = harness
    backend, client, raw = build("kdf", "cert_pin:legacy")
    assert (
        await backend._rewrite_observed_value(
            "cert_pin:legacy", {"status": "active"}, None
        )
        is False
    )
    assert not client.writes


async def test_multiple_migration_flags_cannot_publish_two_rewrites(
    harness, monkeypatch
):
    build, pending = harness
    key = "cert_pin:legacy"
    backend, client, raw = build("kdf", key)
    original = CryptoUtils.decrypt_data

    def decrypt(value, meta_out=None):
        result = original(value, meta_out=meta_out)
        meta_out["legacy_plaintext"] = "no_envelope"
        return result

    monkeypatch.setattr(CryptoUtils, "decrypt_data", staticmethod(decrypt))
    await backend._decrypt_value(key, raw)
    assert len(pending) == 2
    await drain(pending)
    assert len(client.writes) == 1
    assert client.deadlines[key] == 1000.5


async def test_crypto_does_not_hold_a_watched_redis_connection(harness, monkeypatch):
    build, pending = harness
    key = "cert_pin:legacy"
    backend, client, raw = build("kdf", key)
    entered, release = threading.Event(), threading.Event()
    pipeline = MagicMock(wraps=client.pipeline)
    monkeypatch.setattr(client, "pipeline", pipeline)
    monkeypatch.setattr(module, "_crypto_offload_min_bytes", lambda: 1)
    original = CryptoUtils.encrypt_data

    def encrypt(value):
        entered.set()
        assert release.wait(3), "test failed to release crypto"
        return original(value)

    monkeypatch.setattr(CryptoUtils, "encrypt_data", staticmethod(encrypt))
    task = asyncio.create_task(
        backend._rewrite_observed_value(key, {"status": "active"}, raw)
    )
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        pipeline.assert_not_called()
    finally:
        release.set()
        result = await asyncio.wait_for(task, 3)
    assert result is True
    pipeline.assert_called_once_with(transaction=True)
    assert client.deadlines[key] == 1000.5


@pytest.mark.parametrize("double", [False, True])
async def test_guarded_migration_roundtrips_real_encryption(
    harness, monkeypatch, double
):
    build, pending = harness
    encrypt, decrypt = CryptoUtils.encrypt_data, CryptoUtils.decrypt_data
    key = "cert_pin:real-crypto"
    backend, client, raw = build("plaintext", key)
    monkeypatch.setattr(CryptoUtils, "encrypt_data", staticmethod(encrypt))
    monkeypatch.setattr(CryptoUtils, "decrypt_data", staticmethod(decrypt))
    payload = json.dumps({"status": "active", "pin_hash": "old"})
    raw = encrypt(encrypt(payload)).encode() if double else payload.encode()
    client.values[key] = raw
    assert await backend._decrypt_value(key, raw) == {
        "status": "active",
        "pin_hash": "old",
    }
    await drain(pending)
    assert client.values[key] != raw
    assert client.deadlines[key] == 1000.5
    assert await backend._decrypt_value(key, client.values[key]) == {
        "status": "active",
        "pin_hash": "old",
    }
    assert not pending
