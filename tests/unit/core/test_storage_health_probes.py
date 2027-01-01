import asyncio
import contextvars
import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from api.core.config import SYSTEM_CONFIG
from api.core.database import UnifiedDatabase
from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend


@pytest.fixture
def database():
    instance = UnifiedDatabase.__new__(UnifiedDatabase)
    instance._get_operation_lock = Mock()
    instance._should_attempt_redis = AsyncMock(return_value=False)
    instance._record_redis_success = AsyncMock()
    instance._record_redis_failure = AsyncMock()
    instance.redis_backend = SimpleNamespace(
        _connect=AsyncMock(), client=SimpleNamespace(ping=AsyncMock(return_value=True))
    )
    instance.file_backend = None
    return instance


async def test_existing_directory_without_backend_does_not_pass(database, tmp_path):
    assert tmp_path.is_dir()
    assert await database.ping() is False


@pytest.mark.parametrize("healthy", [True, False])
async def test_fallback_result_comes_from_backend_probe(database, healthy):
    database.file_backend = SimpleNamespace(ping=AsyncMock(return_value=healthy))
    assert await database.ping() is healthy
    database.file_backend.ping.assert_awaited_once_with()


async def test_primary_only_never_accepts_healthy_fallback(database):
    database.file_backend = SimpleNamespace(ping=AsyncMock(return_value=True))
    assert await database.ping(primary_only=True) is False
    database.file_backend.ping.assert_not_awaited()


async def test_primary_failure_still_allows_fallback(database):
    database._should_attempt_redis.return_value = True
    database.redis_backend.client.ping.side_effect = ConnectionError("offline")
    database.file_backend = SimpleNamespace(ping=AsyncMock(return_value=True))
    assert await database.ping(primary_only=True) is False
    assert await database.ping() is True
    assert database._record_redis_failure.await_count == 2


async def test_live_primary_does_not_probe_fallback(database):
    database._should_attempt_redis.return_value = True
    database.file_backend = SimpleNamespace(ping=AsyncMock(return_value=False))
    assert await database.ping(primary_only=True) is True
    database.redis_backend.client.ping.assert_awaited_once_with()
    database.file_backend.ping.assert_not_awaited()


@pytest.fixture
def backend(tmp_path):
    return EncryptedFileBackend(data_dir=tmp_path)


async def test_file_probe_round_trips_ciphertext_without_leaving_keys(backend):
    assert await backend.ping() is True
    assert await backend.keys("*") == []
    assert list(backend.spool_dir.iterdir()) == []


@pytest.mark.parametrize(
    "broken", ["missing_spool", "key_mismatch", "bad_cipher", "write_denied"]
)
async def test_file_probe_rejects_unusable_storage(backend, monkeypatch, broken):
    if broken == "missing_spool":
        backend.spool_dir.rmdir()
    elif broken == "key_mismatch":
        backend._key_mismatch_detected = True
    elif broken == "bad_cipher":
        monkeypatch.setattr(backend, "unseal", Mock(side_effect=ValueError("bad tag")))
    else:
        monkeypatch.setattr(
            "api.infrastructure.persistence.encrypted_file_backend.tempfile.TemporaryFile",
            Mock(side_effect=PermissionError("read only")),
        )
    assert await backend.ping() is False
    assert await backend.keys("*") == []


async def test_file_probe_caches_and_rechecks_after_expiry(backend, monkeypatch):
    probe = Mock(wraps=backend._probe_storage)
    monkeypatch.setattr(backend, "_probe_storage", probe)
    assert await backend.ping() is True
    assert await backend.ping() is True
    assert probe.call_count == 1
    backend.spool_dir.rmdir()
    backend._health_probe_at -= 10
    assert await backend.ping() is False
    assert probe.call_count == 2


async def test_known_key_mismatch_overrides_cached_success(backend):
    assert await backend.ping() is True
    backend._key_mismatch_detected = True
    assert await backend.ping() is False


async def test_file_probe_does_not_block_event_loop(backend, monkeypatch):
    entered, release = threading.Event(), threading.Event()

    def probe():
        entered.set()
        return release.wait(2)

    monkeypatch.setattr(backend, "_probe_storage", probe)
    task = asyncio.create_task(backend.ping())
    try:
        assert await asyncio.to_thread(entered.wait, 1)
        await asyncio.sleep(0)
        assert not task.done()
    finally:
        release.set()
        await task


async def test_concurrent_health_requests_share_one_storage_probe(backend, monkeypatch):
    entered, release = threading.Event(), threading.Event()
    calls = []

    def probe():
        calls.append(1)
        entered.set()
        return release.wait(2)

    monkeypatch.setattr(backend, "_probe_storage", probe)
    requests = [asyncio.create_task(backend.ping()) for _ in range(8)]
    try:
        assert await asyncio.to_thread(entered.wait, 1)
    finally:
        release.set()
        results = await asyncio.gather(*requests)
    assert results == [True] * 8
    assert len(calls) == 1


async def test_cancelled_caller_does_not_cancel_shared_probe(backend, monkeypatch):
    entered, release = threading.Event(), threading.Event()
    calls = []

    def probe():
        calls.append(1)
        entered.set()
        return release.wait(2)

    monkeypatch.setattr(backend, "_probe_storage", probe)
    caller = asyncio.create_task(backend.ping())
    survivor = None
    try:
        assert await asyncio.to_thread(entered.wait, 1)
        survivor = asyncio.create_task(backend.ping())
        await asyncio.sleep(0)
        caller.cancel()
        with pytest.raises(asyncio.CancelledError):
            await caller
    finally:
        release.set()
        await asyncio.gather(caller, return_exceptions=True)
        if survivor is not None:
            assert await survivor is True
    assert await backend.ping() is True
    assert len(calls) == 1


async def test_timeouts_do_not_queue_more_storage_probes(backend, monkeypatch):
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()
    calls = []

    def probe():
        calls.append(1)
        entered.set()
        try:
            return release.wait(2)
        finally:
            finished.set()

    monkeypatch.setattr(backend, "_probe_storage", probe)
    monkeypatch.setitem(SYSTEM_CONFIG, "FILE_HEALTH_CACHE_SECONDS", "0")
    monkeypatch.setitem(SYSTEM_CONFIG, "DATABASE_HEALTH_TIMEOUT_SECONDS", "0.02")
    first = asyncio.create_task(backend.ping())
    try:
        assert await asyncio.to_thread(entered.wait, 1)
        assert await first is False
        assert await backend.ping() is False
        assert await backend.ping() is False
        assert len(calls) == 1
    finally:
        release.set()
        await asyncio.gather(first, return_exceptions=True)
        assert await asyncio.to_thread(finished.wait, 1)


async def test_key_mismatch_during_probe_cannot_report_ready(backend, monkeypatch):
    entered, release = threading.Event(), threading.Event()

    def probe():
        entered.set()
        return release.wait(2)

    monkeypatch.setattr(backend, "_probe_storage", probe)
    caller = asyncio.create_task(backend.ping())
    try:
        assert await asyncio.to_thread(entered.wait, 1)
        backend._key_mismatch_detected = True
    finally:
        release.set()
        result = await caller
    assert result is False


async def test_storage_probe_preserves_caller_context(backend, monkeypatch):
    context = contextvars.ContextVar("health_probe_context", default=None)
    monkeypatch.setattr(backend, "_probe_storage", lambda: context.get() == "request")
    token = context.set("request")
    try:
        assert await backend.ping() is True
    finally:
        context.reset(token)


async def test_failed_probe_can_recover_after_cache_expiry(backend, monkeypatch):
    probe = Mock(side_effect=[False, True])
    monkeypatch.setattr(backend, "_probe_storage", probe)
    assert await backend.ping() is False
    assert await backend.ping() is False
    assert probe.call_count == 1
    backend._health_probe_at -= 10
    assert await backend.ping() is True
    assert probe.call_count == 2
