from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock

import pytest

from api.core.db_utils.persist_throttle import PersistThrottle

def test_persist_throttle_gates_by_interval(monkeypatch: pytest.MonkeyPatch):
    from api.core.db_utils import persist_throttle as pt_mod

    now = {"t": 1000.0}
    monkeypatch.setattr(pt_mod, "monotonic", lambda: now["t"])

    t = PersistThrottle()
    assert t.should_persist("k", 300) is True, "first call always persists"
    assert t.should_persist("k", 300) is False, "immediate repeat is throttled"
    now["t"] += 299.0
    assert t.should_persist("k", 300) is False, "still inside the interval"
    now["t"] += 2.0
    assert t.should_persist("k", 300) is True, "interval elapsed"
    assert t.should_persist("other", 300) is True, "independent per key"


def test_persist_throttle_reset_and_zero_interval(monkeypatch: pytest.MonkeyPatch):
    from api.core.db_utils import persist_throttle as pt_mod

    monkeypatch.setattr(pt_mod, "monotonic", lambda: 42.0)
    t = PersistThrottle()
    assert t.should_persist("k", 300) is True
    t.reset("k")
    assert t.should_persist("k", 300) is True, "reset forgets the key"
    assert t.should_persist("k", 0) is True, "interval<=0 disables throttling"
    assert t.should_persist("k", -1) is True


class _FakeFileBackend:
    def __init__(self, store: dict[str, Any] | None = None) -> None:
        self.store: dict[str, Any] = store or {}
        self.set_calls: list[tuple[str, Any]] = []

    async def get(self, key: str) -> Any:
        return self.store.get(key)

    async def set(self, key: str, value: Any, expire: Any = None) -> bool:
        self.set_calls.append((key, value))
        self.store[key] = value
        return True


def _bare_unified_db(file_backend: _FakeFileBackend):
    from api.core.database import UnifiedDatabase, _EphemeralCache

    db = UnifiedDatabase.__new__(UnifiedDatabase)
    db._ephemeral_cache = _EphemeralCache()
    db._sync_validation_throttle = PersistThrottle()
    db.file_backend = file_backend
    db._get_operation_lock = lambda: None  # type: ignore[method-assign]
    db._should_attempt_redis = AsyncMock(return_value=False)  # type: ignore[method-assign]
    return db


@pytest.mark.asyncio
async def test_set_durable_false_skips_file_backend():
    fb = _FakeFileBackend()
    db = _bare_unified_db(fb)
    db._validate_sync_integrity = AsyncMock(return_value=True)  # type: ignore[method-assign]

    ok = await db.set(
        "cert_ip_binding:device:u1", {"ip": "192.0.2.7"}, expire=7200, durable=False
    )
    await asyncio.sleep(0)

    assert ok is True
    assert fb.set_calls == [], "non-durable write must bypass the file backend"
    db._validate_sync_integrity.assert_not_awaited()
    assert db._ephemeral_cache.get("cert_ip_binding:device:u1") == {"ip": "192.0.2.7"}


@pytest.mark.asyncio
async def test_set_durable_spawns_cooldown_gated_validation():
    fb = _FakeFileBackend()
    db = _bare_unified_db(fb)
    db._validate_sync_integrity = AsyncMock(return_value=True)  # type: ignore[method-assign]

    await db.set("device_fp:device:u1", {"hit_count": 1}, expire=7200)
    await db.set("device_fp:device:u1", {"hit_count": 2}, expire=7200)
    await asyncio.sleep(0)

    assert [k for k, _ in fb.set_calls] == [
        "device_fp:device:u1",
        "device_fp:device:u1",
    ], "durable writes still land in the file backend"
    db._validate_sync_integrity.assert_awaited_once_with(
        "device_fp:device:u1", {"hit_count": 1}
    )


@pytest.mark.asyncio
async def test_validate_sync_integrity_fast_path_skips_redis():
    fb = _FakeFileBackend({"k": {"a": 1}})
    db = _bare_unified_db(fb)

    ok = await db._validate_sync_integrity("k", {"a": 1})

    assert ok is True
    db._should_attempt_redis.assert_not_awaited()
    assert fb.set_calls == [], "clean write must not trigger a conflict rewrite"


@pytest.mark.asyncio
async def test_validate_sync_integrity_never_rolls_back_newer_write():
    fb = _FakeFileBackend({"k": {"a": 2}})
    db = _bare_unified_db(fb)
    db._should_attempt_redis = AsyncMock(return_value=True)  # type: ignore[method-assign]
    db.redis_backend = AsyncMock()
    db.redis_backend.get = AsyncMock(return_value={"a": 2})

    ok = await db._validate_sync_integrity("k", {"a": 1})

    assert ok is True
    assert fb.set_calls == [], "no rewrite when Redis and file already agree"


@pytest.mark.asyncio
async def test_validate_sync_integrity_repairs_real_drift():
    fb = _FakeFileBackend({"k": {"a": 1}})
    db = _bare_unified_db(fb)
    db._should_attempt_redis = AsyncMock(return_value=True)  # type: ignore[method-assign]
    db.redis_backend = AsyncMock()
    db.redis_backend.get = AsyncMock(return_value={"a": 9})

    ok = await db._validate_sync_integrity("k")

    assert ok is True
    assert fb.set_calls == [("k", {"a": 9})], "real drift resolves Redis -> File"


class _FakeUnifiedDB:
    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.set_calls: list[dict[str, Any]] = []

    async def get(self, key: str) -> Any:
        return self.store.get(key)

    async def set(
        self,
        key: str,
        value: Any,
        expire: int | None = None,
        *,
        durable: bool = True,
    ) -> bool:
        self.set_calls.append(
            {"key": key, "expire": expire, "durable": durable, "value": value}
        )
        self.store[key] = value
        return True


@pytest.mark.asyncio
async def test_fingerprint_exact_match_update_is_throttled(
    monkeypatch: pytest.MonkeyPatch,
):
    from api.core.db_utils.constants import TTL_DEVICE_BINDING
    from api.devices import fingerprinting as fp_mod
    from api.devices.fingerprinting import (
        DeviceFingerprintManager,
        FingerprintFactors,
        FingerprintVerifyResult,
    )

    fake_db = _FakeUnifiedDB()
    monkeypatch.setattr(fp_mod, "db", fake_db)
    fp_mod._fp_persist_throttle.reset()

    manager = DeviceFingerprintManager()
    factors = FingerprintFactors(
        ua_family="Chrome/Windows", timezone_offset=120, lang_primary="pl"
    )
    await manager.register_fingerprint(device_uuid="uuid-1", factors=factors)
    fake_db.set_calls.clear()
    fp_mod._fp_persist_throttle.reset()

    result1, conf1 = await manager.verify_fingerprint(
        device_uuid="uuid-1", factors=factors
    )
    result2, conf2 = await manager.verify_fingerprint(
        device_uuid="uuid-1", factors=factors
    )

    assert result1 is FingerprintVerifyResult.MATCH and conf1 == 1.0
    assert result2 is FingerprintVerifyResult.MATCH and conf2 == 1.0

    updates = [c for c in fake_db.set_calls if c["key"] == "device_fp:device:uuid-1"]
    assert len(updates) == 2, "Redis copy updates on every exact match"
    assert updates[0]["durable"] is True, "first update flushes the file snapshot"
    assert updates[1]["durable"] is False, "within-interval update is Redis-only"
    assert all(
        u["expire"] == TTL_DEVICE_BINDING for u in updates
    ), "retention TTL must be re-applied on update (plain SET clears TTL)"
    assert updates[1]["value"]["hit_count"] == updates[0]["value"]["hit_count"] + 1
