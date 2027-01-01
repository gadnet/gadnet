import asyncio
import importlib
from copy import deepcopy
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.auth.session.manager import EnhancedSessionManager, SessionInfo, SessionStatus
from api.core.exceptions import AuthenticationError, SessionCreationError
from api.infrastructure.security.crypto_utils import CryptoUtils

module = importlib.import_module("api.auth.session.manager")


class Store:
    def __init__(self, stage=None, failure=None):
        self.data = {}
        self.stage = stage
        self.failure = failure
        self.writes = []
        self.deletes = []

    def fault(self, key):
        return key.startswith(f"{self.stage}:")

    async def set(self, key, value, expire=None):
        self.writes.append(key)
        if self.fault(key):
            if self.failure == "false":
                return False
            if self.failure == "none":
                return None
            if self.failure == "raise":
                raise OSError("write unavailable")
            self.data[key] = deepcopy(value)
            if self.failure == "truthy":
                return 1
            if self.failure == "cancel":
                raise asyncio.CancelledError
        self.data[key] = deepcopy(value)
        return True

    async def get(self, key, default=None):
        value = deepcopy(self.data.get(key, default))
        if self.fault(key) and self.failure == "readback" and value is not None:
            if isinstance(value, dict):
                value["is_mobile"] = int(value["is_mobile"])
            else:
                value = "foreign-session"
        return value

    async def delete(self, key):
        self.deletes.append(key)
        return self.data.pop(key, None) is not None

    async def delete_confirmed(self, key):
        await self.delete(key)
        return key not in self.data

    async def scan_primary(self, *, cursor, match, count):
        assert cursor == 0 and match == "session:*" and count == 100
        return 0, [key for key in self.data if key.startswith("session:")]

    async def mget_primary(self, keys):
        return [await self.get(key) for key in keys]

    async def zadd(self, *args):
        return True

    async def zrem(self, *args):
        return True

    async def get_user_safe(self, user_id):
        return {
            "username": "boss",
            "uuid": "account-uuid",
            "roles": ["user"],
            "is_active": True,
        }


@pytest.fixture
def harness(monkeypatch):
    def build(stage=None, failure=None):
        mgr = EnhancedSessionManager()
        now = datetime.now(UTC)
        info = SessionInfo(
            session_id="session-1",
            user_id="boss",
            device_fingerprint="fp",
            ip_address="192.168.1.50",
            user_agent="test",
            created_at=now.isoformat(),
            last_activity=now.isoformat(),
            expires_at=(now + timedelta(days=1)).isoformat(),
            status=SessionStatus.ACTIVE,
            access_token_hash="old-access",
            refresh_token_hash=CryptoUtils.hash_string("presented", "salt"),
            session_salt="salt",
            extra_claims={"auth_method": "webauthn"},
        )
        mgr.active_sessions[info.session_id] = info
        mgr.user_sessions[info.user_id] = {info.session_id}
        store = Store(stage, failure)
        record = asdict(info)
        record["status"] = info.status.value
        store.data[f"session:{info.session_id}"] = record
        store.data[f"access_token:{info.access_token_hash}"] = info.session_id
        store.data[f"refresh_token:{info.refresh_token_hash}"] = info.session_id
        security = SimpleNamespace(
            create_jwt_token=MagicMock(side_effect=["new-access", "new-refresh"]),
            verify_jwt_token=MagicMock(
                return_value={"type": "refresh", "sid": info.session_id}
            ),
            log_security_event=AsyncMock(),
        )
        monkeypatch.setattr(module, "db", store)
        monkeypatch.setattr(module, "security_manager", security)
        monkeypatch.setattr(
            mgr, "_find_duplicate_session", AsyncMock(return_value=None)
        )
        monkeypatch.setattr(mgr, "_enforce_session_limits", AsyncMock())
        monkeypatch.setattr(mgr, "_log_suspicious_activity", AsyncMock())
        audit = AsyncMock()
        monkeypatch.setattr(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            audit,
        )
        return SimpleNamespace(
            mgr=mgr, info=info, store=store, security=security, audit=audit
        )

    return build


async def issue(h, path):
    if path == "create":
        return await h.mgr.create_session(
            "boss", ["user"], "fp", h.info.ip_address, "test", user_uuid="account-uuid"
        )
    if path == "rotate":
        return await h.mgr.reissue_tokens_for_session(
            h.info, ["user"], None, "account-uuid", None
        )
    return await h.mgr.refresh_tokens("presented", h.info.ip_address, "fp")


@pytest.mark.parametrize("path", ["create", "rotate", "refresh"])
@pytest.mark.parametrize("stage", ["access_token", "refresh_token", "session"])
@pytest.mark.parametrize(
    "failure", ["false", "none", "truthy", "readback", "raise", "cancel"]
)
async def test_unconfirmed_critical_write_cannot_return_tokens_or_advance_memory(
    harness, path, stage, failure
):
    h = harness(stage, failure)
    before = {key: asdict(value) for key, value in h.mgr.active_sessions.items()}
    original = asdict(h.info)
    if failure == "cancel":
        expected = asyncio.CancelledError
    else:
        expected = (AuthenticationError, SessionCreationError, OSError)
    with pytest.raises(expected):
        await issue(h, path)
    assert {
        key: asdict(value) for key, value in h.mgr.active_sessions.items()
    } == before
    assert asdict(h.info) == original
    assert h.mgr.user_sessions == {"boss": {"session-1"}}
    assert not any(key.startswith("refresh_replay:") for key in h.store.data)
    h.audit.assert_not_awaited()


@pytest.mark.parametrize("path", ["create", "rotate", "refresh"])
async def test_confirmed_pair_matches_independent_cached_and_persisted_snapshots(
    harness, path
):
    h = harness()
    result = await issue(h, path)
    access, refresh = result[:2]
    sid = (
        next(key for key in h.mgr.active_sessions if key != "session-1")
        if path == "create"
        else "session-1"
    )
    cached = h.mgr.active_sessions[sid]
    record = asdict(cached)
    record["status"] = cached.status.value
    assert h.store.data[f"session:{sid}"] == record
    assert h.store.data[f"access_token:{cached.access_token_hash}"] == sid
    assert h.store.data[f"refresh_token:{cached.refresh_token_hash}"] == sid
    assert (
        CryptoUtils.hash_string(access, cached.session_salt) == cached.access_token_hash
    )
    assert (
        CryptoUtils.hash_string(refresh, cached.session_salt)
        == cached.refresh_token_hash
    )
    if len(result) == 3:
        returned = result[2]
        assert returned is not cached
        returned.extra_claims = {"auth_method": "changed"}
        assert cached.extra_claims != returned.extra_claims


@pytest.mark.parametrize("failure", ["false", "none", "truthy"])
async def test_revocation_continues_deletion_after_unconfirmed_status_write(
    harness, failure
):
    h = harness("session", failure)
    assert await h.mgr.invalidate_session_immediately(h.info.session_id) is True
    assert (
        h.info.session_id not in h.mgr.active_sessions
        or h.mgr.active_sessions[h.info.session_id].status is SessionStatus.REVOKED
    )
    assert f"session:{h.info.session_id}" in h.store.deletes
    assert f"access_token:{h.info.access_token_hash}" in h.store.deletes
    assert f"refresh_token:{h.info.refresh_token_hash}" in h.store.deletes


async def test_failed_activity_update_preserves_confirmed_cached_activity(harness):
    h = harness("session", "false")
    before = asdict(h.info)
    await h.mgr._update_session_activity(
        h.info.session_id, "192.168.1.99", h.info.access_token_hash
    )
    assert asdict(h.mgr.active_sessions[h.info.session_id]) == before
    assert asdict(h.info) == before


async def test_store_freezes_candidate_before_await_and_does_not_share_published_object(
    harness, monkeypatch
):
    h = harness()
    candidate = deepcopy(h.info)
    original_set = h.store.set

    async def mutate(key, value, expire=None):
        candidate.user_id = "changed"
        candidate.extra_claims["late"] = True
        return await original_set(key, value, expire)

    monkeypatch.setattr(h.store, "set", mutate)
    assert await h.mgr._store_session(candidate) is True
    assert h.mgr.active_sessions[h.info.session_id].user_id == "boss"
    assert "late" not in h.mgr.active_sessions[h.info.session_id].extra_claims


@pytest.mark.parametrize("change", ["revoke", "remove", "replace", "activity"])
async def test_store_does_not_overwrite_cache_changes_during_backend_await(
    harness, monkeypatch, change
):
    h = harness()
    candidate = deepcopy(h.info)
    candidate.access_token_hash = "candidate-access"
    original_set = h.store.set

    async def concurrent(key, value, expire=None):
        if change == "revoke":
            h.mgr.active_sessions[h.info.session_id].status = SessionStatus.REVOKED
        elif change == "remove":
            h.mgr.active_sessions.pop(h.info.session_id)
        elif change == "replace":
            replacement = deepcopy(h.info)
            replacement.user_id = "other-owner"
            h.mgr.active_sessions[h.info.session_id] = replacement
        else:
            h.mgr.active_sessions[h.info.session_id].last_activity = "later-activity"
        return await original_set(key, value, expire)

    monkeypatch.setattr(h.store, "set", concurrent)
    result = await h.mgr._store_session(candidate)
    cached = h.mgr.active_sessions.get(h.info.session_id)
    if change == "revoke":
        assert cached.status is SessionStatus.REVOKED
    elif change == "remove":
        assert cached is None
    elif change == "replace":
        assert cached.user_id == "other-owner"
    else:
        assert cached.last_activity == "later-activity"
    assert result is False


async def test_store_cannot_reassign_existing_session_owner(harness):
    h = harness()
    candidate = deepcopy(h.info)
    candidate.user_id = "other-owner"
    result = await h.mgr._store_session(candidate)
    assert h.mgr.active_sessions[h.info.session_id].user_id == "boss"
    assert h.store.writes == []
    assert result is False


@pytest.mark.parametrize("path", ["rotate", "refresh"])
@pytest.mark.parametrize("point", ["delete", "index"])
@pytest.mark.parametrize("change", ["revoke", "remove", "replace", "activity"])
async def test_rotation_keeps_original_cache_revision_across_all_storage_awaits(
    harness, monkeypatch, path, point, change
):
    h = harness()
    original = h.store.delete if point == "delete" else h.store.set
    changed = False

    async def concurrent(*args, **kwargs):
        nonlocal changed
        if not changed:
            changed = True
            if change == "revoke":
                h.mgr.active_sessions[h.info.session_id].status = SessionStatus.REVOKED
            elif change == "remove":
                h.mgr.active_sessions.pop(h.info.session_id)
            elif change == "replace":
                replacement = deepcopy(h.info)
                replacement.access_token_hash = "peer-access"
                h.mgr.active_sessions[h.info.session_id] = replacement
            else:
                h.mgr.active_sessions[h.info.session_id].ip_address = "192.168.1.99"
        return await original(*args, **kwargs)

    monkeypatch.setattr(h.store, "delete" if point == "delete" else "set", concurrent)
    with pytest.raises((AuthenticationError, SessionCreationError)):
        await issue(h, path)
    cached = h.mgr.active_sessions.get(h.info.session_id)
    if change == "revoke":
        assert cached.status is SessionStatus.REVOKED
    elif change == "remove":
        assert cached is None
    elif change == "replace":
        assert cached.access_token_hash == "peer-access"
    else:
        assert cached.ip_address == "192.168.1.99"
    assert not any(key.startswith("refresh_replay:") for key in h.store.data)


async def test_refresh_rejects_a_session_record_for_a_different_signed_sid(
    harness, monkeypatch
):
    h = harness()
    other = deepcopy(h.info)
    other.session_id = "other-session"
    h.mgr.active_sessions[other.session_id] = other
    monkeypatch.setattr(h.mgr, "_get_session", AsyncMock(return_value=other))
    with pytest.raises(AuthenticationError):
        await h.mgr.refresh_tokens("presented", h.info.ip_address, "fp")
    assert h.store.writes == []
    assert h.store.deletes == []
    h.security.create_jwt_token.assert_not_called()


async def test_cache_lock_is_stable_during_uncontended_acquisition(harness):
    manager = harness().mgr
    held = manager._get_session_lock()
    async with held:
        assert manager._get_session_lock() is held


async def test_reissue_completes_with_cache_mutex_bound_to_current_loop(harness):
    h = harness()
    mutex = h.mgr._get_session_lock()
    async with mutex:
        waiter = asyncio.create_task(mutex.acquire())
        await asyncio.sleep(0)
        assert not waiter.done()
    await waiter
    mutex.release()
    access, refresh, _ = await asyncio.wait_for(issue(h, "rotate"), timeout=2)
    assert (access, refresh) == ("new-access", "new-refresh")


async def test_reissue_waits_for_the_same_session_lock_as_refresh(harness):
    h = harness()
    async with h.mgr._get_refresh_lock(h.info.session_id):
        pending = asyncio.create_task(issue(h, "rotate"))
        await asyncio.sleep(0)
        h.security.create_jwt_token.assert_not_called()
        assert not pending.done()
    await asyncio.wait_for(pending, timeout=2)


async def test_concurrent_logins_share_one_session_for_the_same_client(
    harness, monkeypatch
):
    h = harness()
    h.mgr.active_sessions.clear()
    h.mgr.user_sessions.clear()
    monkeypatch.setattr(
        h.mgr,
        "_find_duplicate_session",
        EnhancedSessionManager._find_duplicate_session.__get__(h.mgr),
    )
    h.security.create_jwt_token.side_effect = [
        "access-a",
        "refresh-a",
        "access-b",
        "refresh-b",
    ]
    entered, release = asyncio.Event(), asyncio.Event()
    original_set = h.store.set

    async def pause_first_write(key, value, expire=None):
        if not entered.is_set():
            entered.set()
            await release.wait()
        return await original_set(key, value, expire)

    monkeypatch.setattr(h.store, "set", pause_first_write)
    first = asyncio.create_task(issue(h, "create"))
    second = None
    try:
        await asyncio.wait_for(entered.wait(), timeout=2)
        second = asyncio.create_task(issue(h, "create"))
        await asyncio.sleep(0)
        assert h.security.create_jwt_token.call_count == 2
    finally:
        release.set()
        if second is None:
            await asyncio.wait_for(first, timeout=2)
        else:
            a, b = await asyncio.wait_for(asyncio.gather(first, second), timeout=2)
    assert a[2].session_id == b[2].session_id
    assert list(h.mgr.active_sessions) == [a[2].session_id]


@pytest.mark.parametrize(
    "withdraw", ["revoke_session", "invalidate_session_immediately"]
)
@pytest.mark.parametrize("rotation", ["rotate", "refresh"])
async def test_revocation_waits_for_rotation_and_removes_successor_indexes(
    harness, monkeypatch, withdraw, rotation
):
    h = harness()
    sid = h.info.session_id
    entered, release = asyncio.Event(), asyncio.Event()
    original_set = h.store.set

    async def pause_session_write(key, value, expire=None):
        if key == f"session:{sid}" and not entered.is_set():
            entered.set()
            await release.wait()
        return await original_set(key, value, expire)

    monkeypatch.setattr(h.store, "set", pause_session_write)
    rotating = asyncio.create_task(issue(h, rotation))
    withdrawing = None
    try:
        await asyncio.wait_for(entered.wait(), timeout=2)
        withdrawing = asyncio.create_task(getattr(h.mgr, withdraw)(sid))
        await asyncio.sleep(0)
        assert h.info.status is SessionStatus.ACTIVE
        assert not withdrawing.done()
    finally:
        release.set()
        await asyncio.wait_for(rotating, timeout=2)
        if withdrawing is not None:
            assert await asyncio.wait_for(withdrawing, timeout=2) is True
    assert f"session:{sid}" not in h.store.data
    assert not any(
        key.startswith(("access_token:", "refresh_token:")) for key in h.store.data
    )
    assert sid not in h.mgr.user_sessions["boss"]


async def test_activity_from_old_access_token_cannot_update_rotated_session(harness):
    h = harness()
    old_hash = h.info.access_token_hash
    async with h.mgr._get_refresh_lock(h.info.session_id):
        updating = asyncio.create_task(
            h.mgr._update_session_activity(h.info.session_id, "192.168.1.99", old_hash)
        )
        await asyncio.sleep(0)
        assert not updating.done()
        h.info.access_token_hash = "successor"
    await asyncio.wait_for(updating, timeout=2)
    assert h.info.ip_address != "192.168.1.99"
    assert not h.store.writes


@pytest.mark.parametrize("method", ["revoke_session", "invalidate_session_immediately"])
@pytest.mark.parametrize("ack", [False, None, 1, OSError("offline")])
async def test_partial_revocation_denies_and_can_resume(
    harness, monkeypatch, method, ack
):
    h = harness()
    sid = h.info.session_id
    session_key = f"session:{sid}"
    original = h.store.delete_confirmed

    async def reject_one(key):
        if key == session_key:
            if isinstance(ack, Exception):
                raise ack
            return ack
        return await original(key)

    monkeypatch.setattr(h.store, "delete_confirmed", reject_one)
    withdraw = getattr(h.mgr, method)
    assert await withdraw(sid) is False
    assert h.mgr.active_sessions[sid].status is SessionStatus.REVOKED
    assert session_key in h.store.data
    assert not any(
        key.startswith(("access_token:", "refresh_token:")) for key in h.store.data
    )
    monkeypatch.setattr(h.store, "delete_confirmed", original)
    assert await withdraw(sid) is True
    assert session_key not in h.store.data


async def test_emergency_invalidation_keeps_unconfirmed_revocation_for_retry(
    harness, monkeypatch
):
    h = harness()
    monkeypatch.setattr(h.store, "delete_confirmed", AsyncMock(return_value=False))
    assert await h.mgr.emergency_invalidate_all() is False
    assert h.mgr.active_sessions[h.info.session_id].status is SessionStatus.REVOKED


async def test_strict_revocation_is_retriable_for_sessions_missing_from_cache(
    harness, monkeypatch
):
    h = harness()
    h.mgr.active_sessions.clear()
    h.mgr.user_sessions.clear()
    session_key = f"session:{h.info.session_id}"
    token_key = f"refresh_token:{h.info.refresh_token_hash}"
    original = h.store.delete_confirmed

    async def reject_refresh(key):
        return False if key == token_key else await original(key)

    monkeypatch.setattr(h.store, "delete_confirmed", reject_refresh)
    with pytest.raises(AuthenticationError, match="withdrawal could not be confirmed"):
        await h.mgr.revoke_all_user_sessions(h.info.user_id, strict=True)
    assert session_key in h.store.data
    assert token_key in h.store.data
    assert f"access_token:{h.info.access_token_hash}" not in h.store.data

    monkeypatch.setattr(h.store, "delete_confirmed", original)
    assert await h.mgr.revoke_all_user_sessions(h.info.user_id, strict=True) == 1
    assert session_key not in h.store.data and token_key not in h.store.data


async def test_strict_revocation_refuses_unreadable_inventory(harness):
    h = harness()
    h.store.data["session:malformed"] = {}
    with pytest.raises(AuthenticationError, match="could not be validated"):
        await h.mgr.revoke_all_user_sessions(h.info.user_id, strict=True)
    assert not h.store.deletes


@pytest.mark.parametrize("method", ["revoke_session", "invalidate_session_immediately"])
async def test_revocation_rejects_record_for_another_session(
    harness, monkeypatch, method
):
    h = harness()
    other = deepcopy(h.info)
    other.session_id = "other-session"
    monkeypatch.setattr(h.mgr, "_get_session", AsyncMock(return_value=other))
    assert await getattr(h.mgr, method)(h.info.session_id) is False
    assert not h.store.deletes
    assert not h.store.writes


async def test_emergency_invalidation_discards_confirmed_cache_entries(harness):
    h = harness()
    assert await h.mgr.emergency_invalidate_all() is True
    assert h.info.session_id not in h.mgr.active_sessions
