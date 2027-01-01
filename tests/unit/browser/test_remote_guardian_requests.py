import asyncio
import json
from collections import OrderedDict
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
from tests.unit.browser.test_remote_routes import (
    Key,
    _call,
    _paired,
    _remote_token,
    db,
    remote_client,
)

from api.auth import guardian
from api.browser import remote_routes

_PATH = "/browser/remote/unlock-requests"


@pytest.fixture(autouse=True)
def isolate_history_cache(monkeypatch):
    monkeypatch.setattr(guardian, "_history_indexes", OrderedDict())


def test_relay_requires_app_identity_for_guardian_requests(remote_client):
    assert remote_client.get(_PATH).status_code == 401
    assert remote_client.post(_PATH, json={"domain": "example.com"}).status_code == 401
    assert remote_client.post(f"{_PATH}/approve", json={}).status_code == 404


def test_relay_only_sees_own_requests_and_live_grants(remote_client, db, monkeypatch):
    async def scan(*, cursor, match, count):
        assert cursor == 0
        return 0, await db.keys(match)

    monkeypatch.setattr(guardian, "db", db)

    async def confirmed_batches(pattern, count):
        yield await db.keys(pattern)

    monkeypatch.setattr(
        db, "iter_confirmed_key_batches", confirmed_batches, raising=False
    )
    monkeypatch.setattr(db, "mget_confirmed_records", db.mget, raising=False)
    monkeypatch.setattr(db, "scan_primary", scan, raising=False)
    monkeypatch.setattr(db, "mget_primary", db.mget, raising=False)
    notify = AsyncMock()
    monkeypatch.setattr(guardian, "notify_guardians", notify)
    monkeypatch.setattr(
        remote_routes, "_session_limited", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(
        "api.browser.routes.audit_logger.log_security_event", AsyncMock()
    )

    key = Key()
    asyncio.run(_paired(key))
    token, nonce = _remote_token(remote_client, key)
    body = {"domain": "example.com", "username": "mum", "reason": "Homework"}
    created, nonce = _call(remote_client, key, token, nonce, "POST", _PATH, json=body)
    assert created.status_code == 201
    request = created.json()["request"]
    assert request["status"] == "pending"
    assert "source_ip" not in request
    assert db.kv[f"guardian:unlock:{request['request_id']}"]["username"] == "kid"

    duplicate, nonce = _call(remote_client, key, token, nonce, "POST", _PATH, json=body)
    assert not duplicate.json()["created"]
    notify.assert_awaited_once()

    other, _ = asyncio.run(guardian.create_request("mum", "example.net", "", None))
    asyncio.run(guardian._decide_pending(other.request_id, True, "admin", 3))
    asyncio.run(guardian._decide_pending(request["request_id"], True, "admin", 3))
    listed, nonce = _call(remote_client, key, token, nonce, "GET", _PATH)
    assert listed.status_code == 200
    assert [row["request_id"] for row in listed.json()["requests"]] == [
        request["request_id"]
    ]
    grants = listed.json()["grants"]
    assert [item["domain"] for item in grants] == ["example.com"]
    assert 0 < grants[0]["valid_for_seconds"] <= 45

    asyncio.run(db.delete(guardian._grant_key("kid", "example.com")))
    cleared, _ = _call(remote_client, key, token, nonce, "GET", _PATH)
    assert cleared.json()["grants"] == []
    assert cleared.json()["requests"][0]["status"] == "expired"


@pytest.mark.asyncio
async def test_history_backfills_once_and_reads_only_the_requested_batch(
    db, monkeypatch
):
    async def confirmed_batches(pattern, count):
        scans.append(pattern)
        yield await db.keys(pattern)

    scans = []
    monkeypatch.setattr(guardian, "db", db)
    monkeypatch.setattr(
        db, "iter_confirmed_key_batches", confirmed_batches, raising=False
    )
    monkeypatch.setattr(db, "mget_confirmed_records", db.mget, raising=False)
    read = AsyncMock(wraps=db.mget)
    monkeypatch.setattr(db, "mget", read)
    first, _ = await guardian.create_request("kid", "first.example.com", "", None)
    await guardian.create_request("other", "other.example.com", "", None)
    assert [row.request_id async for row in guardian.iter_recent_requests("kid")] == [
        first.request_id
    ]

    latest, _ = await guardian.create_request("kid", "latest.example.com", "", None)
    read.reset_mock()
    assert [row.request_id async for row in guardian.iter_recent_requests("kid")] == [
        latest.request_id,
        first.request_id,
    ]
    assert scans == ["guardian:unlock:*"]
    read.assert_awaited_once_with(
        [f"guardian:unlock:{latest.request_id}", f"guardian:unlock:{first.request_id}"]
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("raise_error", [False, True])
async def test_failed_request_write_drops_the_cached_index(
    db, monkeypatch, raise_error
):
    async def confirmed_batches(pattern, count):
        scans.append(pattern)
        yield await db.keys(pattern)

    scans = []
    monkeypatch.setattr(guardian, "db", db)
    monkeypatch.setattr(
        db, "iter_confirmed_key_batches", confirmed_batches, raising=False
    )
    monkeypatch.setattr(db, "mget_confirmed_records", db.mget, raising=False)
    first, _ = await guardian.create_request("kid", "first.example.com", "", None)
    assert [row.request_id async for row in guardian.iter_recent_requests("kid")] == [
        first.request_id
    ]

    save = db.set

    async def write_without_ack(key, value, **options):
        await save(key, value, **options)
        if raise_error:
            raise OSError("Write acknowledgment was lost")
        return False

    with monkeypatch.context() as patch:
        patch.setattr(db, "set", write_without_ack)
        error, message = (
            (OSError, "Write acknowledgment was lost")
            if raise_error
            else (RuntimeError, "Could not save the unlock request")
        )
        with pytest.raises(error, match=message):
            await guardian.create_request("kid", "latest.example.com", "", None)

    assert [row.domain async for row in guardian.iter_recent_requests("kid")] == [
        "latest.example.com",
        "first.example.com",
    ]
    assert scans == ["guardian:unlock:*"] * 2


def test_relay_guardian_rate_limit_does_not_read_or_write(
    remote_client, db, monkeypatch
):
    key = Key()
    asyncio.run(_paired(key))
    token, nonce = _remote_token(remote_client, key)
    monkeypatch.setattr(remote_routes, "_session_limited", AsyncMock(return_value=True))
    for method in ("GET", "POST"):
        response, nonce = _call(
            remote_client,
            key,
            token,
            nonce,
            method,
            _PATH,
            json={"domain": "example.com"},
        )
        assert response.status_code == 429


@pytest.mark.asyncio
async def test_history_is_bounded_and_grants_are_sampled_after_the_history(monkeypatch):
    seen = []
    now = datetime.now(UTC)

    async def history(username):
        for i in range(500):
            seen.append(i)
            yield guardian.UnlockRequest(
                request_id=str(i),
                username=username,
                domain="example.test",
                created_at=now,
                reason="ą" * 200,
            )

    async def grants(username, *, primary_only):
        assert username == "kid" and primary_only
        assert len(seen) == 128
        return [
            {
                "request_id": "0",
                "domain": "example.test",
                "until": (now + timedelta(minutes=2)).isoformat(),
            }
        ]

    monkeypatch.setattr(
        remote_routes,
        "identity",
        AsyncMock(return_value={"username": "kid", "session_id": "session"}),
    )
    monkeypatch.setattr(
        remote_routes, "_session_limited", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(guardian, "iter_recent_requests", history)
    monkeypatch.setattr(guardian, "grants_for", grants)

    response = await remote_routes.remote_unlock_requests(AsyncMock())
    assert len(response.body) <= 16_384
    data = json.loads(response.body)
    assert 0 < len(data["requests"]) < len(seen)
    assert data["grants"][0]["valid_for_seconds"] == 45
