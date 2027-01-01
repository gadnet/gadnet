from __future__ import annotations

import asyncio
import json
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from pywebpush import WebPushException

from api.infrastructure.crypto import vapid as vapid_mod
from api.infrastructure.notifications import push_worker as pw

_SUB_A = "push_subscription:admin-uuid:aaa"
_SUB_B = "push_subscription:admin-uuid:bbb"
_ENDPOINT_A = "https://fcm.googleapis.com/fcm/send/AAA"
_ENDPOINT_B = "https://fcm.googleapis.com/fcm/send/BBB"


class _FakeDB:

    def __init__(self, jobs: list[dict]):
        self._jobs = list(jobs)
        self.store: dict[str, Any] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.queue: list[Any] = []
        self.deleted: list[str] = []

    async def blpop(self, key, timeout=0):
        if self._jobs:
            return (key, self._jobs.pop(0))
        raise asyncio.CancelledError

    async def rpush(self, key, *values):
        self.queue.extend(values)
        return len(self.queue)

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expire=None, **_kw):
        self.store[key] = value
        return True

    async def delete(self, key):
        self.deleted.append(key)
        self.store.pop(key, None)
        return True

    async def zadd(self, key, member, score):
        self.zsets.setdefault(key, {})[member] = score
        return 1

    async def zrevrangebyscore(
        self, key, min_score, max_score, offset=0, count=None, withscores=False
    ):
        items = [
            (m, s)
            for m, s in self.zsets.get(key, {}).items()
            if min_score <= s <= max_score
        ]
        items.sort(key=lambda pair: -pair[1])
        if count is not None:
            items = items[offset : offset + count]
        return items if withscores else [m for m, _ in items]

    async def zrem(self, key, member):
        self.zsets.get(key, {}).pop(member, None)
        return 1

    async def zremrangebyscore(self, key, min_score, max_score):
        bucket = self.zsets.get(key, {})
        for member, score in list(bucket.items()):
            if min_score <= score <= max_score:
                bucket.pop(member, None)
        return 0

    def retry_jobs(self) -> list[dict]:
        return [json.loads(m) for m in self.zsets.get(pw._PUSH_RETRY_ZSET, {})]

    def retry_scores(self) -> list[float]:
        return list(self.zsets.get(pw._PUSH_RETRY_ZSET, {}).values())

    def dead_letters(self) -> list[dict]:
        return [json.loads(m) for m in self.zsets.get(pw._PUSH_DEAD_LETTER_ZSET, {})]

    def delivery(self, sub_key: str) -> dict | None:
        return self.store.get(pw._delivery_key(sub_key))


def _subscription(endpoint: str) -> dict[str, Any]:
    return {
        "endpoint": endpoint,
        "keys": {"p256dh": "x", "auth": "y"},
        "user_uuid": "admin-uuid",
    }


def _job(**overrides: Any) -> dict[str, Any]:
    job = {
        "type": "security",
        "target_keys": [_SUB_A, _SUB_B],
        "title": "Threat detected",
        "body": "a device started beaconing",
        "severity": "high",
        "timestamp": "2026-09-13T00:00:00+00:00",
    }
    job.update(overrides)
    return job


def _ok_response():
    class _R:
        status_code = 201
        ok = True
        text = ""
        headers: dict[str, str] = {}

    return _R()


def _webpush_exception(status: int, headers: dict[str, str] | None = None):
    class _Resp:
        status_code = status
        text = ""

        def __init__(self):
            self.headers = headers or {}

    return WebPushException("push failed", response=_Resp())


async def _run_one_pass(db: _FakeDB, dispatcher) -> list[dict]:
    calls: list[dict] = []

    def _fake_webpush(**kwargs):
        calls.append(kwargs)
        return dispatcher(kwargs)

    keypair = vapid_mod._generate()

    with (
        patch.object(pw, "db", db),
        patch("api.core.database.db", db),
        patch.object(pw, "webpush", _fake_webpush),
        patch.object(pw, "get_or_create_keypair", AsyncMock(return_value=keypair)),
    ):
        await pw.push_worker()
    return calls


def _by_endpoint(calls: list[dict]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for call in calls:
        ep = call["subscription_info"]["endpoint"]
        counts[ep] = counts.get(ep, 0) + 1
    return counts


@pytest.mark.parametrize("status", [500, 502, 503, 504, 408])
def test_server_side_statuses_are_transient(status):
    assert pw._is_transient_status(status) is True


@pytest.mark.parametrize("status", [400, 401, 403, 404, 410, 413, 429, None])
def test_client_side_statuses_are_not_retried_here(status):
    assert pw._is_transient_status(status) is False


def test_backoff_grows_and_is_clamped(monkeypatch):
    monkeypatch.setattr(pw, "_retry_policy", lambda: (5, 10, 100))
    assert pw._backoff_seconds(0) == 10
    assert pw._backoff_seconds(1) == 20
    assert pw._backoff_seconds(2) == 40
    assert pw._backoff_seconds(9) == 100


@pytest.mark.asyncio
async def test_transport_error_retries_only_the_failing_target():
    db = _FakeDB([_job()])
    db.store[_SUB_A] = _subscription(_ENDPOINT_A)
    db.store[_SUB_B] = _subscription(_ENDPOINT_B)

    def dispatcher(kwargs):
        if kwargs["subscription_info"]["endpoint"] == _ENDPOINT_A:
            raise ConnectionResetError("connection reset by peer")
        return _ok_response()

    calls = await _run_one_pass(db, dispatcher)

    assert _by_endpoint(calls) == {_ENDPOINT_A: 1, _ENDPOINT_B: 1}

    retries = db.retry_jobs()
    assert len(retries) == 1, "the transient failure was not requeued"
    assert retries[0]["target_keys"] == [
        _SUB_A
    ], "the retry must not carry a target that already accepted the push"
    assert retries[0]["attempt"] == 1
    assert db.delivery(_SUB_B)["outcome"] == "accepted"


@pytest.mark.asyncio
async def test_server_error_retries_the_target():
    db = _FakeDB([_job(target_keys=[_SUB_A])])
    db.store[_SUB_A] = _subscription(_ENDPOINT_A)

    def dispatcher(kwargs):
        raise _webpush_exception(503)

    await _run_one_pass(db, dispatcher)

    retries = db.retry_jobs()
    assert len(retries) == 1
    assert retries[0]["target_keys"] == [_SUB_A]


@pytest.mark.asyncio
async def test_rate_limited_target_does_not_redeliver_to_an_accepted_sibling():
    db = _FakeDB([_job()])
    db.store[_SUB_A] = _subscription(_ENDPOINT_A)
    db.store[_SUB_B] = _subscription(_ENDPOINT_B)

    def dispatcher(kwargs):
        if kwargs["subscription_info"]["endpoint"] == _ENDPOINT_A:
            raise _webpush_exception(429, {"Retry-After": "45"})
        return _ok_response()

    calls = await _run_one_pass(db, dispatcher)

    assert _by_endpoint(calls) == {_ENDPOINT_A: 1, _ENDPOINT_B: 1}
    retries = db.retry_jobs()
    assert len(retries) == 1
    assert retries[0]["target_keys"] == [_SUB_A]

    import time

    due = db.retry_scores()[0]
    assert due - time.time() > 30


@pytest.mark.asyncio
async def test_a_dead_subscription_is_pruned_not_retried():
    db = _FakeDB([_job(target_keys=[_SUB_A])])
    db.store[_SUB_A] = _subscription(_ENDPOINT_A)

    def dispatcher(kwargs):
        raise _webpush_exception(404)

    await _run_one_pass(db, dispatcher)

    assert _SUB_A in db.deleted
    assert db.retry_jobs() == []


@pytest.mark.asyncio
async def test_payload_too_large_is_not_retried():
    db = _FakeDB([_job(target_keys=[_SUB_A])])
    db.store[_SUB_A] = _subscription(_ENDPOINT_A)

    def dispatcher(kwargs):
        raise _webpush_exception(413)

    await _run_one_pass(db, dispatcher)

    assert db.retry_jobs() == []
    assert db.delivery(_SUB_A)["outcome"] == "failed"


@pytest.mark.asyncio
async def test_exhausted_threat_push_dead_letters_and_audits(monkeypatch):
    monkeypatch.setattr(pw, "_retry_policy", lambda: (2, 1, 2))
    db = _FakeDB([_job(target_keys=[_SUB_A], attempt=1, severity="critical")])
    db.store[_SUB_A] = _subscription(_ENDPOINT_A)

    audit = AsyncMock()

    def dispatcher(kwargs):
        raise ConnectionResetError("still down")

    with patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event", audit
    ):
        await _run_one_pass(db, dispatcher)

    assert db.retry_jobs() == [], "must stop retrying past the attempt ceiling"

    letters = db.dead_letters()
    assert len(letters) == 1
    assert letters[0]["target_keys"] == [_SUB_A]
    assert letters[0]["severity"] == "critical"

    audit.assert_awaited()
    assert (
        audit.await_args.kwargs["event_type"] == "push_threat_undelivered"
    ), "a threat nobody was told about must be discoverable in the audit trail"
    assert db.delivery(_SUB_A)["outcome"] == "failed"


@pytest.mark.asyncio
async def test_exhausted_low_severity_push_dead_letters_without_a_threat_event(
    monkeypatch,
):
    monkeypatch.setattr(pw, "_retry_policy", lambda: (2, 1, 2))
    db = _FakeDB([_job(target_keys=[_SUB_A], attempt=1, severity="low")])
    db.store[_SUB_A] = _subscription(_ENDPOINT_A)

    audit = AsyncMock()

    def dispatcher(kwargs):
        raise ConnectionResetError("still down")

    with patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event", audit
    ):
        await _run_one_pass(db, dispatcher)

    assert len(db.dead_letters()) == 1
    events = [c.kwargs.get("event_type") for c in audit.await_args_list]
    assert "push_threat_undelivered" not in events


@pytest.mark.asyncio
async def test_drain_promotes_only_retries_that_are_due():
    import time

    db = _FakeDB([])
    now = time.time()
    overdue = json.dumps({"target_keys": [_SUB_A], "attempt": 1}, sort_keys=True)
    future = json.dumps({"target_keys": [_SUB_B], "attempt": 1}, sort_keys=True)
    db.zsets[pw._PUSH_RETRY_ZSET] = {overdue: now - 5, future: now + 3600}

    with patch.object(pw, "db", db):
        moved = await pw._drain_due_retries()

    assert moved == 1
    assert [j["target_keys"] for j in db.queue] == [[_SUB_A]]
    assert list(db.zsets[pw._PUSH_RETRY_ZSET]) == [future], "future retry was consumed"


@pytest.mark.asyncio
async def test_an_unparseable_retry_entry_is_discarded_not_retried_forever():
    db = _FakeDB([])
    db.zsets[pw._PUSH_RETRY_ZSET] = {"{not json": 0.0}

    with patch.object(pw, "db", db):
        moved = await pw._drain_due_retries()

    assert moved == 0
    assert db.zsets[pw._PUSH_RETRY_ZSET] == {}


@pytest.mark.asyncio
async def test_dispatch_passes_a_request_timeout():
    db = _FakeDB([_job(target_keys=[_SUB_A])])
    db.store[_SUB_A] = _subscription(_ENDPOINT_A)

    calls = await _run_one_pass(db, lambda kwargs: _ok_response())

    assert calls, "no dispatch happened"
    timeout = calls[0].get("timeout")
    assert timeout is not None, "webpush was called with no timeout"
    connect, read = timeout
    assert connect > 0 and read >= connect


def test_request_timeout_is_operator_tunable(monkeypatch):
    from api.core import config as config_mod

    monkeypatch.setattr(config_mod, "_get_system_value", lambda key, default=None: "30")
    connect, read = pw._push_request_timeout()
    assert read == 30.0
    assert connect == 5.0


@pytest.mark.parametrize("raw", ["not-a-number", "", None, "-5"])
def test_unusable_timeout_values_never_raise(monkeypatch, raw):
    from api.core import config as config_mod

    monkeypatch.setattr(config_mod, "_get_system_value", lambda key, default=None: raw)
    connect, read = pw._push_request_timeout()
    assert connect > 0 and read > 0
