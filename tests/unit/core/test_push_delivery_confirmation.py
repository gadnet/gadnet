from __future__ import annotations

import pytest
from pywebpush import WebPushException

import api.infrastructure.notifications.push_worker as pw


class _FakeDb:
    def __init__(self) -> None:
        self.store: dict = {}
        self.deleted: list[str] = []
        self.queue: list = []

    async def get(self, key: str):
        return self.store.get(key)

    async def set(self, key: str, value, expire: int | None = None) -> bool:
        self.store[key] = value
        return True

    async def delete(self, key: str) -> bool:
        self.deleted.append(key)
        self.store.pop(key, None)
        return True

    async def rpush(self, key: str, value) -> int:
        self.queue.append(value)
        return len(self.queue)


class _Resp:
    def __init__(self, status_code: int, headers: dict | None = None) -> None:
        self.status_code = status_code
        self.ok = 200 <= status_code < 300
        self.headers = headers or {}


@pytest.fixture
def db(monkeypatch) -> _FakeDb:
    fake = _FakeDb()
    monkeypatch.setattr(pw, "db", fake)
    import api.core.database as core_db

    monkeypatch.setattr(core_db, "db", fake)
    return fake


def test_delivery_key_mirrors_subscription_key() -> None:
    sub = "push_subscription:user-1:deadbeef"
    assert pw._delivery_key(sub) == "push_delivery:user-1:deadbeef"


async def _drive_one_job(db, monkeypatch, *, dispatch) -> None:
    import asyncio

    calls = {"n": 0}

    async def _blpop(key, timeout=5):
        calls["n"] += 1
        if calls["n"] > 1:
            raise asyncio.CancelledError
        return (
            key,
            {
                "type": "test_notification",
                "job_id": "job-1",
                "target_keys": ["push_subscription:user-1:h1"],
                "title": "t",
                "body": "b",
            },
        )

    db.store["push_subscription:user-1:h1"] = {
        "user_uuid": "user-1",
        "endpoint": "https://wns2-par02p.notify.windows.com/w/?token=abc",
        "keys": {"p256dh": "x", "auth": "y"},
    }
    db.blpop = _blpop

    from api.infrastructure.crypto import vapid as _vapid_mod

    real_keypair = _vapid_mod._generate()

    async def _keypair():
        return real_keypair

    monkeypatch.setattr(pw, "get_or_create_keypair", _keypair)
    monkeypatch.setattr(pw, "webpush", dispatch)
    await pw.push_worker()


@pytest.mark.parametrize("status", [404, 410])
@pytest.mark.asyncio
async def test_dead_endpoint_status_prunes_the_subscription(
    db, monkeypatch, status
) -> None:

    def _dispatch(**kwargs):
        raise WebPushException("gone", response=_Resp(status))

    await _drive_one_job(db, monkeypatch, dispatch=_dispatch)

    assert "push_subscription:user-1:h1" in db.deleted
    summary = db.store.get("push_job:job-1", {})
    assert summary["results"][-1]["outcome"] == "expired"


@pytest.mark.asyncio
async def test_successful_dispatch_is_only_accepted_not_displayed(
    db, monkeypatch
) -> None:

    def _dispatch(**kwargs):
        return _Resp(201)

    await _drive_one_job(db, monkeypatch, dispatch=_dispatch)

    assert db.deleted == []
    assert db.store["push_delivery:user-1:h1"]["outcome"] == "accepted"
    assert db.store["push_job:job-1"]["results"][-1]["outcome"] == "accepted"


@pytest.mark.asyncio
async def test_payload_carries_a_single_use_receipt(db, monkeypatch) -> None:
    seen = {}

    def _dispatch(**kwargs):
        seen["data"] = kwargs.get("data")
        return _Resp(201)

    await _drive_one_job(db, monkeypatch, dispatch=_dispatch)

    import json as _json

    payload = _json.loads(seen["data"])
    receipt_id = payload["receipt_id"]
    assert receipt_id
    stored = db.store[f"push_receipt:{receipt_id}"]
    assert stored["sub_key"] == "push_subscription:user-1:h1"
    assert stored["job_id"] == "job-1"


def test_rate_limit_and_payload_statuses_are_not_terminal() -> None:
    assert pw._RATE_LIMITED not in pw._DEAD_SUBSCRIPTION_STATUSES
    assert pw._PAYLOAD_TOO_LARGE not in pw._DEAD_SUBSCRIPTION_STATUSES


@pytest.mark.asyncio
async def test_record_delivery_writes_a_readable_sidecar(db) -> None:
    sub = "push_subscription:user-1:h1"
    await pw._record_delivery(sub, status=201, outcome="accepted")

    record = db.store["push_delivery:user-1:h1"]
    assert record["outcome"] == "accepted"
    assert record["status"] == 201
    assert record["at"]


@pytest.mark.asyncio
async def test_record_delivery_never_raises(monkeypatch) -> None:

    class _Exploding(_FakeDb):
        async def set(self, key, value, expire=None):
            raise RuntimeError("redis down")

    monkeypatch.setattr(pw, "db", _Exploding())
    await pw._record_delivery("push_subscription:u:h", status=201, outcome="accepted")


@pytest.mark.asyncio
async def test_update_job_accumulates_per_target_results(db) -> None:
    await pw._update_job("job-1", {"sub_key": "a", "outcome": "accepted"})
    await pw._update_job("job-1", {"sub_key": "b", "outcome": "failed"})

    summary = db.store["push_job:job-1"]
    assert [e["sub_key"] for e in summary["results"]] == ["a", "b"]
    assert summary["updated_at"]


@pytest.mark.asyncio
async def test_update_job_is_a_noop_without_a_job_id(db) -> None:
    await pw._update_job("", {"sub_key": "a", "outcome": "accepted"})
    assert db.store == {}


def test_retry_after_is_clamped() -> None:
    assert pw._MAX_RETRY_AFTER_SECONDS <= 600
    assert pw._DEFAULT_RETRY_AFTER_SECONDS > 0


@pytest.mark.asyncio
async def test_receipt_endpoint_marks_the_subscription_displayed(db) -> None:
    from api.routes import webpush as wp

    db.store["push_receipt:rcpt-abcdef01"] = {
        "sub_key": "push_subscription:user-1:h1",
        "job_id": "job-1",
        "sent_at": "2026-08-30T06:00:00+00:00",
    }

    class _Req:
        headers: dict = {}
        client = None

    payload = wp.PushReceiptRequest(receipt_id="rcpt-abcdef01", outcome="displayed")
    result = await wp.report_delivery_receipt(payload=payload, request=_Req())

    assert result.success is True
    assert db.store["push_delivery:user-1:h1"]["outcome"] == "displayed"
    assert "push_receipt:rcpt-abcdef01" in db.deleted


@pytest.mark.asyncio
async def test_receipt_endpoint_is_not_an_oracle(db) -> None:
    from api.routes import webpush as wp

    class _Req:
        headers: dict = {}
        client = None

    payload = wp.PushReceiptRequest(receipt_id="no-such-receipt", outcome="displayed")
    result = await wp.report_delivery_receipt(payload=payload, request=_Req())
    assert result.success is True


def test_receipt_rejects_unknown_outcomes() -> None:
    from pydantic import ValidationError

    from api.routes import webpush as wp

    with pytest.raises(ValidationError):
        wp.PushReceiptRequest(receipt_id="rcpt-abcdef01", outcome="pwned")


def test_receipt_path_is_reachable_by_a_service_worker() -> None:
    from api.auth.middleware import AuthenticationMiddleware
    from api.infrastructure.middleware.csrf import exempt as csrf_exempt
    from api.infrastructure.middleware.csrf.middleware import CSRFProtectionMiddleware

    path = "/api/v1/push/receipt"

    assert AuthenticationMiddleware()._is_exempt_path(path)
    assert path in csrf_exempt.EXCLUDED_EXACT_PATHS
    assert csrf_exempt.is_csrf_exempt(path, "POST")

    mw = CSRFProtectionMiddleware(app=None)
    assert path in mw.excluded_exact_paths


def test_receipt_exemption_is_exact_not_a_prefix() -> None:
    from api.infrastructure.middleware.csrf import exempt as csrf_exempt

    assert not csrf_exempt.is_csrf_exempt("/api/v1/push/subscribe", "POST")
    assert not csrf_exempt.is_csrf_exempt("/api/v1/push/receipt/extra", "POST")
