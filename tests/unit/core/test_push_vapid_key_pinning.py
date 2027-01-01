import pytest

from api.infrastructure.crypto import vapid as vapid_mod
from api.infrastructure.notifications import push_worker as pw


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


async def _drive_one_job(fake_db, monkeypatch, *, keypair_obj, subscription, dispatch):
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

    fake_db.store["push_subscription:user-1:h1"] = subscription
    fake_db.blpop = _blpop

    async def _keypair():
        return keypair_obj

    monkeypatch.setattr(pw, "db", fake_db)
    monkeypatch.setattr(pw, "get_or_create_keypair", _keypair)
    monkeypatch.setattr(pw, "webpush", dispatch)
    await pw.push_worker()


def _subscription(**extra) -> dict:
    base = {
        "user_uuid": "user-1",
        "endpoint": "https://push.example.com/send/abc",
        "keys": {"p256dh": "x", "auth": "y"},
    }
    base.update(extra)
    return base


@pytest.mark.asyncio
async def test_subscription_pinned_to_another_key_is_not_sent(monkeypatch) -> None:
    keypair = vapid_mod._generate()
    sent = {"n": 0}

    def _dispatch(**kwargs):
        sent["n"] += 1
        raise AssertionError("webpush() must not be called for a stale pin")

    fake = _FakeDb()
    pw.reset_vapid_signer()
    await _drive_one_job(
        fake,
        monkeypatch,
        keypair_obj=keypair,
        subscription=_subscription(vapid_public_key="a-key-from-a-previous-install"),
        dispatch=_dispatch,
    )

    assert sent["n"] == 0
    summary = fake.store.get("push_job:job-1")
    assert summary is not None, "the job summary must record the skip"
    assert [r["outcome"] for r in summary["results"]] == ["expired"]

    reason = fake.store["push_delivery:user-1:h1"].get("reason", "")
    assert "VAPID" in reason, (
        "the recorded reason must name the cause; 'expired' alone reads like a "
        "dead endpoint and sends the operator looking in the wrong place"
    )


@pytest.mark.asyncio
async def test_matching_pin_is_sent_normally(monkeypatch) -> None:
    keypair = vapid_mod._generate()

    class _Resp:
        status_code = 201
        ok = True
        headers: dict = {}

    sent = {"n": 0}

    def _dispatch(**kwargs):
        sent["n"] += 1
        return _Resp()

    fake = _FakeDb()
    pw.reset_vapid_signer()
    await _drive_one_job(
        fake,
        monkeypatch,
        keypair_obj=keypair,
        subscription=_subscription(vapid_public_key=keypair.public_b64url),
        dispatch=_dispatch,
    )

    assert sent["n"] == 1
    summary = fake.store.get("push_job:job-1")
    assert [r["outcome"] for r in summary["results"]] == ["accepted"]


@pytest.mark.asyncio
async def test_subscription_without_a_pin_is_still_sent(monkeypatch) -> None:
    keypair = vapid_mod._generate()

    class _Resp:
        status_code = 201
        ok = True
        headers: dict = {}

    sent = {"n": 0}

    def _dispatch(**kwargs):
        sent["n"] += 1
        return _Resp()

    fake = _FakeDb()
    pw.reset_vapid_signer()
    await _drive_one_job(
        fake,
        monkeypatch,
        keypair_obj=keypair,
        subscription=_subscription(),
        dispatch=_dispatch,
    )

    assert sent["n"] == 1, "a record with no pinned key must not be skipped"


def test_public_key_route_forbids_caching() -> None:
    from pathlib import Path

    src = Path("router/api/routes/webpush.py").read_text(encoding="utf-8")
    marker = 'response.headers["Cache-Control"]'
    assert marker in src, "the route no longer sets Cache-Control at all"

    line = next(ln for ln in src.splitlines() if marker in ln)
    assert (
        "max-age" not in line
    ), f"the VAPID public key must not be cacheable: {line.strip()}"
    assert "no-store" in line or "no-cache" in line
