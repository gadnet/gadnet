import pytest

from api.infrastructure.crypto import vapid as vapid_mod
from api.infrastructure.notifications import push_worker as pw


class _Resp:
    def __init__(self, status_code: int, headers: dict | None = None) -> None:
        self.status_code = status_code
        self.ok = 200 <= status_code < 300
        self.headers = headers or {}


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


async def _drive_one_job(fake_db, monkeypatch, *, keypair_obj, dispatch=None) -> None:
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

    fake_db.store["push_subscription:user-1:h1"] = {
        "user_uuid": "user-1",
        "endpoint": "https://push.example.com/send/abc",
        "keys": {"p256dh": "x", "auth": "y"},
    }
    fake_db.blpop = _blpop

    async def _keypair():
        return keypair_obj

    monkeypatch.setattr(pw, "db", fake_db)
    monkeypatch.setattr(pw, "get_or_create_keypair", _keypair)
    if dispatch is not None:
        monkeypatch.setattr(pw, "webpush", dispatch)
    await pw.push_worker()


@pytest.mark.asyncio
async def test_unusable_vapid_key_dead_letters_the_job(monkeypatch) -> None:

    class _Broken:
        private_pem = "not-a-key"
        public_b64url = "broken-key-id"

    fake = _FakeDb()
    pw.reset_vapid_signer()
    await _drive_one_job(fake, monkeypatch, keypair_obj=_Broken())

    assert fake.queue == [], "a permanently unusable key must not be requeued"
    summary = fake.store.get("push_job:job-1")
    assert summary is not None, "the job summary must record the failure"
    assert [r["outcome"] for r in summary["results"]] == ["failed"]
    assert fake.store["push_delivery:user-1:h1"]["outcome"] == "failed"


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["payload-too-large", "unexpected"])
async def test_terminal_errors_reach_the_job_summary(monkeypatch, mode) -> None:
    from pywebpush import WebPushException

    def _dispatch(**kwargs):
        if mode == "payload-too-large":
            raise WebPushException("too large", response=_Resp(413))
        raise RuntimeError("boom")

    fake = _FakeDb()
    pw.reset_vapid_signer()
    await _drive_one_job(
        fake, monkeypatch, keypair_obj=vapid_mod._generate(), dispatch=_dispatch
    )

    summary = fake.store.get("push_job:job-1")
    assert summary is not None, f"{mode} must not leave the job summary empty"
    assert [r["outcome"] for r in summary["results"]] == ["failed"]
