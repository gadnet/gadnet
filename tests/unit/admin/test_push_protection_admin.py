from __future__ import annotations

import base64

import pytest
from fastapi import HTTPException

import api.admin.routes.push_protection as pp


class _FakeDb:
    def __init__(self, store: dict | None = None) -> None:
        self.store: dict = store or {}
        self.queue: list = []
        self.deleted: list[str] = []

    async def scan(self, cursor: int = 0, match: str = "", count: int = 100):
        import fnmatch

        keys = [k for k in self.store if fnmatch.fnmatch(k, match)]
        return 0, keys

    async def get(self, key: str):
        return self.store.get(key)

    async def mget(self, keys: list[str]):
        return [self.store.get(key) for key in keys]

    async def delete(self, key: str) -> bool:
        self.deleted.append(key)
        self.store.pop(key, None)
        return True

    async def rpush(self, key: str, value) -> int:
        self.queue.append(value)
        return len(self.queue)


class _FakeAudit:
    def __init__(self) -> None:
        self.events: list[dict] = []

    async def log_security_event(self, **kwargs) -> None:
        self.events.append(kwargs)


class _User:
    username = "admin"


@pytest.fixture
def patched(monkeypatch):
    db = _FakeDb()
    audit = _FakeAudit()
    monkeypatch.setattr(pp, "_get_db", lambda: db)
    monkeypatch.setattr(pp, "audit_logger", audit)
    return db, audit


def test_router_registers_new_endpoints() -> None:
    paths = {
        (r.path, tuple(sorted(r.methods))) for r in pp.push_protection_router.routes
    }
    assert ("/push-protection/test-notification", ("POST",)) in paths
    assert ("/push-protection/subscriptions/{sub_id}", ("DELETE",)) in paths


def test_sub_id_round_trip() -> None:
    key = "push_subscription:user-abc:deadbeef"
    token = pp._encode_sub_id(key)
    assert "=" not in token
    assert pp._decode_sub_id(token) == key


def test_decode_sub_id_rejects_foreign_key() -> None:
    foreign = base64.urlsafe_b64encode(b"some_other_key:value").decode().rstrip("=")
    with pytest.raises(HTTPException) as exc:
        pp._decode_sub_id(foreign)
    assert exc.value.status_code == 400


def test_decode_sub_id_rejects_garbage() -> None:
    with pytest.raises(HTTPException) as exc:
        pp._decode_sub_id("!!!not base64!!!")
    assert exc.value.status_code == 400


@pytest.mark.asyncio
async def test_test_notification_targets_admins_only(patched) -> None:
    db, audit = patched
    db.store.update(
        {
            "users:user-1": {"uuid": "user-1", "roles": ["admin"], "is_active": True},
            "push_subscription:user-1:h1": {
                "user_uuid": "user-1",
                "endpoint": "https://push/e1",
                "keys": {"p256dh": "x", "auth": "y"},
            },
            "push_subscription:guest:abc:h2": {
                "user_uuid": "guest:abc",
                "endpoint": "https://push/e2",
                "keys": {"p256dh": "x", "auth": "y"},
            },
        }
    )

    result = await pp.send_test_notification(current_user=_User(), _csrf=True)

    assert result.enqueued == 1
    assert result.job_id
    assert len(db.queue) == 1
    job = db.queue[0]
    assert job["type"] == "test_notification"
    assert job["job_id"] == result.job_id
    assert job["target_keys"] == ["push_subscription:user-1:h1"]
    assert audit.events[-1]["event_type"] == "admin_push_test_notification_sent"


@pytest.mark.asyncio
async def test_test_notification_no_subs_does_not_enqueue(patched) -> None:
    db, audit = patched
    result = await pp.send_test_notification(current_user=_User(), _csrf=True)
    assert result.enqueued == 0
    assert result.job_id == ""
    assert db.queue == []


@pytest.mark.asyncio
async def test_only_a_guest_subscription_is_not_reported_as_sent(patched) -> None:
    db, audit = patched
    db.store["push_subscription:guest:87593b87:h1"] = {
        "user_uuid": "guest:87593b87",
        "endpoint": "https://push/e1",
        "keys": {"p256dh": "x", "auth": "y"},
    }

    result = await pp.send_test_notification(current_user=_User(), _csrf=True)

    assert result.enqueued == 0
    assert result.reason == "no_admin_subscriptions"
    assert result.guest_subscriptions == 1
    assert "your account" in result.message
    assert db.queue == []
    events = [e["event_type"] for e in audit.events]
    assert "admin_push_test_notification_sent" not in events
    assert events == ["admin_push_test_notification_no_targets"]


def test_push_page_offers_a_same_origin_opt_in_for_the_admin() -> None:
    from pathlib import Path

    from jinja2 import Environment, FileSystemLoader

    templates = Path(pp.__file__).resolve().parents[2] / "templates"
    env = Environment(loader=FileSystemLoader(str(templates)), autoescape=True)
    env.globals.update(_=lambda s, **kw: s, gettext=lambda s, **kw: s)
    source = env.loader.get_source(env, "push_protection.html")[0]
    start = source.index("{# The admin's own browser")
    end = source.index('<dt id="link-optin-label">')
    html = env.from_string(source[start:end]).render(
        webpush_page_path="/notifications",
        webpush_page_url="https://onboarding.gadnet.lan:8445/notifications",
    )
    assert 'id="btn-enable-admin-push" href="/notifications"' in html
    assert "8445" not in html


@pytest.mark.asyncio
async def test_delete_subscription_removes_key(patched) -> None:
    db, audit = patched
    key = "push_subscription:user-1:hhh"
    db.store[key] = {"user_uuid": "user-1"}
    token = pp._encode_sub_id(key)

    result = await pp.delete_subscription(
        sub_id=token, current_user=_User(), _csrf=True
    )

    assert result.success is True
    assert key in db.deleted
    assert key not in db.store
    assert audit.events[-1]["event_type"] == "admin_push_subscription_revoked"


@pytest.mark.asyncio
async def test_get_subscriptions_exposes_decodable_sub_id(patched) -> None:
    db, _ = patched
    key = "push_subscription:user-1:hhh"
    db.store[key] = {"user_uuid": "user-1", "client_ip": "10.0.0.5"}

    subs = await pp.get_subscriptions(current_user=_User())

    assert len(subs) == 1
    assert pp._decode_sub_id(subs[0]["sub_id"]) == key
    assert subs[0]["endpoint_hash"].endswith("...")
