from __future__ import annotations

import fnmatch
from typing import Any
from unittest.mock import patch

import pytest

from api.infrastructure.notifications.dispatch import PUSH_QUEUE_KEY
from api.infrastructure.notifications.notification_system import (
    NotificationManager,
    WebPushNotificationChannel,
    meets_severity_floor,
)

_SUB_KEY = "push_subscription:admin-uuid:abc123"


class _FakeDB:

    def __init__(self, store: dict[str, Any] | None = None):
        self.store: dict[str, Any] = dict(store or {})
        self.queue: list[Any] = []

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in list(self.store) if fnmatch.fnmatch(k, match)]

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expire=None, **_kw):
        self.store[key] = value
        return True

    async def rpush(self, key, value):
        assert key == PUSH_QUEUE_KEY
        self.queue.append(value)
        return len(self.queue)


def _with_db(db: _FakeDB):
    return (
        patch("api.core.database.db", db),
        patch("api.infrastructure.notifications.notification_system.db", db),
    )


def _admin_subscription() -> dict[str, Any]:
    return {
        "users:admin-uuid": {
            "uuid": "admin-uuid",
            "username": "owner",
            "roles": ["admin"],
            "is_active": True,
        },
        _SUB_KEY: {"user_uuid": "admin-uuid", "endpoint": "https://example/x"},
    }


def test_uppercase_severity_is_not_floored_to_zero():
    assert meets_severity_floor("MEDIUM", "medium") is True
    assert meets_severity_floor("  High  ", "medium") is True
    assert meets_severity_floor("CRITICAL", "high") is True
    assert meets_severity_floor("low", "medium") is False


def test_an_unrecognised_floor_does_not_become_a_firehose():
    assert meets_severity_floor("low", "mediun") is False
    assert meets_severity_floor("medium", "mediun") is True


def test_webpush_channel_accepts_uppercase_severity():
    assert WebPushNotificationChannel().supports_severity("MEDIUM") is True


@pytest.mark.asyncio
async def test_uppercase_severity_reaches_the_push_queue():
    db = _FakeDB(_admin_subscription())
    channel = WebPushNotificationChannel()

    from api.infrastructure.notifications.notification_system import NotificationEvent

    event = NotificationEvent(
        event_id="evt-1",
        event_type="security",
        severity="MEDIUM",  # type: ignore[arg-type]
        title="Threat detected",
        message="something happened",
        source="unit-test",
        details={},
        timestamp="2026-09-13T00:00:00+00:00",
    )

    patches = _with_db(db)
    with patches[0], patches[1]:
        sent = await channel.send_notification(event)

    assert sent is True, "upper-case severity was dropped by the channel floor"
    assert len(db.queue) == 1
    assert db.queue[0]["title"] == "Threat detected"
    assert db.queue[0]["target_keys"] == [_SUB_KEY]


@pytest.mark.asyncio
async def test_manager_lowercases_severity_before_the_channels_see_it():
    seen: list[str] = []

    class _Recorder:
        def is_enabled(self):
            return True

        def supports_severity(self, severity):
            seen.append(severity)
            return True

        async def send_notification(self, event):
            seen.append(event.severity)
            return True

    db = _FakeDB()
    manager = NotificationManager()
    manager.channels = [_Recorder()]  # type: ignore[list-item]

    patches = _with_db(db)
    with patches[0], patches[1]:
        ok = await manager.send_notification(
            event_type="security",
            severity="HIGH",  # type: ignore[arg-type]
            title="t",
            message="m",
            source="unit-test",
        )

    assert ok is True
    assert seen == ["high", "high"], f"severity reached the channel as {seen!r}"


def _user(*, roles=None, is_admin=None, active=True, username="admin"):
    rec: dict[str, Any] = {"username": username, "is_active": active}
    if roles is not None:
        rec["roles"] = roles
    if is_admin is not None:
        rec["is_admin"] = is_admin
    return rec


@pytest.mark.asyncio
async def test_admin_written_by_user_factory_is_found():
    db = _FakeDB({"users:admin": _user(roles=["admin"])})
    manager = NotificationManager()

    patches = _with_db(db)
    with patches[0], patches[1]:
        admins = await manager._get_admin_users()

    assert [a["username"] for a in admins] == ["admin"]


@pytest.mark.asyncio
async def test_legacy_is_admin_flag_is_still_honoured():
    db = _FakeDB({"users:legacy": _user(is_admin=True, username="legacy")})
    manager = NotificationManager()

    patches = _with_db(db)
    with patches[0], patches[1]:
        admins = await manager._get_admin_users()

    assert [a["username"] for a in admins] == ["legacy"]


@pytest.mark.asyncio
async def test_inactive_and_non_admin_records_are_ignored():
    db = _FakeDB(
        {
            "users:inactive": _user(roles=["admin"], active=False, username="inactive"),
            "users:regular": _user(roles=["user"], username="regular"),
        }
    )
    manager = NotificationManager()

    patches = _with_db(db)
    with patches[0], patches[1]:
        admins = await manager._get_admin_users()

    assert admins == []


@pytest.mark.asyncio
async def test_admin_alert_enqueues_one_job_for_two_admins():
    store = _admin_subscription()
    store["users:a"] = _user(roles=["admin"], username="a")
    store["users:b"] = _user(roles=["admin"], username="b")
    db = _FakeDB(store)

    manager = NotificationManager()
    manager.channels = [WebPushNotificationChannel()]

    patches = _with_db(db)
    with patches[0], patches[1]:
        ok = await manager.send_admin_security_alert(
            title="Rate limit abuse",
            message="too many requests from an admin identity",
            data={"ip": "192.0.2.1"},
            severity="high",
        )

    assert ok is True
    assert len(db.queue) == 1, f"expected one job, got {len(db.queue)}"


@pytest.mark.asyncio
async def test_admin_alert_reports_failure_when_there_is_nobody_to_tell():
    db = _FakeDB()
    manager = NotificationManager()

    patches = _with_db(db)
    with patches[0], patches[1]:
        ok = await manager.send_admin_security_alert(
            title="t", message="m", data={}, severity="high"
        )

    assert ok is False
    assert db.queue == []
