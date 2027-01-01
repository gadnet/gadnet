from __future__ import annotations

from typing import Any

import pytest

from api.infrastructure.notifications.dispatch import (
    admin_only,
    admin_or_source_ip,
    collect_subscription_keys,
    enqueue_push,
    notify_admins,
)

ADMIN = {
    "users:admin-uuid": {"uuid": "admin-uuid", "roles": ["admin"], "is_active": True}
}

SECRET_FIELDS = ("endpoint", "p256dh", "auth", "keys")


class _FakeDb:

    def __init__(self, records: dict[str, dict[str, Any]]) -> None:
        self.records = records
        self.queue: list[tuple[str, dict]] = []

    async def scan(self, cursor: int = 0, match: str = "*", count: int = 100):
        prefix = match.rstrip("*")
        keys = [k for k in self.records if k.startswith(prefix)]
        return 0, keys

    async def get(self, key: str):
        return self.records.get(key)

    async def mget(self, keys: list[str]):
        return [self.records.get(k) for k in keys]

    async def rpush(self, queue: str, job: dict) -> None:
        self.queue.append((queue, job))


def _user(uuid: str, roles: list[str], active: bool = True) -> dict[str, dict]:
    return {f"users:{uuid}": {"uuid": uuid, "roles": roles, "is_active": active}}


def _subscription(user_uuid: str, client_ip: str = "192.168.1.50") -> dict[str, Any]:
    return {
        "user_uuid": user_uuid,
        "client_ip": client_ip,
        "endpoint": "https://fcm.googleapis.com/fcm/send/SECRET",
        "p256dh": "SECRET-P256DH",
        "auth": "SECRET-AUTH",
    }


@pytest.mark.asyncio
async def test_job_carries_key_names_never_subscription_secrets() -> None:
    db = _FakeDb({**ADMIN, "push_subscription:admin:1": _subscription("admin-uuid")})

    sent = await notify_admins(
        db,
        notification_type="update_available",
        title="Update available",
        body="GADNET 2.0.1 is ready to install.",
    )

    assert sent == 1
    _queue, job = db.queue[0]
    assert job["target_keys"] == ["push_subscription:admin:1"]

    flat = repr(job)
    for secret in (
        "SECRET-P256DH",
        "SECRET-AUTH",
        "fcm.googleapis.com/fcm/send/SECRET",
    ):
        assert (
            secret not in flat
        ), f"{secret!r} leaked into the plaintext push_queue job"
    for field in SECRET_FIELDS:
        assert field not in job


@pytest.mark.asyncio
async def test_guests_never_receive_admin_notifications() -> None:
    db = _FakeDb(
        {
            **ADMIN,
            "push_subscription:admin:1": _subscription("admin-uuid"),
            "push_subscription:guest:1": _subscription("guest:abc"),
        }
    )

    await notify_admins(db, notification_type="update_available", title="t", body="b")

    _queue, job = db.queue[0]
    assert job["target_keys"] == ["push_subscription:admin:1"]


@pytest.mark.asyncio
async def test_fraud_targeting_includes_only_the_triggering_guest() -> None:
    db = _FakeDb(
        {
            **ADMIN,
            "push_subscription:admin:1": _subscription("admin-uuid", "10.0.0.1"),
            "push_subscription:guest:hit": _subscription("guest:hit", "192.168.1.77"),
            "push_subscription:guest:miss": _subscription("guest:miss", "192.168.1.99"),
        }
    )

    keys = await collect_subscription_keys(
        db, admin_or_source_ip(frozenset({"admin-uuid"}), "192.168.1.77")
    )

    assert set(keys) == {"push_subscription:admin:1", "push_subscription:guest:hit"}


@pytest.mark.asyncio
async def test_no_targets_means_no_queue_entry() -> None:
    db = _FakeDb({})
    assert await notify_admins(db, notification_type="x", title="t", body="b") == 0
    assert db.queue == []


@pytest.mark.asyncio
async def test_extra_fields_cannot_overwrite_the_job_shape() -> None:
    db = _FakeDb({**ADMIN, "push_subscription:admin:1": _subscription("admin-uuid")})

    await enqueue_push(
        db,
        notification_type="update_applied",
        target_keys=["push_subscription:admin:1"],
        title="t",
        body="b",
        type="spoofed",
        target_keys_extra="fine",
        domain="example.test",
    )

    _queue, job = db.queue[0]
    assert job["type"] == "update_applied"
    assert job["target_keys"] == ["push_subscription:admin:1"]
    assert job["domain"] == "example.test"
    assert job["target_keys_extra"] == "fine"


@pytest.mark.asyncio
async def test_one_bad_record_does_not_abort_the_scan() -> None:
    db = _FakeDb(
        {
            **ADMIN,
            "push_subscription:bad": {"user_uuid": None},
            "push_subscription:good": _subscription("admin-uuid"),
        }
    )
    is_admin = await admin_only(db)

    def _explodes(data: dict[str, Any]) -> bool:
        if data.get("user_uuid") is None:
            raise RuntimeError("malformed record")
        return is_admin(data)

    keys = await collect_subscription_keys(db, _explodes)

    assert keys == ["push_subscription:good"]


@pytest.mark.asyncio
async def test_household_members_never_receive_admin_notifications() -> None:
    db = _FakeDb(
        {
            **ADMIN,
            **_user("member-uuid", ["user"]),
            "push_subscription:admin:1": _subscription("admin-uuid"),
            "push_subscription:member:1": _subscription("member-uuid"),
        }
    )

    await notify_admins(
        db, notification_type="guardian_unlock_request", title="t", body="b"
    )

    _queue, job = db.queue[0]
    assert job["target_keys"] == ["push_subscription:admin:1"]


@pytest.mark.asyncio
async def test_demoted_or_disabled_admins_stop_receiving_at_once() -> None:
    db = _FakeDb(
        {
            **_user("demoted-uuid", ["user"]),
            **_user("disabled-uuid", ["admin"], active=False),
            "push_subscription:demoted:1": _subscription("demoted-uuid"),
            "push_subscription:disabled:1": _subscription("disabled-uuid"),
        }
    )

    assert await notify_admins(db, notification_type="x", title="t", body="b") == 0
    assert db.queue == []


@pytest.mark.asyncio
async def test_fraud_alert_reaches_no_member_outside_the_source_address() -> None:
    db = _FakeDb(
        {
            **ADMIN,
            **_user("member-uuid", ["user"]),
            "push_subscription:admin:1": _subscription("admin-uuid", "10.0.0.1"),
            "push_subscription:member:1": _subscription("member-uuid", "192.168.1.60"),
        }
    )

    keys = await collect_subscription_keys(
        db, admin_or_source_ip(frozenset({"admin-uuid"}), "192.168.1.77")
    )

    assert keys == ["push_subscription:admin:1"]
