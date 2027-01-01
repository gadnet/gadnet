from __future__ import annotations

import pytest

from api.auth.models import User
from api.auth.user_context import endpoints


class _FakeDb:
    def __init__(self) -> None:
        self.data: dict[str, dict] = {}
        self.sets: dict[str, set] = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, *args, **kwargs):
        self.data[key] = value
        return True

    async def delete(self, key):
        self.data.pop(key, None)
        return 1

    async def sadd(self, key, *values):
        self.sets.setdefault(key, set()).update(values)
        return len(values)

    async def srem(self, key, *values):
        self.sets.setdefault(key, set()).difference_update(values)
        return len(values)


@pytest.fixture
def admin() -> User:
    return User(
        username="admin",
        full_name="Admin",
        email="admin@example.invalid",
        hashed_password="x",
        roles=["admin"],
    )


@pytest.fixture
def env(monkeypatch):
    fake = _FakeDb()
    events: list[dict] = []

    async def _scan(_match):
        return list(fake.data.items())

    async def _log(**kwargs):
        events.append(kwargs)
        return "id"

    from api.infrastructure.logging import audit_logger as audit_module

    monkeypatch.setattr(endpoints, "db", fake)
    monkeypatch.setattr(endpoints, "_scan_session_policies", _scan)
    monkeypatch.setattr(audit_module.audit_logger, "log_security_event", _log)
    return fake, events


def _request(**overrides):
    fields = {
        "username": "zosia",
        "device_name": "tablet",
        "session_mode": "per_device",
        "timeout_minutes": 60,
    }
    fields.update(overrides)
    return endpoints.CreatePolicyRequest(**fields)


@pytest.mark.asyncio
async def test_create_succeeds_for_a_user_object_and_is_audited(env, admin) -> None:
    fake, events = env
    result = await endpoints.create_session_policy(_request(), current_user=admin)
    assert result["success"] is True
    assert result["policy"]["created_by"] == "admin"
    assert events[-1]["event_type"] == "session_policy_created"
    assert events[-1]["details"]["target_user"] == "zosia"
    assert events[-1]["username"] == "admin"


@pytest.mark.asyncio
async def test_update_and_delete_are_audited(env, admin) -> None:
    fake, events = env
    created = await endpoints.create_session_policy(_request(), current_user=admin)
    policy_id = created["policy_id"]

    await endpoints.update_session_policy(
        policy_id, _request(timeout_minutes=30), current_user=admin
    )
    assert events[-1]["event_type"] == "session_policy_updated"
    assert events[-1]["details"]["timeout_minutes"] == 30

    await endpoints.delete_session_policy(policy_id, current_user=admin)
    assert events[-1]["event_type"] == "session_policy_deleted"
    assert events[-1]["details"]["policy_id"] == policy_id
    assert fake.data == {}


@pytest.mark.asyncio
async def test_reauthentication_setting_survives_create_and_update(env, admin) -> None:
    created = await endpoints.create_session_policy(
        _request(require_reauthentication=False), current_user=admin
    )
    assert created["policy"]["require_reauthentication"] is False
    updated = await endpoints.update_session_policy(
        created["policy_id"],
        _request(require_reauthentication=True),
        current_user=admin,
    )
    assert updated["policy"]["require_reauthentication"] is True


@pytest.mark.asyncio
async def test_update_cannot_silently_change_owner(env, admin) -> None:
    created = await endpoints.create_session_policy(_request(), current_user=admin)
    with pytest.raises(endpoints.ValidationError):
        await endpoints.update_session_policy(
            created["policy_id"], _request(username="another"), current_user=admin
        )
