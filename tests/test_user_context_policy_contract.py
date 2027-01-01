#!/usr/bin/env python3

from __future__ import annotations

import fnmatch
from unittest.mock import AsyncMock, patch

import pytest

from api.auth.models import User, UserSessionPolicy
from api.auth.schemas import CreatePolicyRequest
from api.auth.user_context.auth import UserContextAuthenticator
from api.auth.user_context.endpoints import create_session_policy
from api.core.database_keys import DatabaseKeys
from api.core.exceptions import HTTPConflictError

pytestmark = pytest.mark.asyncio

ADMIN = User(
    username="admin",
    full_name="Admin",
    email="admin@example.invalid",
    hashed_password="x",
    roles=["admin"],
)
LAPTOP_MAC = "aa:bb:cc:dd:ee:ff"
TV_MAC = "10:22:33:44:55:66"


class FakeStore:

    def __init__(self):
        self.values: dict[str, object] = {}
        self.sets: dict[str, set] = {}

    async def get(self, key, *args, **kwargs):
        return self.values.get(key)

    async def set(self, key, value, *args, **kwargs):
        self.values[key] = value
        return True

    async def delete(self, key, *args, **kwargs):
        return self.values.pop(key, None) is not None

    async def mget(self, keys):
        return [self.values.get(k) for k in keys]

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in self.values if fnmatch.fnmatch(k, match)]

    async def keys(self, pattern="*", **kwargs):
        return [k for k in self.values if fnmatch.fnmatch(k, pattern)]

    async def sadd(self, key, *members):
        self.sets.setdefault(key, set()).update(members)
        return len(members)

    async def srem(self, key, *members):
        bucket = self.sets.setdefault(key, set())
        removed = len(bucket & set(members))
        bucket -= set(members)
        return removed

    async def smembers(self, key):
        return set(self.sets.get(key, set()))


@pytest.fixture
def store():
    return FakeStore()


@pytest.fixture
def wired(store):
    with (
        patch("api.auth.user_context.endpoints.db", store),
        patch("api.auth.user_context.auth.db", store),
    ):
        yield store


@pytest.fixture
def authenticator():
    return UserContextAuthenticator()


def _request(**overrides) -> CreatePolicyRequest:
    payload = {
        "username": "kasia",
        "device_mac": LAPTOP_MAC,
        "device_name": "Kasia laptop",
        "session_mode": "per_user",
        "timeout_minutes": 480,
        "allowed_zones": ["trusted"],
    }
    payload.update(overrides)
    return CreatePolicyRequest(**payload)


async def test_policy_created_in_the_panel_is_found_by_login(wired, authenticator):
    await create_session_policy(_request(), current_user=ADMIN)

    found = await authenticator._get_user_session_policy("kasia", LAPTOP_MAC)

    assert found is not None, "the login path cannot see what the panel wrote"
    assert found.username == "kasia"
    assert found.allowed_zones == ["trusted"]


async def test_mac_case_does_not_split_the_record(wired, authenticator):
    await create_session_policy(_request(device_mac=LAPTOP_MAC.lower()), ADMIN)

    assert await authenticator._get_user_session_policy("kasia", LAPTOP_MAC.upper())
    assert await authenticator._get_user_session_policy("kasia", LAPTOP_MAC.lower())


async def test_user_wide_policy_covers_a_device_it_never_named(wired, authenticator):
    await create_session_policy(
        _request(device_mac=None, device_name="Kasia (any device)"), ADMIN
    )

    found = await authenticator._get_user_session_policy("kasia", TV_MAC)

    assert found is not None
    assert found.device_mac is None


async def test_device_policy_beats_the_user_wide_one(wired, authenticator):
    await create_session_policy(
        _request(device_mac=None, device_name="Kasia (any)", allowed_zones=["guest"]),
        ADMIN,
    )
    await create_session_policy(
        _request(device_mac=LAPTOP_MAC, allowed_zones=["trusted"]), ADMIN
    )

    on_laptop = await authenticator._get_user_session_policy("kasia", LAPTOP_MAC)
    on_tv = await authenticator._get_user_session_policy("kasia", TV_MAC)

    assert on_laptop.allowed_zones == ["trusted"], "specific must win"
    assert on_tv.allowed_zones == ["guest"], "everything else falls back"


async def test_user_wide_policy_does_not_leak_to_another_user(wired, authenticator):
    await create_session_policy(
        _request(device_mac=None, device_name="Kasia (any)"), ADMIN
    )

    assert await authenticator._get_user_session_policy("marek", LAPTOP_MAC) is None


async def test_legacy_keyed_policy_is_adopted_and_rehomed(wired, authenticator):
    policy = UserSessionPolicy(
        username="kasia",
        device_mac=LAPTOP_MAC,
        device_name="Kasia laptop",
        session_mode="per_user",
        allowed_zones=["trusted"],
        created_by="admin",
    )
    legacy_key = "user_session_policy:kasia:Kasia laptop"
    wired.values[legacy_key] = policy.model_dump()

    found = await authenticator._get_user_session_policy("kasia", LAPTOP_MAC)

    assert found is not None
    canonical = DatabaseKeys.user_session_policy_key("kasia", LAPTOP_MAC)
    assert canonical in wired.values, "should have been re-homed"
    assert legacy_key not in wired.values, "and the old copy dropped"


async def test_legacy_user_wide_policy_is_adopted(wired, authenticator):
    policy = UserSessionPolicy(
        username="kasia",
        device_mac=None,
        device_name="Kasia (any device)",
        session_mode="per_user",
        allowed_zones=["guest"],
        created_by="admin",
    )
    wired.values["user_session_policy:kasia:Kasia (any device)"] = policy.model_dump()

    found = await authenticator._get_user_session_policy("kasia", TV_MAC)

    assert found is not None
    assert DatabaseKeys.user_session_policy_key("kasia", None) in wired.values


async def test_no_policy_at_all_resolves_to_none(wired, authenticator):
    assert await authenticator._get_user_session_policy("nobody", LAPTOP_MAC) is None


async def test_legacy_adoption_judges_the_record_not_the_key(wired, authenticator):
    policy = UserSessionPolicy(
        username="kasia",
        device_mac=LAPTOP_MAC,
        device_name="Kasia laptop",
        session_mode="per_user",
        allowed_zones=["trusted"],
        created_by="admin",
    )
    wired.values["user_session_policy:kasia:Kasia laptop"] = policy.model_dump()

    assert await authenticator._get_user_session_policy("ka*", LAPTOP_MAC) is None
    assert "user_session_policy:kasia:Kasia laptop" in wired.values


async def test_duplicate_policy_is_refused_not_silently_replaced(wired, authenticator):
    await create_session_policy(_request(allowed_zones=["trusted"]), ADMIN)

    with pytest.raises(HTTPConflictError):
        await create_session_policy(_request(allowed_zones=["guest"]), ADMIN)

    survivor = await authenticator._get_user_session_policy("kasia", LAPTOP_MAC)
    assert survivor.allowed_zones == ["trusted"], "the first one must stand"


@pytest.mark.parametrize("timeout_minutes", [15, 30, 90, 480])
async def test_apply_firewall_rules_reaches_the_firewall(
    authenticator, timeout_minutes
):
    policy = UserSessionPolicy(
        username="kasia",
        device_mac=LAPTOP_MAC,
        device_name="Kasia laptop",
        session_mode="per_user",
        timeout_minutes=timeout_minutes,
        allowed_zones=["trusted"],
        created_by="admin",
    )
    session = await _session_for(policy)

    fake_firewall = AsyncMock()
    fake_firewall.add_device_to_zone = AsyncMock(return_value=True)

    with patch("api.network.firewall.FirewallManager", return_value=fake_firewall):
        await authenticator._apply_firewall_rules(session, policy)

    fake_firewall.add_device_to_zone.assert_awaited_once()
    kwargs = fake_firewall.add_device_to_zone.await_args.kwargs
    assert kwargs["mac_address"] == LAPTOP_MAC
    assert kwargs["zone"] == "trusted"
    assert kwargs["duration_hours"] == timeout_minutes / 60


async def _session_for(policy: UserSessionPolicy):
    from api.auth.models import ActiveUserSession

    return ActiveUserSession(
        device_mac=policy.device_mac,
        username=policy.username,
        zone=policy.allowed_zones[0],
        ip_address="192.168.1.50",
        policy_id=policy.policy_id,
    )


async def test_expired_sessions_are_pruned_from_the_index(wired, authenticator):
    live_key = DatabaseKeys.active_user_session_key(LAPTOP_MAC)
    wired.values[live_key] = {"username": "kasia", "device_mac": LAPTOP_MAC}
    await wired.sadd(
        DatabaseKeys.ACTIVE_SESSIONS_INDEX,
        DatabaseKeys.normalize_mac_for_key(LAPTOP_MAC),
        DatabaseKeys.normalize_mac_for_key(TV_MAC),
    )

    records = await authenticator.get_active_session_records()

    assert len(records) == 1
    assert await authenticator.get_active_sessions_count() == 1
    assert await wired.smembers(DatabaseKeys.ACTIVE_SESSIONS_INDEX) == {
        DatabaseKeys.normalize_mac_for_key(LAPTOP_MAC)
    }


async def test_a_junk_index_member_does_not_blank_the_list(wired, authenticator):
    wired.values[DatabaseKeys.active_user_session_key(LAPTOP_MAC)] = {
        "username": "kasia",
        "device_mac": LAPTOP_MAC,
    }
    await wired.sadd(
        DatabaseKeys.ACTIVE_SESSIONS_INDEX,
        DatabaseKeys.normalize_mac_for_key(LAPTOP_MAC),
        "not-a-mac",
    )

    records = await authenticator.get_active_session_records()

    assert len(records) == 1
    assert "not-a-mac" not in await wired.smembers(DatabaseKeys.ACTIVE_SESSIONS_INDEX)


def test_key_helper_normalises_and_separates_the_two_scopes():
    upper = DatabaseKeys.user_session_policy_key("kasia", LAPTOP_MAC.upper())
    lower = DatabaseKeys.user_session_policy_key("kasia", LAPTOP_MAC.lower())
    wide = DatabaseKeys.user_session_policy_key("kasia", None)

    assert upper == lower
    assert wide != upper
    assert wide.endswith(DatabaseKeys.USER_SESSION_POLICY_ANY_DEVICE)
    pattern = DatabaseKeys.user_session_policy_pattern("kasia")
    assert fnmatch.fnmatch(upper, pattern)
    assert fnmatch.fnmatch(wide, pattern)
