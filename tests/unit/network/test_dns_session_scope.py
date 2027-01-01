from unittest.mock import AsyncMock, patch

import pytest

from api.network.dns_filter.category_manager import CategoryManager


@pytest.mark.asyncio
async def test_session_ips_are_added_under_the_signed_in_user():
    user_device_ips = {"alice": ["10.0.0.31"]}
    records = [
        {"username": "bob", "ip_address": "10.0.0.31", "is_active": True},
        {"username": "carol", "ip_address": "10.0.0.90", "is_active": True},
        {"username": "dave", "ip_address": "10.0.0.91", "is_active": False},
        {"username": None, "ip_address": "10.0.0.92"},
    ]
    with patch(
        "api.auth.user_context.auth.user_context_authenticator.get_active_session_records",
        AsyncMock(return_value=records),
    ):
        await CategoryManager._add_session_ips(user_device_ips)

    assert user_device_ips["alice"] == ["10.0.0.31"]
    assert user_device_ips["bob"] == ["10.0.0.31"]
    assert user_device_ips["carol"] == ["10.0.0.90"]
    assert "dave" not in user_device_ips


@pytest.mark.asyncio
async def test_session_lookup_failure_leaves_the_map_alone():
    user_device_ips = {"alice": ["10.0.0.31"]}
    with patch(
        "api.auth.user_context.auth.user_context_authenticator.get_active_session_records",
        AsyncMock(side_effect=RuntimeError("redis down")),
    ):
        await CategoryManager._add_session_ips(user_device_ips)
    assert user_device_ips == {"alice": ["10.0.0.31"]}


@pytest.mark.asyncio
async def test_role_ips_is_the_union_of_member_ips():
    user_device_ips = {
        "alice": ["10.0.0.31", "10.0.0.77"],
        "bob": ["10.0.0.77"],
        "carol": ["10.0.0.51"],
    }
    with patch(
        "api.auth.roles.store.role_store.dns_members_by_role",
        AsyncMock(return_value={"child": {"alice", "bob"}, "assisted": {"zed"}}),
    ):
        role_ips = await CategoryManager._build_role_ips(user_device_ips)

    assert role_ips == {"child": ["10.0.0.31", "10.0.0.77"]}
    assert await CategoryManager._build_role_ips({}) == {}


_RECORDS = (
    "api.auth.user_context.auth.user_context_authenticator.get_active_session_records"
)


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["0.0.0.0/0", "10.0.0.0/8", "::/0", "not-an-ip", " "])
async def test_session_address_must_be_a_single_host(bad):
    user_device_ips: dict[str, list[str]] = {}
    with patch(
        _RECORDS, AsyncMock(return_value=[{"username": "bob", "ip_address": bad}])
    ):
        await CategoryManager._add_session_ips(user_device_ips)
    assert user_device_ips == {}


@pytest.mark.asyncio
async def test_stale_session_address_does_not_follow_the_lease():
    leases = {"by_mac": {}, "by_ip": {}}
    CategoryManager._note_lease(leases, "AA:AA:AA:AA:AA:01", "10.0.0.40")
    CategoryManager._note_lease(leases, "aa:aa:aa:aa:aa:02", "10.0.0.31")
    records = [
        {
            "username": "bob",
            "ip_address": "10.0.0.31",
            "device_mac": "aa:aa:aa:aa:aa:01",
        },
        {
            "username": "carol",
            "ip_address": "10.0.0.31",
            "device_mac": "aa:aa:aa:aa:aa:02",
        },
        {
            "username": "dave",
            "ip_address": "10.0.0.77",
            "device_mac": "aa:aa:aa:aa:aa:09",
        },
    ]
    user_device_ips: dict[str, list[str]] = {}
    with patch(_RECORDS, AsyncMock(return_value=records)):
        await CategoryManager._add_session_ips(user_device_ips, leases)
    assert "bob" not in user_device_ips
    assert user_device_ips["carol"] == ["10.0.0.31"]
    assert user_device_ips["dave"] == ["10.0.0.77"]
