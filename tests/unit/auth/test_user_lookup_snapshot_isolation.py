from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.auth import dependencies
from api.core import config
from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware


@pytest.fixture
def lookup(monkeypatch):
    row = {
        "username": "kid",
        "uuid": "account-kid",
        "is_active": True,
        "roles": ["user"],
        "policy_roles": ["child"],
        "registered_devices": ["device-a"],
        "preferences": {"notifications": {"channels": ["ordinary"]}},
    }
    provider = SimpleNamespace(get_user_safe=AsyncMock(return_value=row))
    monkeypatch.setattr(dependencies, "db", provider)
    monkeypatch.setattr(dependencies, "_USER_LOOKUP_MEMO", {})
    setting = config._get_system_value

    def values(key, default=None, *args, **kwargs):
        if key == "AUTH_USER_LOOKUP_TTL_SEC":
            return 30
        return setting(key, default, *args, **kwargs)

    monkeypatch.setattr(config, "_get_system_value", values)
    return SimpleNamespace(row=row, provider=provider)


def _mutate(row, field):
    if field == "preferences":
        row[field]["notifications"]["channels"].append("admin-alerts")
    else:
        row[field].append("admin")


@pytest.mark.parametrize("phase", ["miss", "hit"])
@pytest.mark.parametrize(
    "field", ["roles", "policy_roles", "registered_devices", "preferences"]
)
async def test_returned_nested_values_cannot_poison_memo(lookup, phase, field):
    original = deepcopy(lookup.row)
    if phase == "hit":
        await dependencies.get_user_by_username("kid")
    result = await dependencies.get_user_by_username("kid")
    _mutate(result, field)
    assert await dependencies.get_user_by_username("kid") == original
    assert lookup.row == original
    lookup.provider.get_user_safe.assert_awaited_once_with("kid")


@pytest.mark.parametrize("phase", ["miss", "hit"])
async def test_mutating_lookup_roles_cannot_grant_admin(lookup, phase):
    if phase == "hit":
        await dependencies.get_user_by_username("kid")
    result = await dependencies.get_user_by_username("kid")
    result["roles"].append("admin")
    assert await AdminCertificateMiddleware._is_active_admin("kid") is False
    assert lookup.row["roles"] == ["user"]
    lookup.provider.get_user_safe.assert_awaited_once_with("kid")


@pytest.mark.parametrize(
    "field", ["roles", "policy_roles", "registered_devices", "preferences"]
)
async def test_provider_mutation_does_not_rewrite_cached_snapshot(lookup, field):
    original = deepcopy(lookup.row)
    await dependencies.get_user_by_username("kid")
    _mutate(lookup.row, field)
    assert await dependencies.get_user_by_username("kid") == original
    dependencies.invalidate_user_lookup_memo("kid")
    assert await dependencies.get_user_by_username("kid") == lookup.row
    assert lookup.provider.get_user_safe.await_count == 2


@pytest.mark.parametrize(
    "field", ["roles", "policy_roles", "registered_devices", "preferences"]
)
async def test_disabled_memo_still_returns_private_provider_values(
    lookup, monkeypatch, field
):
    setting = config._get_system_value

    def values(key, default=None, *args, **kwargs):
        return (
            0
            if key == "AUTH_USER_LOOKUP_TTL_SEC"
            else setting(key, default, *args, **kwargs)
        )

    monkeypatch.setattr(config, "_get_system_value", values)
    original = deepcopy(lookup.row)
    result = await dependencies.get_user_by_username("kid")
    _mutate(result, field)
    assert lookup.row == original
    assert await dependencies.get_user_by_username("kid") == original
    assert dependencies._USER_LOOKUP_MEMO == {}
    assert lookup.provider.get_user_safe.await_count == 2
