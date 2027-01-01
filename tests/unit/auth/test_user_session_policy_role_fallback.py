from unittest.mock import AsyncMock, patch

import pytest

from api.auth.roles.models import RoleDefaults, RoleDefinition, RoleSessionDefaults
from api.auth.user_context.auth import UserContextAuthenticator


@pytest.mark.asyncio
@pytest.mark.parametrize("require_reauthentication", [True, False])
async def test_role_template_is_used_when_the_user_has_no_policy(
    require_reauthentication,
):
    auth = UserContextAuthenticator()
    child = RoleDefinition(
        slug="child",
        name="Child",
        defaults=RoleDefaults(
            session_policy=RoleSessionDefaults(
                session_mode="per_user",
                timeout_minutes=120,
                require_reauthentication=require_reauthentication,
                allowed_zones=["guest"],
                unauthorized_action="isolation",
            )
        ),
    )
    row = {"username": "kid", "uuid": "u-1", "policy_roles": ["teen", "child"]}

    async def _get_role(slug):
        return child if slug == "child" else None

    with patch("api.auth.user_context.auth.db") as db, patch(
        "api.auth.roles.store.db"
    ) as roles_db, patch(
        "api.auth.roles.store.role_store.get_role", side_effect=_get_role
    ):
        db.get = AsyncMock(return_value=None)
        db.scan = AsyncMock(return_value=(0, []))
        db.get_user_by_username = AsyncMock(return_value=row)
        roles_db.get_user_by_username = AsyncMock(return_value=row)
        policy = await auth._get_user_session_policy("kid", "AA:BB:CC:DD:EE:FF")

    assert policy is not None
    assert policy.policy_id == "role-child"
    assert policy.username == "kid"
    assert policy.timeout_minutes == 120
    assert policy.require_reauthentication is require_reauthentication
    assert policy.unauthorized_action == "isolation"
    assert policy.allowed_zones == ["guest"]
    assert policy.is_active


@pytest.mark.asyncio
async def test_no_role_template_means_no_policy():
    auth = UserContextAuthenticator()
    plain = RoleDefinition(slug="teen", name="Teen")
    row = {"username": "kid", "uuid": "u-1", "policy_roles": ["teen"]}

    with patch("api.auth.user_context.auth.db") as db, patch(
        "api.auth.roles.store.role_store.get_role", AsyncMock(return_value=plain)
    ):
        db.get = AsyncMock(return_value=None)
        db.scan = AsyncMock(return_value=(0, []))
        db.get_user_by_username = AsyncMock(return_value=row)
        assert await auth._get_user_session_policy("kid", None) is None


@pytest.mark.asyncio
async def test_own_policy_wins_over_the_role_template():
    auth = UserContextAuthenticator()
    own = {
        "policy_id": "own",
        "username": "kid",
        "device_name": "phone",
        "created_by": "admin",
        "timeout_minutes": 30,
    }
    with patch("api.auth.user_context.auth.db") as db, patch(
        "api.auth.roles.store.role_store.get_role"
    ) as get_role:
        db.get = AsyncMock(return_value=own)
        policy = await auth._get_user_session_policy("kid", None)
        get_role.assert_not_called()
    assert policy is not None and policy.policy_id == "own"
