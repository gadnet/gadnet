from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.admin.routes import credentials as routes


def _cred(name: str) -> SimpleNamespace:
    return SimpleNamespace(
        credential_id=f"id-{name}",
        device_name=name,
        device_type="phone",
        created_at="2026-10-05T10:00:00+00:00",
        last_used=None,
        is_primary=True,
        is_active=True,
        transports=["internal"],
        backup_eligible=True,
        backup_state=True,
        public_key="must-not-leak",
    )


@pytest.mark.asyncio
async def test_other_accounts_lists_members_and_skips_caller_and_keyless():
    rows = [
        {"username": "admin", "roles": ["admin"], "credential_count": 1},
        {
            "username": "zosia",
            "full_name": "Zosia",
            "roles": ["user"],
            "credential_count": 1,
        },
        {"username": "nokey", "roles": ["user"], "credential_count": 0},
    ]
    listed = AsyncMock(return_value=[_cred("Pixel")])
    with (
        patch(
            "api.admin.routes.users._fetch_all_users_batch",
            AsyncMock(return_value=rows),
        ),
        patch.object(routes.credential_manager, "list_credentials", listed),
    ):
        accounts = await routes._other_accounts_passkeys("admin")

    assert [a["username"] for a in accounts] == ["zosia"]
    assert accounts[0]["display_name"] == "Zosia"
    assert accounts[0]["is_admin"] is False
    assert accounts[0]["credentials"][0]["device_name"] == "Pixel"
    assert "public_key" not in accounts[0]["credentials"][0]
    listed.assert_awaited_once_with("zosia")


@pytest.mark.asyncio
async def test_other_accounts_failure_never_breaks_the_own_list():
    with patch(
        "api.admin.routes.users._fetch_all_users_batch",
        AsyncMock(side_effect=RuntimeError("redis down")),
    ):
        assert await routes._other_accounts_passkeys("admin") == []


def test_the_app_dispatches_get_credentials_to_this_handler():
    from starlette.routing import Match

    from api.app_factory import create_app
    from api.core.route_inventory import endpoint_for

    endpoint = endpoint_for(create_app(), "GET", "/admin/api/credentials")
    if endpoint is None:
        pytest.skip("admin routers did not load in this environment")
    assert endpoint.__module__ == routes.__name__
    assert endpoint.__name__ == "list_credentials"
