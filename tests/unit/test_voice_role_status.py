from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice import assistant_session, role_status
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.auth.roles import store as role_registry
from api.auth.roles.models import RoleDefinition
from api.core import database
from api.core.database_keys import DatabaseKeys
from api.network.dns_filter import _storage
from api.network.dns_filter.category_manager import category_manager
from api.network.dns_filter.models import CustomListAssignment, PolicyAssignmentScope


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Jakie zasady ma rola Dziecko?", "Dziecko"),
        ("Co ustawia rola «Po szkole»?", "Po szkole"),
        ("What does the role Child do?", "Child"),
        ("Show settings for the role After School", "After School"),
        ("List household roles", None),
    ],
)
def test_role_settings_intent(prompt, target):
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target) == ("get_roles_status", target)


async def test_named_role_reads_current_role_and_dns_sources(monkeypatch):
    role = RoleDefinition(
        slug="child",
        name="Child",
        description="private description",
        builtin=True,
        defaults={
            "browser_mode": "browser",
            "browser_only_default": True,
            "session_policy": {"timeout_minutes": 120, "allowed_zones": ["guest"]},
        },
    )
    by_slug = AsyncMock(return_value=None)
    catalogue = AsyncMock(return_value=[role])
    monkeypatch.setattr(role_status.role_store, "get_role", by_slug)
    monkeypatch.setattr(role_status.role_store, "list_roles", catalogue)
    policies = AsyncMock(
        return_value=[
            SimpleNamespace(assignment_id="a", role="child", enabled=True),
            SimpleNamespace(assignment_id="a", role="child", enabled=True),
            SimpleNamespace(assignment_id="b", role="child", enabled=False),
            SimpleNamespace(assignment_id="c", role="other", enabled=True),
        ]
    )
    lists = AsyncMock(side_effect=RuntimeError("private storage failure"))
    monkeypatch.setattr(category_manager, "list_policy_assignments", policies)
    monkeypatch.setattr(_storage, "scan_and_load", lists)
    settings = AsyncMock(
        return_value=[
            {"safe_search_roles": ["child"], "safe_search_router_wide": False}
        ]
    )
    monkeypatch.setattr(
        database, "get_db", lambda: SimpleNamespace(mget_confirmed_records=settings)
    )
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())

    result = await assistant_session.plan(
        None,
        "Co ustawia rola Dziecko?",
        "role-status",
        None,
        SimpleNamespace(username="admin"),
        "pl",
    )
    assert result["success"]
    details = result["details"]["results"][0]["data"]
    assert details["slug"] == "child" and details["browser_only_default"]
    assert details["dns_policies"] == {"total": 2, "enabled": 1}
    assert details["safe_search_for_role"] and not details["safe_search_router_wide"]
    assert details["session_template"]["timeout_minutes"] == 120
    assert details["session_template"]["allowed_zones"] == ["guest"]
    assert "filter_lists" not in details and "odczyt niedostępny" in result["message"]
    assert "private" not in str(result)
    by_slug.assert_awaited_once_with("dziecko", require_complete=True)
    catalogue.assert_awaited_once_with(require_complete=True)
    policies.assert_awaited_once_with(
        scope=PolicyAssignmentScope.ROLE, primary_only=True
    )
    assert lists.await_count == 1
    assert lists.call_args.args == (
        DatabaseKeys.Patterns.ALL_DNS_LIST_ASSIGNMENTS,
        CustomListAssignment,
    )
    assert (
        lists.call_args.kwargs["require_complete"]
        and lists.call_args.kwargs["primary_only"]
    )
    settings.assert_awaited_once_with([DatabaseKeys.dns_settings_key()])


@pytest.mark.parametrize("lookup", ["ambiguous", "unavailable", "unknown"])
async def test_named_role_handles_uncertain_lookup(monkeypatch, lookup):
    monkeypatch.setattr(
        role_status.role_store, "get_role", AsyncMock(return_value=None)
    )
    catalogue = AsyncMock(return_value=[])
    if lookup == "ambiguous":
        catalogue.return_value = [
            RoleDefinition(slug=slug, name="Family")
            for slug in ["family-one", "family-two"]
        ]
    elif lookup == "unavailable":
        catalogue.side_effect = RuntimeError("private error")
    monkeypatch.setattr(role_status.role_store, "list_roles", catalogue)
    dns = AsyncMock()
    monkeypatch.setattr(role_status, "_dns_assignment_details", dns)

    result = await read_status("get_roles_status", "en", target="Family")
    assert not result.success and result.details == {}
    assert {
        "ambiguous": "Several",
        "unavailable": "unavailable",
        "unknown": "No household role",
    }[lookup] in result.message
    dns.assert_not_awaited()


@pytest.mark.parametrize("has_index", [False, True])
async def test_confirmed_role_catalogue_does_not_repair_or_write_the_index(
    monkeypatch, has_index
):
    async def batches(pattern, size):
        assert pattern == f"{DatabaseKeys.ROLE_PREFIX}*" and size == 1024
        yield [DatabaseKeys.role_key("child"), DatabaseKeys.role_key("retired")]

    backend = SimpleNamespace(
        smembers_confirmed=AsyncMock(
            return_value={"child", "retired"} if has_index else set()
        ),
        iter_confirmed_key_batches=batches,
        mget_confirmed_records=AsyncMock(
            return_value=[{"slug": "child", "name": "Child"}, None]
        ),
    )
    monkeypatch.setattr(role_registry, "db", backend)
    registry = role_registry.RoleStore()
    roles = await registry.list_roles(require_complete=True)
    assert [role.slug for role in roles] == ["child"]
    backend.smembers_confirmed.assert_awaited_once_with(
        DatabaseKeys.ROLES_INDEX, primary_only=True
    )
    backend.mget_confirmed_records.assert_awaited_once_with(
        [DatabaseKeys.role_key("child"), DatabaseKeys.role_key("retired")]
    )
