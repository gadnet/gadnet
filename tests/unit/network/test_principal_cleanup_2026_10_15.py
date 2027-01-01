from __future__ import annotations

import fnmatch
import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.core.database_keys import DatabaseKeys
from api.infrastructure.logging.audit_entities import entity_refs
from api.network.ai_access import service as svc
from api.network.ai_access.models import AIAccessPolicy, AIAccessRule

users_routes = importlib.import_module("api.admin.routes.users")
roles_routes = importlib.import_module("api.admin.routes.roles")
mp = importlib.import_module("api.devices.merge_proposals")

OLD = "aa:00:00:00:00:01"
NEW = "02:5e:00:00:00:99"
AUDIT = "api.infrastructure.logging.audit_logger.audit_logger.log_security_event"


class _FakeDB:
    def __init__(self):
        self.kv: dict = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, expire=None, durable=True):
        self.kv[key] = value
        return True

    async def set_nx(self, key, value, expire=None):
        if key in self.kv:
            return False
        self.kv[key] = value
        return True

    async def delete(self, key):
        return self.kv.pop(key, None) is not None

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in self.kv if fnmatch.fnmatch(k, match)]

    async def mget(self, keys):
        return [self.kv.get(k) for k in keys]


@pytest.fixture
def world():
    from api.network.dns_filter import _storage
    from api.network.dns_filter import manager as m

    db = _FakeDB()
    audit = AsyncMock()
    with patch.object(m, "db", db), patch.object(_storage, "db", db), patch.object(
        svc, "db", db
    ), patch.object(users_routes, "db", db), patch.object(
        roles_routes, "db", db
    ), patch.object(
        m.dns_filter_manager, "_initialized", True, create=True
    ), patch.object(
        svc, "_role_members", AsyncMock(return_value={})
    ), patch(
        AUDIT, audit
    ):
        yield m.dns_filter_manager, db, audit


def _rule(scope, target=None, mode="block_all") -> AIAccessRule:
    return AIAccessRule(scope=scope, target=target, mode=mode)


async def _policy_assignment(db, **kw):
    from api.network.dns_filter.models import PolicyAssignment

    a = PolicyAssignment(policy_id="pol-1", **kw)
    db.kv[DatabaseKeys.dns_policy_assignment_key(a.assignment_id)] = a.model_dump(
        mode="json"
    )
    return a


async def _list_assignment(mgr, scope, created_by=None, entry_type="domain", **kw):
    from api.network.dns_filter.models import (
        CustomDomainListCreate,
        CustomListAction,
        CustomListAssignmentCreate,
        CustomListAssignmentScope,
        ListType,
    )

    domains = (
        ["example.org"] if entry_type == "domain" else ["UCabcdefghijklmnopqrstuv"]
    )
    named = await mgr.create_custom_list(
        CustomDomainListCreate(
            name=f"list {scope} {created_by}",
            list_type=ListType.BLACKLIST,
            entry_type=entry_type,
            domains=domains,
        ),
        created_by=created_by,
    )
    await mgr.create_assignment(
        CustomListAssignmentCreate(
            list_id=named.list_id,
            scope=CustomListAssignmentScope(scope),
            action=CustomListAction.BLOCK,
            **kw,
        ),
        created_by=created_by,
    )
    return named


async def test_forget_target_removes_the_rule_reconciles_and_audits(world):
    mgr, db, audit = world
    await svc.save_policy(
        AIAccessPolicy(rules=[_rule("user", "anna"), _rule("zone", "guest")]), "a"
    )
    await svc.reconcile(force=True)
    assert any(a.username == "anna" for a in await mgr.list_assignments())

    assert await svc.forget_target("user", "anna", "admin") == 1
    assert [r.key for r in (await svc.load_policy()).rules] == [("zone", "guest")]
    assert not any(a.username == "anna" for a in await mgr.list_assignments())
    details = audit.await_args.kwargs["details"]
    assert details["target_username"] == "anna"
    assert ("user", "anna") in entity_refs({"event_type": "x", "details": details})
    assert await svc.forget_target("user", "anna") == 0


async def test_forget_target_never_raises():
    with patch.object(svc, "load_policy", AsyncMock(side_effect=RuntimeError)):
        assert await svc.forget_target("role", "child") == 0


async def test_move_device_target_rekeys_unless_the_new_mac_has_a_rule(world):
    _mgr, _db, audit = world
    await svc.save_policy(AIAccessPolicy(rules=[_rule("device", OLD.upper())]), "a")
    assert await svc.move_device_target(OLD, NEW, "admin")
    assert [r.target for r in (await svc.load_policy()).rules] == [NEW]
    assert audit.await_args.kwargs["details"]["device_mac"] == NEW

    await svc.save_policy(
        AIAccessPolicy(rules=[_rule("device", OLD), _rule("device", NEW)]), "a"
    )
    assert not await svc.move_device_target(OLD, NEW)
    assert {r.target for r in (await svc.load_policy()).rules} == {OLD, NEW}


def test_ai_audit_details_name_the_entity():
    assert svc.audit_target_details("zone", "guest") == {"zone_id": "guest"}
    assert svc.audit_target_details("device", OLD) == {"device_mac": OLD}
    assert svc.audit_target_details("role", "child") == {}
    assert svc.audit_target_details("all", None) == {}


async def test_ai_rule_route_audit_reaches_the_timeline(world):
    from api.admin.routes import ai_access as route
    from api.network.ai_access.models import AIAccessRuleInput

    _mgr, _db, audit = world
    with patch.object(route, "_check_target", AsyncMock()), patch.object(
        route, "_apply", AsyncMock()
    ):
        user = SimpleNamespace(username="admin")
        await route.put_ai_access_rule(
            AIAccessRuleInput(scope="user", target="anna", mode="block_all"),
            current_user=user,
        )
        saved = audit.await_args.kwargs["details"]
        await route.delete_ai_access_rule(rule_id=saved["rule_id"], current_user=user)
        deleted = audit.await_args.kwargs["details"]
    for details in (saved, deleted):
        assert ("user", "anna") in entity_refs(
            {"event_type": "ai_access_rule_saved", "details": details}
        )


async def test_user_delete_purges_dns_creator_lists_exceptions_and_ai(world):
    from api.network.dns_filter.creator_lists import MANAGED_BY

    mgr, db, _audit = world
    own = await _policy_assignment(db, scope="user", username="anna")
    zone = await _policy_assignment(
        db, scope="zone", zone_id="trusted", excluded_usernames=["anna", "bob"]
    )
    hand = await _list_assignment(mgr, "user", created_by="admin", username="anna")
    creators = await _list_assignment(
        mgr,
        "user",
        created_by=MANAGED_BY,
        entry_type="youtube_channel",
        username="anna",
    )
    await svc.save_policy(AIAccessPolicy(rules=[_rule("user", "anna")]), "a")
    await svc.reconcile(force=True)

    counts = await users_routes._purge_user_dns("anna", "admin")

    assert DatabaseKeys.dns_policy_assignment_key(own.assignment_id) not in db.kv
    zone_row = db.kv[DatabaseKeys.dns_policy_assignment_key(zone.assignment_id)]
    assert zone_row["excluded_usernames"] == ["bob"]
    assert await mgr.get_assignments_for_user("anna") == []
    assert await mgr.get_custom_list(creators.list_id) is None
    assert await mgr.get_custom_list(hand.list_id) is not None
    assert (await svc.load_policy()).rules == []
    assert counts["ai_rules"] == 1 and counts["exceptions"] == 1


async def test_user_delete_purge_survives_failures(world):
    from api.network.dns_filter.category_manager import category_manager

    with patch.object(
        category_manager,
        "list_policy_assignments",
        AsyncMock(side_effect=RuntimeError),
    ):
        counts = await users_routes._purge_user_dns("anna", "admin")
    assert counts["policy_assignments"] == 0


async def test_role_delete_forgets_the_ai_rule(world):
    mgr, _db, _audit = world
    await svc.save_policy(AIAccessPolicy(rules=[_rule("role", "teen")]), "a")
    await svc.reconcile(force=True)
    await roles_routes._purge_role_dns("teen", "admin")
    assert (await svc.load_policy()).rules == []
    await svc.reconcile(force=True)
    assert await mgr.get_assignments_for_role("teen") == []


async def test_role_turning_browser_only_on_flags_owned_devices():
    defaults = {
        ("adult",): SimpleNamespace(browser_only_default=False),
        ("child",): SimpleNamespace(browser_only_default=True),
    }
    store = SimpleNamespace(
        defaults_for=AsyncMock(side_effect=lambda slugs: defaults[tuple(slugs)])
    )
    owners = SimpleNamespace(get_user_devices=AsyncMock(return_value=[OLD, NEW]))
    flag = AsyncMock()
    with patch.object(users_routes, "role_store", store), patch(
        "api.devices.device_ownership_manager", owners
    ), patch("api.admin.routes.devices._apply_browser_only_owner_default", flag):
        assert (
            await users_routes._apply_browser_only_role_default(
                "kid", ["adult"], ["child"]
            )
            == 2
        )
        assert [c.args for c in flag.await_args_list] == [(OLD, "kid"), (NEW, "kid")]
        flag.reset_mock()
        await users_routes._apply_browser_only_role_default("kid", ["child"], ["child"])
        await users_routes._apply_browser_only_role_default("kid", ["child"], [])
        flag.assert_not_awaited()


async def test_merge_rekeys_device_dns_assignments(world):
    mgr, db, _audit = world
    pol = await _policy_assignment(db, scope="device", device_uuid=OLD)
    zone = await _policy_assignment(
        db, scope="zone", zone_id="trusted", excluded_device_uuids=[OLD]
    )
    named = await _list_assignment(mgr, "device", created_by="admin", device_uuid=OLD)

    assert await mp._move_dns_assignments(OLD, NEW) == 3

    pol_row = db.kv[DatabaseKeys.dns_policy_assignment_key(pol.assignment_id)]
    zone_row = db.kv[DatabaseKeys.dns_policy_assignment_key(zone.assignment_id)]
    assert pol_row["device_uuid"] == NEW
    assert zone_row["excluded_device_uuids"] == [NEW]
    assert await mgr.get_assignments_for_device(OLD) == []
    (moved,) = await mgr.get_assignments_for_device(NEW)
    assert moved.list_id == named.list_id and moved.created_by == "admin"


async def test_merge_moves_owner_and_browser_only_flag():
    owners = SimpleNamespace(
        get_device_owner=AsyncMock(
            side_effect=lambda m: ("kid", "u1") if m == OLD else (None, None)
        ),
        assign_ownership=AsyncMock(return_value=True),
        remove_ownership=AsyncMock(return_value=True),
    )
    with patch("api.devices.device_ownership_manager", owners):
        assert await mp._move_owner(OLD, NEW, "admin") == "kid"
    owners.assign_ownership.assert_awaited_once_with(NEW, "kid", "admin")
    owners.remove_ownership.assert_awaited_once_with(OLD, "admin")

    old_a = SimpleNamespace(device_mac=OLD, browser_only=True)
    new_a = SimpleNamespace(device_mac=NEW.upper(), browser_only=False)
    service = SimpleNamespace(
        get_zone_devices=AsyncMock(return_value=[old_a, new_a]),
        save_zone_device=AsyncMock(),
    )
    zm = SimpleNamespace(device_service=service, zones={"trusted": object()})
    bo = SimpleNamespace(reapply=AsyncMock())
    with patch("api.network.zones.zone_manager", zm), patch(
        "api.network.browser.mode_manager.get_browser_only_manager",
        return_value=bo,
    ):
        assert await mp._move_browser_only(OLD, NEW)
    assert new_a.browser_only is True
    service.save_zone_device.assert_awaited_once_with("trusted", new_a)
    bo.reapply.assert_awaited_once()


async def test_accept_runs_every_step_even_when_one_fails():
    from tests.unit.devices.test_merge_proposals import _Db, _zone_manager

    nm = importlib.import_module("api.network.ui.network_map")
    db = _Db()
    db.kv[f"device_merge_proposal:{NEW}"] = {"mac": NEW, "old_mac": OLD, "ip": "x"}
    egress = AsyncMock(return_value=True)
    ai = AsyncMock(return_value=True)
    calls: list[str] = []
    with patch.object(mp, "db", db), patch.object(
        nm.network_map_service, "move_rules_to_mac", AsyncMock(return_value=0)
    ), patch("api.network.zones.zone_manager", _zone_manager({})), patch.object(
        mp, "_move_owner", AsyncMock(side_effect=RuntimeError("boom"))
    ), patch.object(
        mp, "_move_dns_assignments", AsyncMock(return_value=2)
    ), patch(
        "api.network.ai_access.service.move_device_target", ai
    ), patch(
        "api.network.internet_access.service.move_device_rule", egress, create=True
    ), patch(
        "api.auth.roles.store.schedule_dns_reapply", calls.append
    ), patch(
        AUDIT, AsyncMock()
    ):
        result = await mp.accept(NEW, "admin")
    assert result["owner"] is None
    assert result["dns_assignments_moved"] == 2
    assert result["ai_rule_moved"] and result["internet_access_rule_moved"]
    ai.assert_awaited_once_with(OLD, NEW, "admin")
    egress.assert_awaited_once_with(OLD, NEW, "admin")
    assert calls == [f"device-merge:{NEW}"]
