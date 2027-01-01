from __future__ import annotations

import json
import uuid
from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import MemoryDb, admin_user, module, patch_audit
from fastapi import HTTPException

import api.admin.routes.roles as rr
from api.auth.roles import (
    RoleBuiltinError,
    RoleCloneRequest,
    RoleCreateRequest,
    RoleDefinition,
    RoleExistsError,
    RoleHasMembersError,
    RoleNotFoundError,
    RoleUpdateRequest,
)
from api.core.database_keys import DatabaseKeys
from api.network.dns_filter.models import (
    CustomListAction,
    OverrideDirection,
    PolicyAssignmentScope,
)


def _role(slug, builtin=False):
    return RoleDefinition(slug=slug, name=slug.title(), builtin=builtin)


class FakeRoleStore:
    def __init__(self):
        self.roles = {"child": _role("child", True), "teen": _role("teen")}
        self.members_map = {"child": {"kid", "amy"}}
        self.raise_on: dict[str, Exception] = {}

    async def get_role(self, slug):
        return self.roles.get(slug)

    async def list_roles(self):
        return list(self.roles.values())

    async def members_by_role(self):
        return self.members_map

    async def members(self, slug):
        return set(self.members_map.get(slug, set()))

    async def create_role(self, request, created_by):
        if "create" in self.raise_on:
            raise self.raise_on["create"]
        role = _role(request.slug)
        self.roles[role.slug] = role
        return role

    async def update_role(self, slug, request):
        if slug not in self.roles:
            raise RoleNotFoundError(slug)
        role = self.roles[slug].model_copy(update={"name": request.name or slug})
        self.roles[slug] = role
        return role

    async def delete_role(self, slug, force=False):
        if "delete" in self.raise_on:
            raise self.raise_on["delete"]
        self.roles.pop(slug, None)
        return ["kid"] if force else []

    async def clone_role(self, slug, request, created_by):
        if "clone" in self.raise_on:
            raise self.raise_on["clone"]
        role = _role(request.slug)
        self.roles[role.slug] = role
        return role


def _policy_assignment(role, aid="pa1"):
    return SimpleNamespace(
        role=role,
        assignment_id=aid,
        policy_id="pol-1",
        excluded_device_uuids=["d1"],
        excluded_usernames=["u1"],
        allow_device_override=True,
        allow_user_override=False,
        override_direction=OverrideDirection.BOTH,
    )


class FakeCategoryManager:
    def __init__(self):
        self.assignments = [
            _policy_assignment("child"),
            _policy_assignment("teen", "pa2"),
        ]
        self.saved = []
        self.fail = False

    async def list_policy_assignments(self, scope=None):
        if self.fail:
            raise RuntimeError("redis down")
        assert scope == PolicyAssignmentScope.ROLE
        return list(self.assignments)

    async def _save_assignment(self, assignment):
        self.saved.append(assignment)


class FakeDnsFilterManager:
    def __init__(self):
        self.list_assignments = {
            "child": [
                SimpleNamespace(
                    assignment_id="la1",
                    list_id=str(uuid.uuid4()),
                    source_id=None,
                    action=CustomListAction.BLOCK,
                    priority=50,
                    enabled=True,
                )
            ]
        }
        self.settings = SimpleNamespace(safe_search_roles=["child"])
        self.deleted = []
        self.created = []
        self.updated = []
        self.fail = False

    async def get_assignments_for_role(self, slug):
        if self.fail:
            raise RuntimeError("down")
        return list(self.list_assignments.get(slug, []))

    async def get_settings(self):
        return self.settings

    async def delete_assignment(self, aid):
        self.deleted.append(aid)

    async def create_assignment(self, request, created_by):
        self.created.append((request, created_by))

    async def update_settings(self, update):
        self.updated.append(update.safe_search_roles)


@pytest.fixture
def env(monkeypatch):
    store = FakeRoleStore()
    monkeypatch.setattr(rr, "role_store", store)
    cat = FakeCategoryManager()
    dfm = FakeDnsFilterManager()
    monkeypatch.setattr(
        module("api.network.dns_filter.category_manager"), "category_manager", cat
    )
    monkeypatch.setattr(
        module("api.network.dns_filter.manager"), "dns_filter_manager", dfm
    )
    db = MemoryDb()
    monkeypatch.setattr(rr, "db", db)
    reapplies = []
    monkeypatch.setattr(rr, "schedule_dns_reapply", reapplies.append)
    audit = patch_audit(monkeypatch, rr)
    seeded = []

    async def seed(only=None, reset=False, created_by="system"):
        seeded.append((only, reset, created_by))
        return [only]

    monkeypatch.setattr(rr, "seed_builtin_roles", seed)
    dirty = []
    monkeypatch.setattr(
        module("api.browser.events"),
        "notify_browser_policy_dirty",
        lambda reason: dirty.append(reason),
    )
    return SimpleNamespace(
        store=store,
        cat=cat,
        dfm=dfm,
        db=db,
        reapplies=reapplies,
        audit=audit,
        seeded=seeded,
        dirty=dirty,
        u=admin_user(),
    )


async def test_list_roles_counts_members(env):
    out = await rr.list_roles(current_user=env.u)
    counts = {r.slug: r.member_count for r in out["roles"]}
    assert counts == {"child": 2, "teen": 0}
    assert out["total"] == 2


async def test_create_role_and_conflict(env):
    req = RoleCreateRequest(slug="adult", name="Adult")
    out = await rr.create_role(request=req, current_user=env.u)
    assert out["role"].slug == "adult"
    assert env.audit.event_types() == ["policy_role_created"]
    env.store.raise_on["create"] = RoleExistsError("adult")
    with pytest.raises(HTTPException) as exc:
        await rr.create_role(request=req, current_user=env.u)
    assert exc.value.status_code == 409


async def test_get_role_detail_and_404(env):
    out = await rr.get_role(slug="child", current_user=env.u)
    assert out["members"] == ["amy", "kid"]
    assert out["policy_assignment_ids"] == ["pa1"]
    assert out["list_assignment_ids"] == ["la1"]
    assert out["safe_search"] is True
    with pytest.raises(HTTPException) as exc:
        await rr.get_role(slug="ghost", current_user=env.u)
    assert exc.value.status_code == 404


async def test_role_dns_state_degrades_on_errors(env):
    env.cat.fail = True
    env.dfm.fail = True
    assert await rr._role_dns_state("child") == ([], [], False)


async def test_update_role(env):
    out = await rr.update_role(
        request=RoleUpdateRequest(name="Kids"), slug="child", current_user=env.u
    )
    assert out["role"].name == "Kids"
    assert env.dirty == ["role_updated"]
    with pytest.raises(HTTPException) as exc:
        await rr.update_role(
            request=RoleUpdateRequest(), slug="ghost", current_user=env.u
        )
    assert exc.value.status_code == 404


async def test_delete_role_purges_dns(env):
    await env.db.set(DatabaseKeys.dns_policy_assignment_key("pa1"), {"x": 1})
    out = await rr.delete_role(slug="child", force=True, current_user=env.u)
    assert out["removed_from"] == ["kid"]
    assert not await env.db.exists(DatabaseKeys.dns_policy_assignment_key("pa1"))
    assert env.dfm.deleted == ["la1"]
    assert env.dfm.updated == [[]]
    assert env.reapplies == ["role-deleted:child"]
    ev = env.audit.events("log_security_event")[-1]
    assert ev["details"] == {"role": "child", "removed_from": ["kid"]}


@pytest.mark.parametrize(
    "error,code",
    [
        (RoleNotFoundError("x"), 404),
        (RoleBuiltinError("x"), 409),
        (RoleHasMembersError("x", ["a", "b"]), 409),
    ],
)
async def test_delete_role_refusals(env, error, code):
    env.store.raise_on["delete"] = error
    with pytest.raises(HTTPException) as exc:
        await rr.delete_role(slug="teen", force=False, current_user=env.u)
    assert exc.value.status_code == code


async def test_purge_survives_manager_failures(env):
    env.cat.fail = True
    env.dfm.fail = True
    await rr._purge_role_dns("child")
    assert env.dfm.deleted == []


async def test_clone_role_copies_dns(env):
    req = RoleCloneRequest(slug="teen2", name="Teen 2")
    out = await rr.clone_role(request=req, slug="child", current_user=env.u)
    assert out["role"].slug == "teen2"
    saved = env.cat.saved[0]
    assert (saved.role, saved.policy_id, saved.excluded_usernames) == (
        "teen2",
        "pol-1",
        ["u1"],
    )
    created, by = env.dfm.created[0]
    assert (created.role, created.priority, by) == ("teen2", 50, "admin")
    assert env.dfm.updated == [["child", "teen2"]]
    assert env.reapplies == ["role-cloned:teen2"]


async def test_clone_role_refusals(env):
    with pytest.raises(HTTPException) as exc:
        await rr.clone_role(
            request=RoleCloneRequest(slug="child", name="C"),
            slug="child",
            current_user=env.u,
        )
    assert exc.value.status_code == 422
    with pytest.raises(HTTPException) as exc:
        await rr.clone_role(
            request=RoleCloneRequest(slug="zz", name="Z"),
            slug="ghost",
            current_user=env.u,
        )
    assert exc.value.status_code == 404
    env.store.raise_on["clone"] = RoleExistsError("teen")
    with pytest.raises(HTTPException) as exc:
        await rr.clone_role(
            request=RoleCloneRequest(slug="teen", name="T"),
            slug="child",
            current_user=env.u,
        )
    assert exc.value.status_code == 409


async def test_copy_role_dns_failures_are_swallowed(env):
    env.cat.fail = True
    env.dfm.fail = True
    await rr._copy_role_dns("child", "teen3", "admin")
    assert env.cat.saved == [] and env.dfm.created == []


async def test_reset_role(env):
    builtin = next(iter(rr.BUILTIN_TEMPLATES))
    env.store.roles[builtin] = _role(builtin, True)
    out = await rr.reset_role(slug=builtin, current_user=env.u)
    assert out["role"].slug == builtin
    assert env.seeded == [(builtin, True, "admin")]
    assert env.reapplies == [f"role-reset:{builtin}"]
    with pytest.raises(HTTPException) as exc:
        await rr.reset_role(slug="teen", current_user=env.u)
    assert exc.value.status_code == 409


async def test_role_members(env):
    resp = await rr.role_members(slug="child", current_user=env.u)
    assert json.loads(resp.body) == {"members": ["amy", "kid"]}
    with pytest.raises(HTTPException):
        await rr.role_members(slug="ghost", current_user=env.u)
