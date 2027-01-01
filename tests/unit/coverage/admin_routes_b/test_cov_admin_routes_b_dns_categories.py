from __future__ import annotations

import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_admin_routes_b_helpers import (
    MemoryDb,
    admin_user,
    module,
    patch_audit,
    patch_cache,
)
from fastapi import HTTPException

import api.admin.routes.dns_categories as dc
from api.core.database_keys import DatabaseKeys
from api.core.exceptions import ValidationError
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus
from api.network.dns_filter.models import (
    DomainCategory,
    PolicyAssignmentCreate,
    PolicyAssignmentScope,
)


class Obj(SimpleNamespace):

    def model_dump(self, mode=None):
        return {k: v for k, v in vars(self).items() if not k.startswith("_")}


def _source(sid="s1", enabled=True):
    return Obj(
        source_id=sid,
        name="UT1 " + sid,
        enabled=enabled,
        category=SimpleNamespace(value="adult"),
    )


class FakeCategoryManager:
    def __init__(self):
        self.found = True
        self.value_error = False
        self.assigned = []
        self.reapplied = 0
        self.resolved = []
        self.refresh_ok = {"s1": True, "s2": False}

    async def list_category_sources(self, category=None):
        return [_source("s1"), _source("s2"), _source("s3", enabled=False)]

    async def create_category_source(self, request):
        return _source()

    async def get_category_source(self, sid):
        return _source(sid) if self.found else None

    async def update_category_source(self, sid, request):
        return _source(sid) if self.found else None

    async def delete_category_source(self, sid):
        return self.found

    async def refresh_category_source_and_apply(self, sid):
        return True, "refreshed"

    async def refresh_category_source(self, sid):
        return self.refresh_ok.get(sid, False), "msg " + sid

    async def _trigger_reapply(self):
        self.reapplied += 1

    async def get_category_statistics(self):
        return Obj(
            categories=[Obj(category="adult", domains=3)],
            total_domains=3,
            total_sources=1,
        )

    async def get_category_domains(self, category):
        return {f"d{i:03d}.example" for i in range(150)}

    async def list_policies(self, include_templates=True):
        return [Obj(policy_id="p1", templates=include_templates)]

    async def list_policy_templates(self):
        return [Obj(policy_id="t1")]

    async def create_policy(self, request, created_by):
        return Obj(name="Kids", by=created_by)

    async def create_policy_from_kids_preset(self, zone_id, policy_name, created_by):
        return Obj(name=policy_name or "Family"), ["nrd_source"]

    async def create_policy_from_template(
        self, template_id, name, description, created_by
    ):
        if self.value_error:
            raise ValueError("unknown template")
        return Obj(name=name or template_id)

    async def get_policy(self, pid):
        return Obj(name="P", policy_id=pid) if self.found else None

    async def update_policy(self, pid, request):
        return Obj(name="P2") if self.found else None

    async def delete_policy(self, pid):
        return self.found

    async def list_policy_assignments(self, policy_id=None, scope=None):
        return [Obj(assignment_id="a1", policy_id=policy_id)]

    async def assign_policy(self, request, created_by):
        if self.value_error:
            raise ValueError("bad target")
        self.assigned.append(request)
        return Obj(scope=request.scope, assignment_id="a1")

    async def delete_policy_assignment(self, aid):
        return self.found

    async def resolve_effective_policy(self, zone_id, device_uuid, username, roles):
        self.resolved.append((zone_id, device_uuid, username, roles))
        return Obj(zone_id=zone_id, username=username)

    async def get_policy_statistics(self):
        return Obj(total_policies=2)


@pytest.fixture
def env(monkeypatch):
    mgr = FakeCategoryManager()
    monkeypatch.setattr(dc, "category_manager", mgr)
    db = MemoryDb()
    users = {}

    async def get_user_safe(name):
        return users.get(name)

    db.get_user_safe = get_user_safe
    monkeypatch.setattr(dc, "db", db)
    zones = {"trusted": {"zone_id": "trusted"}}
    device_zones = {"aa:bb:cc:dd:ee:ff": "kids"}

    async def get_zone_info(zid):
        return zones.get(zid)

    async def get_device_zone(mac):
        return device_zones.get(mac)

    monkeypatch.setattr(dc.zone_manager, "get_zone_info", get_zone_info, raising=False)
    monkeypatch.setattr(
        dc.zone_manager, "get_device_zone", get_device_zone, raising=False
    )
    audit = patch_audit(monkeypatch)
    cache = patch_cache(monkeypatch)
    return SimpleNamespace(
        mgr=mgr, db=db, users=users, audit=audit, cache=cache, u=admin_user()
    )


async def test_category_source_crud(env):
    u = env.u
    out = await dc.list_category_sources(category=None, current_user=u)
    assert out["total"] == 3
    out = await dc.create_category_source(request=object(), current_user=u)
    assert out["source"]["source_id"] == "s1"
    assert (await dc.get_category_source(source_id="x", current_user=u))["source"][
        "source_id"
    ] == "x"
    out = await dc.update_category_source(
        source_id="x", request=object(), current_user=u
    )
    assert "updated" in out["message"]
    assert (
        await dc.delete_category_source(source_id="x", current_user=u)
    ).status_code == 204
    assert await dc.refresh_category_source(source_id="x", current_user=u) == {
        "success": True,
        "message": "refreshed",
    }


@pytest.mark.parametrize(
    "call",
    [
        lambda u: dc.get_category_source(source_id="x", current_user=u),
        lambda u: dc.update_category_source(
            source_id="x", request=object(), current_user=u
        ),
        lambda u: dc.delete_category_source(source_id="x", current_user=u),
        lambda u: dc.refresh_category_source(source_id="x", current_user=u),
        lambda u: dc.get_policy(policy_id="p", current_user=u),
        lambda u: dc.update_policy(policy_id="p", request=object(), current_user=u),
        lambda u: dc.delete_policy(policy_id="p", current_user=u),
        lambda u: dc.delete_policy_assignment(assignment_id="a", current_user=u),
    ],
)
async def test_not_found_paths(env, call):
    env.mgr.found = False
    with pytest.raises(HTTPException) as exc:
        await call(env.u)
    assert exc.value.status_code == 404


async def test_categories_and_details(env):
    out = await dc.list_categories(current_user=env.u)
    assert (out["total_domains"], out["total_sources"]) == (3, 1)
    assert env.cache.keys == ["cache:admin:dns_filter:categories_stats"]
    out = await dc.get_category_details(
        category=DomainCategory.MALWARE, current_user=env.u
    )
    assert out["domain_count"] == 150
    assert len(out["sample_domains"]) == 100
    assert out["sample_domains"][0] == "d000.example"


async def test_refresh_category_reapplies_on_any_success(env):
    out = await dc.refresh_category(category=DomainCategory.MALWARE, current_user=env.u)
    assert [r["source_id"] for r in out["results"]] == ["s1", "s2"]
    assert env.mgr.reapplied == 1
    env.mgr.refresh_ok = {}
    await dc.refresh_category(category=DomainCategory.MALWARE, current_user=env.u)
    assert env.mgr.reapplied == 1


async def test_policy_crud_and_templates(env):
    u = env.u
    assert (await dc.list_policies(include_templates=False, current_user=u))[
        "total"
    ] == 1
    assert (await dc.list_policy_templates(current_user=u))["templates"][0][
        "policy_id"
    ] == "t1"
    out = await dc.create_policy(request=object(), current_user=u)
    assert out["policy"]["by"] == "admin"
    out = await dc.create_policy_from_kids_preset(
        request=dc.CreateKidsPresetRequest(zone_id="kids", policy_name="Kids"),
        current_user=u,
    )
    assert out["missing_recommendations"] == ["nrd_source"]
    req = dc.CreateFromTemplateRequest(template_id="tpl", name="Mine")
    assert (await dc.create_policy_from_template(request=req, current_user=u))[
        "policy"
    ]["name"] == "Mine"
    env.mgr.value_error = True
    with pytest.raises(HTTPException) as exc:
        await dc.create_policy_from_template(request=req, current_user=u)
    assert exc.value.status_code == 422
    env.mgr.value_error = False
    assert (await dc.get_policy(policy_id="p", current_user=u))["policy"][
        "policy_id"
    ] == "p"
    assert (
        "updated"
        in (await dc.update_policy(policy_id="p", request=object(), current_user=u))[
            "message"
        ]
    )
    assert (await dc.delete_policy(policy_id="p", current_user=u)).status_code == 204


async def test_raw_policy_template_assignment_reports_validation_error(
    env, monkeypatch
):
    detail = "Create a policy from this template before assigning it."
    assign = AsyncMock(side_effect=ValidationError(detail))
    monkeypatch.setattr(env.mgr, "assign_policy", assign)
    request = PolicyAssignmentCreate(
        policy_id="template_child_safe", scope=PolicyAssignmentScope.ROLE, role="child"
    )

    with pytest.raises(HTTPException) as exc:
        await dc.create_policy_assignment(request=request, current_user=env.u)

    assert exc.value.status_code == 422
    assert exc.value.detail["message"] == detail
    assign.assert_awaited_once_with(request, created_by=env.u.username)


async def test_assignments(env, monkeypatch):
    u = env.u
    out = await dc.list_policy_assignments(policy_id="p1", scope=None, current_user=u)
    assert out["assignments"][0]["policy_id"] == "p1"
    req = SimpleNamespace(scope=PolicyAssignmentScope.ZONE)
    out = await dc.create_policy_assignment(request=req, current_user=u)
    assert out["assignment"]["assignment_id"] == "a1"
    env.mgr.value_error = True
    with pytest.raises(HTTPException) as exc:
        await dc.create_policy_assignment(request=req, current_user=u)
    assert exc.value.status_code == 422
    env.mgr.value_error = False

    with pytest.raises(HTTPException) as exc:
        await dc.assign_policy_to_zone(
            zone_id="nope",
            policy_id="p",
            excluded_device_uuids=[],
            excluded_usernames=[],
            current_user=u,
        )
    assert exc.value.status_code == 404
    out = await dc.assign_policy_to_zone(
        zone_id="trusted",
        policy_id="p",
        excluded_device_uuids=["AA:BB:CC:DD:EE:01"],
        excluded_usernames=["bob"],
        current_user=u,
    )
    zone_req = env.mgr.assigned[-1]
    assert (zone_req.zone_id, zone_req.excluded_usernames) == ("trusted", ["bob"])
    assert [k.lower() for k in zone_req.excluded_device_uuids] == ["aa:bb:cc:dd:ee:01"]

    with pytest.raises(HTTPException) as exc:
        await dc.assign_policy_to_device(
            device_uuid="AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE",
            policy_id="p",
            current_user=u,
        )
    assert exc.value.status_code == 404
    await env.db.set(
        DatabaseKeys.device_uuid_key("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
        {"mac_address": "x"},
    )
    await dc.assign_policy_to_device(
        device_uuid="AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE",
        policy_id="p",
        current_user=u,
    )
    assert env.mgr.assigned[-1].scope == PolicyAssignmentScope.DEVICE

    with pytest.raises(HTTPException) as exc:
        await dc.assign_policy_to_user(
            username="kid", policy_id="p", excluded_device_uuids=[], current_user=u
        )
    assert exc.value.status_code == 404
    env.users["kid"] = {"username": "kid"}
    await dc.assign_policy_to_user(
        username="kid", policy_id="p", excluded_device_uuids=[], current_user=u
    )
    assert env.mgr.assigned[-1].username == "kid"

    roles_mod = module("api.auth.roles")
    roles = {"child": object()}

    async def get_role(slug):
        return roles.get(slug)

    monkeypatch.setattr(roles_mod.role_store, "get_role", get_role, raising=False)
    with pytest.raises(HTTPException) as exc:
        await dc.assign_policy_to_role(
            slug="adult",
            policy_id="p",
            excluded_device_uuids=[],
            excluded_usernames=[],
            current_user=u,
        )
    assert exc.value.status_code == 404
    await dc.assign_policy_to_role(
        slug="child",
        policy_id="p",
        excluded_device_uuids=[],
        excluded_usernames=[],
        current_user=u,
    )
    assert env.mgr.assigned[-1].role == "child"

    env.mgr.value_error = True
    for call in (
        dc.assign_policy_to_zone(
            zone_id="trusted",
            policy_id="p",
            excluded_device_uuids=[],
            excluded_usernames=[],
            current_user=u,
        ),
        dc.assign_policy_to_device(
            device_uuid="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            policy_id="p",
            current_user=u,
        ),
        dc.assign_policy_to_user(
            username="kid", policy_id="p", excluded_device_uuids=[], current_user=u
        ),
        dc.assign_policy_to_role(
            slug="child",
            policy_id="p",
            excluded_device_uuids=[],
            excluded_usernames=[],
            current_user=u,
        ),
    ):
        with pytest.raises(HTTPException) as exc:
            await call
        assert exc.value.status_code == 422
    env.mgr.value_error = False
    assert (
        await dc.delete_policy_assignment(assignment_id="a1", current_user=u)
    ).status_code == 204


async def test_effective_policy_completes_device_context(env, monkeypatch):
    mac = "aa:bb:cc:dd:ee:ff"
    await env.db.set(DatabaseKeys.device_uuid_key("dev-9"), {"mac_address": mac})

    async def get_owner(m):
        return ("kid", "uuid")

    monkeypatch.setattr(
        module("api.devices.ownership").device_ownership_manager,
        "get_device_owner",
        get_owner,
        raising=False,
    )
    out = await dc.get_effective_policy(
        zone_id=None,
        device_uuid="DEV-9",
        username=None,
        role="child",
        current_user=env.u,
    )
    assert out["effective_policy"] == {"zone_id": "kids", "username": "kid"}
    assert env.mgr.resolved[-1] == ("kids", "DEV-9", "kid", ["child"])


async def test_complete_context_without_mac_and_on_error(env, monkeypatch):
    assert await dc._complete_device_context("nope", None, None) == (None, None)

    async def broken(key, default=None):
        raise RuntimeError("redis down")

    monkeypatch.setattr(env.db, "get", broken)
    assert await dc._complete_device_context("x", "z", None) == ("z", None)
    out = await dc.get_effective_policy(
        zone_id="z", device_uuid=None, username="u", role=None, current_user=env.u
    )
    assert out["effective_policy"]["zone_id"] == "z"
    assert env.mgr.resolved[-1][3] is None


async def test_enhanced_lookup(env, monkeypatch):
    statuses = [
        (RateLimitStatus.ALLOWED, {}),
        (RateLimitStatus.ALLOWED, {}),
        (RateLimitStatus.LIMITED, {"reset_at": time.time() + 4}),
    ]

    async def check_rate_limit(identifier, max_requests, window_seconds):
        return statuses.pop(0)

    monkeypatch.setattr(dc.redis_rate_limiter, "check_rate_limit", check_rate_limit)
    verdicts = [
        SimpleNamespace(
            domain="bad.example",
            blocked=True,
            whitelisted=False,
            source="category:malware",
            matched_entry="bad.example",
            per_zone={},
            note=None,
        ),
        SimpleNamespace(
            domain="ok.example",
            blocked=False,
            whitelisted=False,
            source=None,
            matched_entry=None,
            per_zone=None,
            note="x",
        ),
    ]

    async def explain(domain, zone_id, device_uuid, username):
        return verdicts.pop(0)

    monkeypatch.setattr(
        module("api.network.dns_filter.domain_lookup"), "explain_domain", explain
    )
    kw = {"zone_id": None, "device_uuid": None, "username": None, "current_user": env.u}
    out = await dc.enhanced_domain_lookup(domain="bad.example", **kw)
    assert out["result"]["category"] == "malware"
    assert out["result"]["action"] == "block"
    out = await dc.enhanced_domain_lookup(domain="ok.example", **kw)
    assert (out["result"]["source"], out["result"]["category"]) == ("no_match", None)
    with pytest.raises(HTTPException) as exc:
        await dc.enhanced_domain_lookup(domain="ok.example", **kw)
    assert exc.value.status_code == 429
    assert int(exc.value.headers["Retry-After"]) >= 1


async def test_statistics(env):
    assert (await dc.get_category_statistics(current_user=env.u))["statistics"][
        "total_domains"
    ] == 3
    assert (await dc.get_policy_statistics(current_user=env.u))["statistics"] == {
        "total_policies": 2
    }


async def test_p2p_block(env, monkeypatch):
    net = SimpleNamespace(
        P2P_BLOCK_ENABLED=False, P2P_BLOCK_TCP_PORTS="6881", P2P_BLOCK_UDP_PORTS="6881"
    )
    config_mod = module("api.core.config")
    monkeypatch.setattr(config_mod, "get_config", lambda: SimpleNamespace(network=net))
    written = {}
    monkeypatch.setattr(
        config_mod, "_set_system_value", lambda k, v: written.__setitem__(k, v)
    )

    async def admin_ok():
        return False

    monkeypatch.setattr(module("api.core.admin_state"), "is_admin_configured", admin_ok)
    applied = []

    async def apply_p2p_block(admin_configured):
        applied.append(admin_configured)
        return {"ok": True}

    monkeypatch.setattr(
        module("api.network.p2p_block").p2p_block_manager,
        "apply_p2p_block",
        apply_p2p_block,
        raising=False,
    )
    out = await dc.get_p2p_block_status(current_user=env.u)
    assert out["data"]["enabled"] is False
    out = await dc.update_p2p_block(
        body=dc.P2PBlockConfigRequest(enabled=True), current_user=env.u
    )
    assert written == {"P2P_BLOCK_ENABLED": "true"}
    assert out["data"] == {
        "enabled": True,
        "tcp_ports": "6881",
        "udp_ports": "6881",
        "last_apply": {"ok": True},
    }
    assert applied == [False]


async def test_assign_policy_to_device_without_certificate(env):
    u = env.u
    with pytest.raises(HTTPException) as exc:
        await dc.assign_policy_to_device(
            device_uuid="AA-BB-CC-DD-EE-02", policy_id="p", current_user=u
        )
    assert exc.value.status_code == 404

    await env.db.set(DatabaseKeys.device_info_key("aa:bb:cc:dd:ee:02"), {"ip": "x"})
    await dc.assign_policy_to_device(
        device_uuid="AA-BB-CC-DD-EE-02", policy_id="p", current_user=u
    )
    request = env.mgr.assigned[-1]
    assert request.scope == PolicyAssignmentScope.DEVICE
    assert request.device_uuid == "aa:bb:cc:dd:ee:02"

    with pytest.raises(HTTPException) as exc:
        await dc.assign_policy_to_device(
            device_uuid="not-a-device", policy_id="p", current_user=u
        )
    assert exc.value.status_code == 422
