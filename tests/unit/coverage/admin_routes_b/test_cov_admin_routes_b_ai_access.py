from __future__ import annotations

from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import admin_user, module, patch_audit
from fastapi import HTTPException

import api.admin.routes.ai_access as aa
from api.network.ai_access.models import AIAccessPolicy, AIAccessRuleInput


class FakeAIService:
    def __init__(self):
        self.policy = AIAccessPolicy()
        self.reconcile_error: Exception | None = None
        self.reconciled = 0
        self.upsert_error: Exception | None = None

    async def load_policy(self):
        return self.policy

    async def status(self):
        return {"applied": self.reconciled}

    async def reconcile(self, force):
        if self.reconcile_error:
            raise self.reconcile_error
        self.reconciled += 1

    async def upsert_rule(self, rule, username):
        if self.upsert_error:
            raise self.upsert_error
        rules = [r for r in self.policy.rules if r.key != rule.key] + [rule]
        self.policy = AIAccessPolicy(rules=rules)
        return self.policy

    async def delete_rule(self, rule_id, username):
        for rule in self.policy.rules:
            if rule.rule_id == rule_id:
                self.policy = AIAccessPolicy(
                    rules=[r for r in self.policy.rules if r is not rule]
                )
                return rule
        return None

    async def current_plan(self, now):
        from api.network.ai_access.catalog import load_catalog

        return self.policy, load_catalog(), "PLAN"


@pytest.fixture
def env(monkeypatch):
    svc = FakeAIService()
    monkeypatch.setattr(aa, "ai_service", svc)
    reapplies = []
    monkeypatch.setattr(aa, "schedule_dns_reapply", reapplies.append)
    invalidated = []
    monkeypatch.setattr(
        module("api.admin.pwa"),
        "invalidate_dashboard_cache",
        lambda panels=None: invalidated.append(panels),
    )
    audit = patch_audit(monkeypatch, aa)
    users = {"kid": {"username": "kid", "policy_roles": ["child"]}}

    async def get_user(name):
        return users.get(name)

    monkeypatch.setattr(aa, "get_user_by_username", get_user)

    async def list_zones():
        return [SimpleNamespace(zone_id="kids")]

    monkeypatch.setattr(
        module("api.network.zones.manager"),
        "zone_manager",
        SimpleNamespace(list_zones=list_zones),
    )
    roles = {"child"}

    async def exists(slug):
        return slug in roles

    monkeypatch.setattr(
        module("api.auth.roles.store").role_store, "exists", exists, raising=False
    )
    return SimpleNamespace(
        svc=svc,
        reapplies=reapplies,
        invalidated=invalidated,
        audit=audit,
        u=admin_user(),
    )


async def test_get_page_payload(env):
    out = await aa.get_ai_access(current_user=env.u)
    assert out["rules"] == []
    ids = [s["id"] for s in out["catalog"]["services"]]
    assert "chatgpt" in ids
    assert set(out["usage"]) == {"enabled", "retention_days"}


async def test_put_rule_and_delete(env):
    body = AIAccessRuleInput(
        scope="zone", target="kids", mode="allow_selected", services=["ChatGPT"]
    )
    out = await aa.put_ai_access_rule(body=body, current_user=env.u)
    assert out["rule"]["services"] == ["chatgpt"]
    assert env.reapplies == ["ai-access:zone:kids"]
    assert env.invalidated == [["ai_summary"]]
    ev = env.audit.events("log_security_event")[0]
    assert ev["details"]["scope"] == "zone" and ev["details"]["scheduled"] is False
    rule_id = out["rule"]["rule_id"]

    env.svc.reconcile_error = RuntimeError("unbound")
    out = await aa.delete_ai_access_rule(rule_id=rule_id, current_user=env.u)
    assert out["success"] is True
    assert env.reapplies[-1] == f"ai-access:delete:{rule_id}"
    with pytest.raises(HTTPException) as exc:
        await aa.delete_ai_access_rule(rule_id=rule_id, current_user=env.u)
    assert exc.value.status_code == 404


@pytest.mark.parametrize(
    "body",
    [
        AIAccessRuleInput(scope="all", target="x", mode="block_all"),
        AIAccessRuleInput(
            scope="all", mode="allow_selected", services=["not-a-service"]
        ),
        AIAccessRuleInput(scope="zone", target="ghost", mode="block_all"),
        AIAccessRuleInput(scope="role", target="teen", mode="block_all"),
        AIAccessRuleInput(scope="user", target="nobody", mode="block_all"),
    ],
)
async def test_put_rule_refusals(env, body):
    with pytest.raises(HTTPException) as exc:
        await aa.put_ai_access_rule(body=body, current_user=env.u)
    assert exc.value.status_code == 422
    assert env.svc.policy.rules == []


async def test_put_rule_accepts_known_role_user_and_store_errors(env):
    await aa.put_ai_access_rule(
        body=AIAccessRuleInput(scope="role", target="child", mode="block_all"),
        current_user=env.u,
    )
    await aa.put_ai_access_rule(
        body=AIAccessRuleInput(scope="user", target="kid", mode="allow_all"),
        current_user=env.u,
    )
    assert len(env.svc.policy.rules) == 2
    env.svc.upsert_error = ValueError("too many rules")
    with pytest.raises(HTTPException) as exc:
        await aa.put_ai_access_rule(
            body=AIAccessRuleInput(scope="all", mode="block_all"), current_user=env.u
        )
    assert exc.value.status_code == 422


async def test_preview(env, monkeypatch):
    seen = []

    def decide(plan, catalog, service_id, zone_id, roles, username, device_uuid):
        seen.append((plan, zone_id, tuple(roles), username, device_uuid))
        return service_id == "chatgpt", "r1" if service_id == "chatgpt" else None

    monkeypatch.setattr(aa, "decide", decide)
    out = await aa.preview_ai_access(
        zone_id="kids",
        username="kid",
        device_uuid="AA-BB-CC-DD-EE-FF",
        current_user=env.u,
    )
    assert out["roles"] == ["child"]
    chat = next(s for s in out["services"] if s["id"] == "chatgpt")
    assert chat == {"id": "chatgpt", "allowed": True, "rule_id": "r1"}
    assert seen[0][0] == "PLAN" and seen[0][4] == "aa:bb:cc:dd:ee:ff"

    with pytest.raises(HTTPException) as exc:
        await aa.preview_ai_access(
            zone_id=None, username=None, device_uuid="not a device", current_user=env.u
        )
    assert exc.value.status_code == 422
    with pytest.raises(HTTPException) as exc:
        await aa.preview_ai_access(
            zone_id=None, username="ghost", device_uuid=None, current_user=env.u
        )
    assert exc.value.status_code == 404


async def test_usage(env, monkeypatch):
    async def read(days):
        return [{"ip": "10.0.0.2", "service": "chatgpt", "requests": 3}], [
            {"day": "d"}
        ] * days

    attached = []

    async def attach(rows):
        attached.append(len(rows))

    monkeypatch.setattr(aa, "read_usage_with_daily", read)
    monkeypatch.setattr(aa, "attach_devices", attach)
    monkeypatch.setattr(
        aa, "summarise_usage", lambda rows: {"total": sum(r["requests"] for r in rows)}
    )
    monkeypatch.setattr(aa, "usage_enabled", lambda: True)
    out = await aa.ai_access_usage(days=3, current_user=env.u)
    assert (out["days"], out["summary"], attached) == (3, {"total": 3}, [1])
