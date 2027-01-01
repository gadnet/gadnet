from __future__ import annotations

from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import admin_user, patch_audit, patch_cache
from fastapi import HTTPException

import api.admin.routes.dns_conditional as dcond


class Obj(SimpleNamespace):
    def model_dump(self, mode=None):
        return dict(vars(self))


RULE = {"mode": "triggered", "usernames": [], "device_ids": [], "zone_ids": []}


class FakeConditional:
    def __init__(self):
        self.found = True
        self.fail: Exception | None = None
        self.enforcement_is_remote = False
        self.activations: list = []
        self.after_trigger: list | None = None
        self.fixed = True

    def _maybe_fail(self):
        if self.fail is not None:
            raise self.fail

    async def get_rules(self):
        self._maybe_fail()
        return [Obj(rule_id="r1")]

    async def create_rule(self, data):
        self._maybe_fail()
        return Obj(rule_id="new")

    async def get_rule(self, rule_id):
        return Obj(**RULE | {"rule_id": rule_id}) if self.found else None

    async def update_rule(self, rule_id, data):
        self._maybe_fail()
        return Obj(rule_id=rule_id) if self.found else None

    async def delete_rule(self, rule_id):
        self._maybe_fail()
        return self.found

    def get_presets(self):
        return [{"name": "gaming"}]

    async def create_from_preset(self, name, *, usernames, device_ids):
        self._maybe_fail()
        self.scope = (usernames, device_ids)
        return Obj(rule_id="p-" + name) if self.found else None

    async def get_active_activations(self):
        self._maybe_fail()
        return list(self.activations)

    async def activate_rule(self, rule_id, zone_id, trigger, source):
        self._maybe_fail()
        return Obj(activation_id="a1", zone_id=zone_id) if self.found else None

    async def deactivate(self, activation_id):
        self._maybe_fail()
        return self.found

    async def get_activation_log(self, limit, offset):
        self._maybe_fail()
        return [{"rule_id": "r1"}]

    async def get_statistics(self):
        self._maybe_fail()
        return {"rules": 1}

    async def get_health(self):
        self._maybe_fail()
        return {"log_queries": True}

    async def _ensure_log_queries_enabled(self):
        self._maybe_fail()
        return self.fixed

    async def check_trigger(self, domain, ip):
        self._maybe_fail()
        if self.after_trigger is not None:
            self.activations = self.after_trigger


@pytest.fixture
def env(monkeypatch):
    mgr = FakeConditional()
    monkeypatch.setattr(dcond, "conditional_block_manager", mgr)
    patch_audit(monkeypatch)
    cache = patch_cache(monkeypatch)
    return SimpleNamespace(mgr=mgr, cache=cache, u=admin_user())


def _create(trigger=("game.example",), blocked=("chat.example",)):
    return SimpleNamespace(trigger_domains=list(trigger), blocked_domains=list(blocked))


async def test_list_rules_and_failure(env):
    out = await dcond.list_conditional_rules(current_user=env.u)
    assert out == {"rules": [{"rule_id": "r1"}], "total": 1}
    env.mgr.fail = RuntimeError("redis")
    with pytest.raises(HTTPException) as exc:
        await dcond.list_conditional_rules(current_user=env.u)
    assert exc.value.status_code == 500


async def test_create_rule_paths(env):
    out = await dcond.create_conditional_rule(data=_create(), current_user=env.u)
    assert out["rule"] == {"rule_id": "new"}
    for data in (_create(trigger=()), _create(blocked=())):
        with pytest.raises(HTTPException) as exc:
            await dcond.create_conditional_rule(data=data, current_user=env.u)
        assert exc.value.status_code == 422
    env.mgr.fail = ValueError("duplicate trigger")
    with pytest.raises(HTTPException) as exc:
        await dcond.create_conditional_rule(data=_create(), current_user=env.u)
    assert exc.value.status_code == 422
    assert exc.value.detail["message"] == "duplicate trigger"
    env.mgr.fail = RuntimeError("boom")
    with pytest.raises(HTTPException) as exc:
        await dcond.create_conditional_rule(data=_create(), current_user=env.u)
    assert exc.value.status_code == 500


async def test_get_update_delete_rule(env):
    u = env.u
    assert (await dcond.get_conditional_rule("r9", current_user=u))["rule"][
        "rule_id"
    ] == "r9"
    out = await dcond.update_conditional_rule(
        rule_id="r9", data=object(), current_user=u
    )
    assert out["rule"]["rule_id"] == "r9"
    resp = await dcond.delete_conditional_rule(rule_id="r9", current_user=u)
    assert resp.status_code == 204

    env.mgr.found = False
    for call in (
        dcond.get_conditional_rule("r9", current_user=u),
        dcond.update_conditional_rule(rule_id="r9", data=object(), current_user=u),
        dcond.delete_conditional_rule(rule_id="r9", current_user=u),
    ):
        with pytest.raises(HTTPException) as exc:
            await call
        assert exc.value.status_code == 404

    env.mgr.found = True
    env.mgr.fail = ValueError("bad window")
    with pytest.raises(HTTPException) as exc:
        await dcond.update_conditional_rule(rule_id="r9", data=object(), current_user=u)
    assert exc.value.status_code == 422
    env.mgr.fail = RuntimeError("x")
    for call in (
        dcond.update_conditional_rule(rule_id="r9", data=object(), current_user=u),
        dcond.delete_conditional_rule(rule_id="r9", current_user=u),
    ):
        with pytest.raises(HTTPException) as exc:
            await call
        assert exc.value.status_code == 500


async def test_presets(env):
    u = env.u
    assert (await dcond.list_presets(current_user=u)) == {
        "presets": [{"name": "gaming"}]
    }
    out = await dcond.create_from_preset(
        preset_name="gaming", scope=None, current_user=u
    )
    assert out["rule"]["rule_id"] == "p-gaming"
    env.mgr.found = False
    with pytest.raises(HTTPException) as exc:
        await dcond.create_from_preset(preset_name="nope", scope=None, current_user=u)
    assert exc.value.status_code == 404
    env.mgr.fail = RuntimeError("x")
    with pytest.raises(HTTPException) as exc:
        await dcond.create_from_preset(preset_name="nope", scope=None, current_user=u)
    assert exc.value.status_code == 500


async def test_preset_for_one_person(env):
    scope = dcond.ConditionalPresetScope(usernames=["anna"])
    await dcond.create_from_preset(
        preset_name="gaming", scope=scope, current_user=env.u
    )
    assert env.mgr.scope == (["anna"], [])
    env.mgr.fail = ValueError("already created")
    with pytest.raises(HTTPException) as exc:
        await dcond.create_from_preset(
            preset_name="gaming", scope=scope, current_user=env.u
        )
    assert exc.value.status_code == 422


async def test_manual_activation_of_a_rule_for_everyone_asks_for_whom(env):
    with pytest.raises(HTTPException) as exc:
        await dcond.manual_activate(rule_id="r1", zone_id="default", current_user=env.u)
    assert exc.value.status_code == 422


async def test_activations(env):
    u = env.u
    env.mgr.activations = [Obj(activation_id="a0")]
    out = await dcond.list_activations(current_user=u)
    assert out["total"] == 1
    out = await dcond.manual_activate(rule_id="r1", zone_id="kids", current_user=u)
    assert out["activation"] == {"activation_id": "a1", "zone_id": "kids"}
    out = await dcond.manual_deactivate(activation_id="a1", current_user=u)
    assert out["activation_id"] == "a1"

    env.mgr.found = False
    with pytest.raises(HTTPException) as exc:
        await dcond.manual_activate(rule_id="r1", zone_id="kids", current_user=u)
    assert exc.value.status_code == 404
    with pytest.raises(HTTPException) as exc:
        await dcond.manual_deactivate(activation_id="a1", current_user=u)
    assert exc.value.status_code == 404

    env.mgr.fail = RuntimeError("x")
    for call in (
        dcond.list_activations(current_user=u),
        dcond.manual_activate(rule_id="r1", zone_id="kids", current_user=u),
        dcond.manual_deactivate(activation_id="a1", current_user=u),
    ):
        with pytest.raises(HTTPException) as exc:
            await call
        assert exc.value.status_code == 500


async def test_manual_activate_remote_enforcement_detail_survives(env):
    env.mgr.found = False
    env.mgr.enforcement_is_remote = True
    with pytest.raises(HTTPException) as exc:
        await dcond.manual_activate(rule_id="r1", zone_id="kids", current_user=env.u)
    assert exc.value.status_code == 500
    assert "gadnet-enforcer" in str(exc.value.detail)


async def test_manual_deactivate_remote_confirmation_failure_is_503(env):
    from api.network.dns_filter.enforcement_control import DeactivationUnconfirmedError

    env.mgr.fail = DeactivationUnconfirmedError("timeout")
    with pytest.raises(HTTPException) as exc:
        await dcond.manual_deactivate(activation_id="a1", current_user=env.u)
    assert exc.value.status_code == 503
    assert "gadnet-enforcer" in str(exc.value.detail)


async def test_log_statistics_health(env):
    u = env.u
    out = await dcond.get_activation_log(limit=10, offset=5, current_user=u)
    assert out == {"log": [{"rule_id": "r1"}], "total": 1, "limit": 10, "offset": 5}
    assert (await dcond.get_conditional_statistics(current_user=u)) == {
        "statistics": {"rules": 1},
        "health": {"log_queries": True},
    }
    assert await dcond.get_conditional_health(current_user=u) == {"log_queries": True}
    out = await dcond.fix_conditional_health(current_user=u)
    assert out["fixed"] is True and "enabled" in out["message"]
    env.mgr.fixed = False
    out = await dcond.fix_conditional_health(current_user=u)
    assert out["message"] == "Could not auto-fix prerequisites"

    env.mgr.fail = RuntimeError("x")
    for call in (
        dcond.get_activation_log(limit=10, offset=0, current_user=u),
        dcond.get_conditional_statistics(current_user=u),
        dcond.get_conditional_health(current_user=u),
        dcond.fix_conditional_health(current_user=u),
    ):
        with pytest.raises(HTTPException) as exc:
            await call
        assert exc.value.status_code == 500


async def test_trigger_simulation(env):
    u = env.u
    with pytest.raises(HTTPException) as exc:
        await dcond.test_trigger(
            domain="game.example", source_ip="not-ip", current_user=u
        )
    assert exc.value.status_code == 422
    with pytest.raises(HTTPException) as exc:
        await dcond.test_trigger(
            domain="localhost", source_ip="10.0.0.2", current_user=u
        )
    assert exc.value.status_code == 422

    out = await dcond.test_trigger(
        domain="game.example", source_ip="10.0.0.2", current_user=u
    )
    assert out["new_activations"] == [] and out["activations_extended"] is False
    assert out["message"].startswith("No matching rules")

    env.mgr.after_trigger = [Obj(activation_id="a5")]
    out = await dcond.test_trigger(
        domain="game.example", source_ip="10.0.0.2", current_user=u
    )
    assert out["new_activations"] == [{"activation_id": "a5"}]
    assert "1 new activation" in out["message"]

    out = await dcond.test_trigger(
        domain="game.example", source_ip="10.0.0.2", current_user=u
    )
    assert out["activations_extended"] is True
    assert "extended" in out["message"]

    env.mgr.fail = RuntimeError("x")
    with pytest.raises(HTTPException) as exc:
        await dcond.test_trigger(
            domain="game.example", source_ip="10.0.0.2", current_user=u
        )
    assert exc.value.status_code == 500
