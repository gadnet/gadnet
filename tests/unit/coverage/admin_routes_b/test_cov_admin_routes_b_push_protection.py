from __future__ import annotations

from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import MemoryDb, admin_user, module, patch_audit
from fastapi import HTTPException

import api.admin.routes.push_protection as pp
from api.detection.models import PushProtectionRule
from api.infrastructure.notifications.dispatch import SUBSCRIPTION_PREFIX


class PushDb(MemoryDb):
    def __init__(self):
        super().__init__()
        self.fail_scan = False
        self.fail_get = False
        self.fail_set = False

    async def scan(self, cursor=0, match="*", count=100):
        if self.fail_scan:
            raise ConnectionError("down")
        return await super().scan(cursor, match, count)

    async def get(self, key, default=None):
        if self.fail_get:
            raise ConnectionError("down")
        return await super().get(key, default)

    async def set(self, key, value, expire=None, *, durable=True):
        if self.fail_set:
            raise ConnectionError("down")
        return await super().set(key, value, expire)


@pytest.fixture
def env(monkeypatch):
    db = PushDb()
    monkeypatch.setattr(pp, "_get_db", lambda: db)
    audit = patch_audit(monkeypatch, pp)
    notif = module("api.browser.notifications")
    users = {
        "u-admin": {"username": "admin", "roles": ["admin"], "user_uuid": "u-admin"},
        "u-kid": {"username": "kid", "roles": ["user"], "user_uuid": "u-kid"},
    }

    async def active_users(_db):
        return users

    monkeypatch.setattr(notif, "active_users", active_users)
    monkeypatch.setattr(notif, "is_admin", lambda row: "admin" in row.get("roles", []))
    sessions = [
        {
            "session_id": "s1",
            "username": "kid",
            "device_label": "PC",
            "user_uuid": "u-kid",
        }
    ]

    async def devices(_db, predicate):
        return [s for s in sessions if predicate(s)]

    async def pending(_db, session):
        return [1, 2]

    monkeypatch.setattr(notif, "devices", devices)
    monkeypatch.setattr(notif, "pending", pending)
    monkeypatch.setattr(notif, "enabled", lambda: True)
    native = {"count": 0, "fail": False}

    async def enqueue_native(_db, **kwargs):
        if native["fail"]:
            raise RuntimeError("inbox down")
        return native["count"]

    monkeypatch.setattr(notif, "enqueue_native", enqueue_native)
    keys = {"value": [], "guest": [], "fail": False}

    async def collect(_db, predicate=None):
        if keys["fail"]:
            raise ConnectionError("scan failed")
        return keys["guest"] if predicate is not None else keys["value"]

    monkeypatch.setattr(pp, "collect_subscription_keys", collect)

    async def admin_only(_db):
        return lambda data: data.get("admin", False)

    monkeypatch.setattr(pp, "admin_only", admin_only)
    pushed = []

    async def enqueue_push(_db, **kwargs):
        pushed.append(kwargs)

    monkeypatch.setattr(pp, "enqueue_push", enqueue_push)
    monkeypatch.setattr(pp, "get_faq_page_path", lambda: "/faq/")
    return SimpleNamespace(
        db=db,
        audit=audit,
        users=users,
        sessions=sessions,
        native=native,
        keys=keys,
        pushed=pushed,
        u=admin_user(),
        notif=notif,
    )


async def test_recipients_and_native_devices(env):
    out = await pp.notification_recipients()
    assert {r["username"]: r["admin"] for r in out["users"]} == {
        "admin": True,
        "kid": False,
    }
    await env.db.set(
        "browser:notification_device:s1", {"last_seen_at": "t1", "displayed": 3}
    )
    out = await pp.native_notification_devices()
    assert out["devices"] == [
        {
            "username": "kid",
            "label": "PC",
            "last_seen_at": "t1",
            "last_displayed_at": None,
            "displayed": 3,
            "pending": 2,
        }
    ]
    assert out["enabled"] is True


async def test_custom_notification_audiences(env, monkeypatch):
    seen = {}

    async def notify_targets(db, predicate, **kwargs):
        seen["matches"] = sorted(
            uid for uid, row in env.users.items() if predicate(row)
        )
        seen.update(kwargs)
        return len(seen["matches"])

    monkeypatch.setattr(
        module("api.infrastructure.notifications.dispatch"),
        "notify_targets",
        notify_targets,
    )
    out = await pp.send_custom_notification(
        pp.CustomNotification(
            audience="admins", level="alert", title="Hi", body="There"
        ),
        current_user=env.u,
        _csrf=True,
    )
    assert out == {"enqueued": 1}
    assert seen["matches"] == ["u-admin"] and seen["severity"] == "high"
    assert seen["admin_only_message"] is True
    await pp.send_custom_notification(
        pp.CustomNotification(audience="user", user_uuid="u-kid", title="T", body="B"),
        current_user=env.u,
        _csrf=True,
    )
    assert seen["matches"] == ["u-kid"]
    ev = env.audit.events("log_security_event")[-1]
    assert ev["details"]["recipient"] == "u-kid"
    await pp.send_custom_notification(
        pp.CustomNotification(audience="all", title="T", body="B"),
        current_user=env.u,
        _csrf=True,
    )
    assert seen["matches"] == ["u-admin", "u-kid"]

    with pytest.raises(HTTPException) as exc:
        await pp.send_custom_notification(
            pp.CustomNotification(
                audience="user", user_uuid="ghost", title="T", body="B"
            ),
            current_user=env.u,
            _csrf=True,
        )
    assert exc.value.status_code == 400
    with pytest.raises(HTTPException) as exc:
        await pp.send_custom_notification(
            pp.CustomNotification(audience="all", title="  ", body="B"),
            current_user=env.u,
            _csrf=True,
        )
    assert exc.value.status_code == 422


def test_job_ttl(monkeypatch):
    config_mod = module("api.core.config")
    monkeypatch.setattr(config_mod, "_get_system_value", lambda k, d=None: "10")
    assert pp._job_ttl() == 60
    monkeypatch.setattr(config_mod, "_get_system_value", lambda k, d=None: "oops")
    assert pp._job_ttl() == 3600


def test_decode_sub_id_rejects():
    with pytest.raises(HTTPException):
        pp._decode_sub_id("!!!")
    with pytest.raises(HTTPException):
        pp._decode_sub_id(pp._encode_sub_id("other:key"))


async def test_rules_crud(env, monkeypatch):
    rule = PushProtectionRule(rule_id="r1", name="Bank", trigger_domain="bank.example")
    out = await pp.create_rule(rule, current_user=env.u, _csrf=True)
    assert out.rule_id == "r1"
    assert await env.db.get("push_protection_rule:r1") == rule.model_dump()
    await env.db.set("push_protection_rule:empty", None)
    rules = await pp.get_rules(current_user=env.u)
    assert [r.rule_id for r in rules] == ["r1"]
    assert (await pp.delete_rule("r1", current_user=env.u, _csrf=True)).success is True
    assert not await env.db.exists("push_protection_rule:r1")
    assert env.audit.event_types() == [
        "admin_push_protection_rule_created",
        "admin_push_protection_rule_deleted",
    ]

    monkeypatch.setattr(module("api.routes.faq"), "available_topics", lambda: ["fraud"])
    bad = PushProtectionRule(name="X", trigger_domain="bank.example", help_topic="nope")
    with pytest.raises(HTTPException) as exc:
        await pp.create_rule(bad, current_user=env.u, _csrf=True)
    assert exc.value.status_code == 422
    ok = PushProtectionRule(name="X", trigger_domain="bank.example", help_topic="fraud")
    assert (
        await pp.create_rule(ok, current_user=env.u, _csrf=True)
    ).help_topic == "fraud"

    env.db.fail_scan = True
    with pytest.raises(HTTPException) as exc:
        await pp.get_rules(current_user=env.u)
    assert exc.value.status_code == 500


async def test_subscriptions_listing(env):
    key = f"{SUBSCRIPTION_PREFIX}u-admin:abcdef123456"
    await env.db.set(key, {"user_uuid": "u-admin", "client_ip": "10.0.0.2"})
    await env.db.set(f"{SUBSCRIPTION_PREFIX}u-kid:gone", None)
    await env.db.set(
        "push_delivery:u-admin:abcdef123456",
        {"outcome": "accepted", "status": 201, "at": "now"},
    )
    out = await pp.get_subscriptions(current_user=env.u)
    assert len(out) == 1
    row = out[0]
    assert row["endpoint_hash"] == "abcdef12..."
    assert (row["last_delivery_outcome"], row["last_delivery_status"]) == (
        "accepted",
        201,
    )
    assert pp._decode_sub_id(row["sub_id"]) == key

    assert (
        await pp.delete_subscription(row["sub_id"], current_user=env.u, _csrf=True)
    ).success
    assert not await env.db.exists(key)
    env.db.fail_scan = True
    with pytest.raises(HTTPException):
        await pp.get_subscriptions(current_user=env.u)


async def test_coverage_report(env, monkeypatch):
    config_mod = module("api.core.config")
    conf = {"ANOMALY_DETECTION_ENABLED": "false", "IPS_ENFORCEMENT_MODE": "off"}
    monkeypatch.setattr(
        config_mod, "_get_system_value", lambda k, d=None: conf.get(k, d)
    )
    monkeypatch.setattr(config_mod, "get_webpush_page_path", lambda: "/push/")

    async def no_admins(_db):
        return set()

    dispatch_mod = module("api.infrastructure.notifications.dispatch")
    monkeypatch.setattr(dispatch_mod, "active_admin_uuids", no_admins)
    out = await pp.get_push_coverage(current_user=env.u)
    assert (out.reachable, out.detection_enabled, out.warning) == (False, False, "")

    from api.infrastructure.notifications.push_worker import PUSH_LAST_PRUNE_KEY

    await env.db.set(PUSH_LAST_PRUNE_KEY, {"at": "2026-10-01"})
    out = await pp.get_push_coverage(current_user=env.u)
    assert "registration was removed" in out.warning
    assert out.last_prune_at == "2026-10-01"

    conf["ANOMALY_DETECTION_ENABLED"] = "true"
    env.keys["fail"] = True
    out = await pp.get_push_coverage(current_user=env.u)
    assert out.detection_enabled is True and "nobody will be told" in out.warning

    async def kid_admin(_db):
        return {"u-kid"}

    monkeypatch.setattr(dispatch_mod, "active_admin_uuids", kid_admin)
    env.keys["fail"] = False
    out = await pp.get_push_coverage(current_user=env.u)
    assert (out.native_devices, out.reachable, out.warning) == (1, True, "")


async def test_coverage_report_degrades_on_errors(env, monkeypatch):
    config_mod = module("api.core.config")

    def broken(k, d=None):
        raise RuntimeError("conf unreadable")

    monkeypatch.setattr(config_mod, "_get_system_value", broken)
    monkeypatch.setattr(config_mod, "get_webpush_page_path", lambda: "/push/")

    async def fail(_db):
        raise RuntimeError("x")

    monkeypatch.setattr(
        module("api.infrastructure.notifications.dispatch"), "active_admin_uuids", fail
    )
    env.db.fail_get = True
    out = await pp.get_push_coverage(current_user=env.u)
    assert (out.subscriptions, out.native_devices, out.detection_enabled) == (
        0,
        0,
        False,
    )


async def test_test_notification_no_targets(env):
    env.keys["guest"] = ["g1", "g2"]
    out = await pp.send_test_notification(current_user=env.u, _csrf=True)
    assert (out.enqueued, out.reason, out.guest_subscriptions) == (
        0,
        "no_admin_subscriptions",
        2,
    )
    env.native["count"] = 2
    out = await pp.send_test_notification(current_user=env.u, _csrf=True)
    assert (out.enqueued, out.native_enqueued) == (2, 2)
    assert env.pushed == []


async def test_test_notification_with_targets(env):
    env.keys["value"] = ["push_subscription:a:1"]
    env.native["fail"] = True
    out = await pp.send_test_notification(current_user=env.u, _csrf=True)
    assert (out.enqueued, out.web_enqueued, out.native_enqueued) == (1, 1, 0)
    assert out.job_id
    assert await env.db.get(f"push_job:{out.job_id}") == {"enqueued": 1, "results": []}
    assert env.pushed[0]["job_id"] == out.job_id
    env.db.fail_set = True
    out = await pp.send_test_notification(current_user=env.u, _csrf=True)
    assert out.web_enqueued == 1
    env.keys["fail"] = True
    with pytest.raises(HTTPException) as exc:
        await pp.send_test_notification(current_user=env.u, _csrf=True)
    assert exc.value.status_code == 500


async def test_job_status(env):
    await env.db.set(
        "push_job:j1",
        {
            "enqueued": 4,
            "results": [
                {
                    "sub_key": "push_subscription:a:1",
                    "outcome": "accepted",
                    "status": 201,
                },
                {"sub_key": "push_subscription:a:1", "outcome": "displayed"},
                {
                    "sub_key": "push_subscription:b:2",
                    "outcome": "failed",
                    "status": 410,
                },
                {"sub_key": "", "outcome": "weird"},
                "garbage",
            ],
        },
    )
    out = await pp.get_test_notification_status("j1", current_user=env.u)
    assert (out.displayed, out.failed, out.accepted, out.pending) == (1, 1, 0, 1)
    assert out.results[-1].sub_id == ""
    empty = await pp.get_test_notification_status("none", current_user=env.u)
    assert empty.enqueued == 0
    env.db.fail_get = True
    with pytest.raises(HTTPException):
        await pp.get_test_notification_status("j1", current_user=env.u)
