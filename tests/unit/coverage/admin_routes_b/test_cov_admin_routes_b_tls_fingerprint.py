from __future__ import annotations

import time
from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import admin_user, module, patch_audit
from fastapi import HTTPException

import api.admin.routes.tls_fingerprint as tf
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus


class Obj(SimpleNamespace):
    def model_dump(self, mode=None):
        return dict(vars(self))


class FakeTLSManager:
    def __init__(self):
        self.found = True
        self.listed = None

    async def list_entries(self, **kwargs):
        self.listed = kwargs
        return [Obj(entry_id="e1")], 1

    async def create_entry(self, data, created_by):
        return Obj(entry_id="e2", hash_value="a" * 32, by=created_by)

    async def bulk_create_entries(self, data):
        return {"created": 3, "skipped": 1}

    async def get_entry(self, entry_id):
        return Obj(entry_id=entry_id) if self.found else None

    async def update_entry(self, entry_id, data):
        return Obj(entry_id=entry_id) if self.found else None

    async def delete_entry(self, entry_id):
        return self.found

    async def list_feeds(self):
        return [Obj(feed_id="f1")]

    async def create_feed(self, data):
        return Obj(feed_id="f2", name="abuse.ch")

    async def update_feed(self, feed_id, data):
        return Obj(feed_id=feed_id) if self.found else None

    async def delete_feed(self, feed_id):
        return self.found

    async def get_zone_policy(self, zone_id):
        return Obj(zone_id=zone_id)

    async def update_zone_policy(self, zone_id, data):
        return Obj(zone_id=zone_id, updated=True)

    async def get_statistics(self):
        return Obj(entries=1)

    async def list_observed(self, limit):
        return [Obj(hash="h")] * min(limit, 2)

    async def get_blocked_log(self, limit):
        return [Obj(src="10.0.0.2")]


@pytest.fixture
def env(monkeypatch):
    mgr = FakeTLSManager()
    monkeypatch.setattr(tf, "tls_fingerprint_manager", mgr)
    statuses: list = []

    async def check(identifier, max_requests, window_seconds):
        return statuses.pop(0) if statuses else (RateLimitStatus.ALLOWED, {})

    monkeypatch.setattr(tf.redis_rate_limiter, "check_rate_limit", check)
    patch_audit(monkeypatch)
    capture = {"ok": True, "stopped": 0}

    class Backend:
        async def start(self, config=None):
            return capture["ok"]

        async def stop(self):
            capture["stopped"] += 1

    monkeypatch.setattr(tf, "tls_capture_backend", Backend())
    monkeypatch.setattr(
        tf, "tls_enforcer", SimpleNamespace(get_active_rules=lambda: [{"rule": 1}])
    )
    refresh = {"value": {"success": True, "added": 4}}

    async def refresh_feed(feed_id):
        return refresh["value"]

    monkeypatch.setattr(tf, "refresh_feed", refresh_feed)

    async def list_zones():
        return [SimpleNamespace(zone_id="trusted"), SimpleNamespace(zone_id="iot")]

    monkeypatch.setattr(
        module("api.network.zones.manager"),
        "zone_manager",
        SimpleNamespace(list_zones=list_zones),
    )
    return SimpleNamespace(
        mgr=mgr, statuses=statuses, capture=capture, refresh=refresh, u=admin_user()
    )


async def test_entries(env):
    u = env.u
    out = await tf.list_entries(
        page=2,
        per_page=10,
        action=None,
        fingerprint_type=None,
        zone_id="iot",
        search="x",
        current_user=u,
    )
    assert (out["total"], out["page"], out["data"]) == (1, 2, [{"entry_id": "e1"}])
    assert env.mgr.listed["zone_id"] == "iot"
    out = await tf.create_entry(data=object(), current_user=u)
    assert out["message"].endswith("a" * 16 + "...")
    out = await tf.bulk_create_entries(data=object(), current_user=u)
    assert out["data"] == {"created": 3, "skipped": 1}
    assert (await tf.get_entry(entry_id="e9", current_user=u))["data"][
        "entry_id"
    ] == "e9"
    assert (await tf.update_entry(entry_id="e9", data=object(), current_user=u))[
        "message"
    ] == "Entry updated"
    assert (await tf.delete_entry(entry_id="e9", current_user=u))["success"] is True


async def test_rate_limits(env):
    env.statuses.append((RateLimitStatus.LIMITED, {"reset_at": time.time() + 12}))
    with pytest.raises(HTTPException) as exc:
        await tf.bulk_create_entries(data=object(), current_user=env.u)
    assert exc.value.status_code == 429
    assert int(exc.value.headers["Retry-After"]) >= 1
    env.statuses.append((RateLimitStatus.LIMITED, {}))
    with pytest.raises(HTTPException) as exc:
        await tf.refresh_feed_endpoint(feed_id="f1", current_user=env.u)
    assert exc.value.status_code == 429


@pytest.mark.parametrize(
    "call",
    [
        lambda u: tf.get_entry(entry_id="x", current_user=u),
        lambda u: tf.update_entry(entry_id="x", data=object(), current_user=u),
        lambda u: tf.delete_entry(entry_id="x", current_user=u),
        lambda u: tf.update_feed(feed_id="x", data=object(), current_user=u),
        lambda u: tf.delete_feed(feed_id="x", current_user=u),
    ],
)
async def test_not_found(env, call):
    env.mgr.found = False
    with pytest.raises(HTTPException) as exc:
        await call(env.u)
    assert exc.value.status_code == 404


async def test_feeds(env):
    u = env.u
    assert (await tf.list_feeds(current_user=u))["total"] == 1
    assert (
        "abuse.ch" in (await tf.create_feed(data=object(), current_user=u))["message"]
    )
    assert (await tf.update_feed(feed_id="f1", data=object(), current_user=u))["data"][
        "feed_id"
    ] == "f1"
    assert (await tf.delete_feed(feed_id="f1", current_user=u))["success"] is True
    out = await tf.refresh_feed_endpoint(feed_id="f1", current_user=u)
    assert out["data"]["added"] == 4
    env.refresh["value"] = {"success": False, "errors": ["404"]}
    with pytest.raises(HTTPException) as exc:
        await tf.refresh_feed_endpoint(feed_id="f1", current_user=u)
    assert exc.value.status_code == 500


async def test_zone_policies_capture_and_reads(env):
    u = env.u
    out = await tf.list_zone_policies(current_user=u)
    assert [p["zone_id"] for p in out["data"]] == ["trusted", "iot"]
    assert (await tf.get_zone_policy(zone_id="iot", current_user=u))["data"] == {
        "zone_id": "iot"
    }
    assert (await tf.update_zone_policy(zone_id="iot", data=object(), current_user=u))[
        "data"
    ]["updated"] is True
    assert (await tf.start_capture(config=None, current_user=u))["success"] is True
    assert (await tf.stop_capture(current_user=u))["success"] is True
    assert env.capture["stopped"] == 1
    env.capture["ok"] = False
    with pytest.raises(HTTPException) as exc:
        await tf.start_capture(config=None, current_user=u)
    assert exc.value.status_code == 500
    assert (await tf.get_statistics(current_user=u))["data"] == {"entries": 1}
    assert (await tf.list_observed(limit=1, current_user=u))["total"] == 1
    assert (await tf.get_blocked_log(limit=5, current_user=u))["data"] == [
        {"src": "10.0.0.2"}
    ]
    assert (await tf.get_enforcer_rules(current_user=u))["total"] == 1
