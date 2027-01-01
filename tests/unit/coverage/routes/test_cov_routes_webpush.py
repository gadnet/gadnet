from __future__ import annotations

import hashlib
from types import SimpleNamespace

import pytest
from _cov_routes_helpers import AuditRecorder, FakeDB, PagedScanDB
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.core.database as core_db
import api.routes.webpush as wp
from api.auth.dependencies import (
    get_current_user_from_request,
    rate_limit_dependency,
)
from api.auth.models import User
from api.infrastructure.notifications import push_worker

EP = "https://fcm.googleapis.com/fcm/send/device-a"
EP2 = "https://fcm.googleapis.com/fcm/send/device-b"
KEYS = {"p256dh": "BPUB", "auth": "old-auth-secret"}
CSRF = "c" * 32


def _digest(endpoint: str) -> str:
    return hashlib.sha256(endpoint.encode()).hexdigest()


@pytest.fixture
def wp_env(monkeypatch):
    db = FakeDB()
    audit = AuditRecorder()
    state = SimpleNamespace(admin=True, unroutable=None, jobs=[])

    async def admin_configured():
        return state.admin

    async def keypair():
        return SimpleNamespace(public_b64url="VAPID-PUB")

    async def update_job(job_id, entry):
        state.jobs.append((job_id, entry))

    monkeypatch.setattr(core_db, "db", db)
    monkeypatch.setattr(wp, "is_admin_configured", admin_configured)
    monkeypatch.setattr(wp, "get_or_create_keypair", keypair)
    monkeypatch.setattr(wp, "audit_logger", audit)
    monkeypatch.setattr(
        push_worker, "push_endpoint_resolution_error", lambda url: state.unroutable
    )
    monkeypatch.setattr(push_worker, "_update_job", update_job)
    monkeypatch.setattr(push_worker, "_receipt_ttl", lambda: 900)

    app = FastAPI()
    app.include_router(wp.webpush_router)
    app.dependency_overrides[rate_limit_dependency] = lambda: None
    client = TestClient(app)
    yield SimpleNamespace(app=app, client=client, db=db, audit=audit, state=state)
    app.dependency_overrides.clear()


def _login(env, uuid="uuid-admin", username="admin"):
    user = User(
        uuid=uuid,
        username=username,
        full_name="Test User",
        email=f"{username}@example.com",
        hashed_password="x",
        roles=["admin"],
    )
    env.app.dependency_overrides[get_current_user_from_request] = lambda: user
    env.client.cookies.set("__Host-csrf_token", CSRF)
    return user


def _post(env, path, body, csrf=True, **kw):
    headers = {"X-CSRF-Token": CSRF} if csrf else {}
    return env.client.post(path, json=body, headers=headers, **kw)


def test_vapid_public_key_is_never_cached(wp_env):
    resp = wp_env.client.get("/api/v1/push/vapid-public-key")
    assert resp.status_code == 200
    assert resp.json() == {"public_key": "VAPID-PUB", "curve": "P-256"}
    assert resp.headers["cache-control"] == "no-store"


def test_subscribe_requires_a_session(wp_env):
    resp = _post(wp_env, "/api/v1/push/subscribe", {"endpoint": EP, "keys": KEYS})
    assert resp.status_code == 401
    assert wp_env.db.data == {}


def test_subscribe_requires_csrf(wp_env):
    _login(wp_env)
    resp = _post(
        wp_env, "/api/v1/push/subscribe", {"endpoint": EP, "keys": KEYS}, csrf=False
    )
    assert resp.status_code == 403
    resp = wp_env.client.post(
        "/api/v1/push/subscribe",
        json={"endpoint": EP, "keys": KEYS},
        headers={"X-CSRF-Token": "d" * 32},
    )
    assert resp.status_code == 403
    assert wp_env.db.data == {}


def test_subscribe_is_stage2_only(wp_env):
    _login(wp_env)
    wp_env.state.admin = False
    resp = _post(wp_env, "/api/v1/push/subscribe", {"endpoint": EP, "keys": KEYS})
    assert resp.status_code == 503
    assert "GAD-WEBPUSH-0001-STAGE1" in resp.text


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://fcm.googleapis.com/x",
        "https://127.0.0.1/x",
        "https://localhost/x",
        "https://evil.example.com/x",
        "https://user:pw@fcm.googleapis.com/x",
    ],
)
def test_subscribe_rejects_ssrf_endpoints_syntactically(wp_env, endpoint):
    _login(wp_env)
    resp = _post(wp_env, "/api/v1/push/subscribe", {"endpoint": endpoint, "keys": KEYS})
    assert resp.status_code == 422
    assert wp_env.db.data == {}


def test_subscribe_rejects_name_resolving_to_private_address(wp_env):
    _login(wp_env)
    wp_env.state.unroutable = "resolves to 10.0.0.1"
    resp = _post(wp_env, "/api/v1/push/subscribe", {"endpoint": EP, "keys": KEYS})
    assert resp.status_code == 400
    assert "GAD-WEBPUSH-0003-ENDPOINT" in resp.text
    assert wp_env.db.data == {}


def test_subscribe_persists_bound_record_and_audits(wp_env):
    _login(wp_env)
    resp = wp_env.client.post(
        "/api/v1/push/subscribe",
        json={"endpoint": EP, "keys": KEYS},
        headers={"X-CSRF-Token": CSRF, "User-Agent": "UA/1"},
    )
    assert resp.status_code == 201
    assert resp.json() == {"success": True, "subscription_id": _digest(EP)}
    key = f"push_subscription:uuid-admin:{_digest(EP)}"
    rec = wp_env.db.data[key]
    assert rec["endpoint"] == EP and rec["keys"] == KEYS
    assert rec["user_uuid"] == "uuid-admin"
    assert rec["user_agent"] == "UA/1"
    assert rec["vapid_public_key"] == "VAPID-PUB"
    assert wp_env.db.expiry[key] == 90 * 24 * 3600
    assert wp_env.audit.types() == ["webpush_subscription_created"]


def test_subscribe_survives_audit_failure_and_uses_supplied_ua(wp_env):
    _login(wp_env)
    wp_env.audit.fail = True
    resp = _post(
        wp_env,
        "/api/v1/push/subscribe",
        {"endpoint": EP, "keys": KEYS, "user_agent": "Given/2"},
    )
    assert resp.status_code == 201
    rec = next(iter(wp_env.db.data.values()))
    assert rec["user_agent"] == "Given/2"


def test_unsubscribe_removes_own_record_only(wp_env):
    _login(wp_env)
    _post(wp_env, "/api/v1/push/subscribe", {"endpoint": EP, "keys": KEYS})
    other_key = f"push_subscription:uuid-other:{_digest(EP2)}"
    wp_env.db.data[other_key] = {"endpoint": EP2}

    resp = _post(wp_env, "/api/v1/push/unsubscribe", {"endpoint": EP2})
    assert resp.status_code == 404
    assert "GAD-WEBPUSH-0002-NOTFOUND" in resp.text
    assert other_key in wp_env.db.data

    resp = _post(wp_env, "/api/v1/push/unsubscribe", {"endpoint": EP})
    assert resp.status_code == 200 and resp.json() == {"success": True}
    assert f"push_subscription:uuid-admin:{_digest(EP)}" not in wp_env.db.data
    assert "webpush_subscription_revoked" in wp_env.audit.types()


def test_unsubscribe_tolerates_audit_failure_and_requires_csrf(wp_env):
    _login(wp_env)
    _post(wp_env, "/api/v1/push/subscribe", {"endpoint": EP, "keys": KEYS})
    assert (
        _post(wp_env, "/api/v1/push/unsubscribe", {"endpoint": EP}, csrf=False)
    ).status_code == 403
    wp_env.audit.fail = True
    assert (
        _post(wp_env, "/api/v1/push/unsubscribe", {"endpoint": EP}).status_code == 200
    )


def test_guest_subscribe_mints_cookie_and_binds_to_it(wp_env):
    resp = wp_env.client.post(
        "/api/v1/push/subscribe-guest", json={"endpoint": EP, "keys": KEYS}
    )
    assert resp.status_code == 201
    guest = resp.cookies.get("guest_id")
    assert guest and guest.startswith("guest:")
    assert f"push_subscription:{guest}:{_digest(EP)}" in wp_env.db.data
    assert wp_env.audit.types() == ["webpush_guest_subscription_created"]


def test_guest_subscribe_reuses_valid_cookie_and_replaces_foreign_one(wp_env):
    wp_env.client.cookies.set("guest_id", "guest:fixed")
    resp = wp_env.client.post(
        "/api/v1/push/subscribe-guest", json={"endpoint": EP, "keys": KEYS}
    )
    assert resp.status_code == 201
    assert "guest_id" not in resp.cookies
    assert f"push_subscription:guest:fixed:{_digest(EP)}" in wp_env.db.data

    wp_env.client.cookies.set("guest_id", "uuid-admin")
    wp_env.audit.fail = True
    resp = wp_env.client.post(
        "/api/v1/push/subscribe-guest", json={"endpoint": EP2, "keys": KEYS}
    )
    assert resp.status_code == 201
    assert not any(
        k.startswith("push_subscription:uuid-admin:") for k in wp_env.db.data
    )


def test_guest_subscribe_is_stage2_only_and_rate_limited(wp_env, monkeypatch):
    wp_env.state.admin = False
    resp = wp_env.client.post(
        "/api/v1/push/subscribe-guest", json={"endpoint": EP, "keys": KEYS}
    )
    assert resp.status_code == 503

    import api.auth.dependencies as deps

    wp_env.state.admin = True
    wp_env.app.dependency_overrides.pop(rate_limit_dependency)
    limiter_db = FakeDB()
    limiter_db.data["rate_limit_ip:testclient"] = 10**6
    monkeypatch.setattr(deps, "db", limiter_db)
    resp = wp_env.client.post(
        "/api/v1/push/subscribe-guest", json={"endpoint": EP, "keys": KEYS}
    )
    assert resp.status_code == 429
    assert wp_env.db.data == {}


def test_client_error_is_audited_with_browser_details(wp_env):
    _login(wp_env)
    resp = _post(
        wp_env,
        "/api/v1/push/client-error",
        {"error_name": "AbortError", "is_brave": True, "browser": "Brave"},
    )
    assert resp.status_code == 202 and resp.json() == {"success": True}
    ev = wp_env.audit.events[0]
    assert ev["event_type"] == "webpush_client_error"
    assert ev["details"]["error_name"] == "AbortError"
    assert ev["details"]["is_brave"] is True


def test_client_error_needs_session_and_tolerates_audit_failure(wp_env):
    assert _post(wp_env, "/api/v1/push/client-error", {}).status_code == 401
    _login(wp_env)
    wp_env.audit.fail = True
    assert _post(wp_env, "/api/v1/push/client-error", {}).status_code == 202


def test_receipt_is_single_use_and_records_outcome(wp_env):
    sub_key = f"push_subscription:uuid-admin:{_digest(EP)}"
    wp_env.db.data["push_receipt:rcpt-12345"] = {
        "sub_key": sub_key,
        "job_id": "job-1",
        "sent_at": "2026-10-13T00:00:00+00:00",
    }
    body = {"receipt_id": "rcpt-12345", "outcome": "failed", "reason": "x" * 150}
    resp = wp_env.client.post("/api/v1/push/receipt", json=body)
    assert resp.status_code == 202 and resp.json() == {"success": True}
    assert "push_receipt:rcpt-12345" not in wp_env.db.data
    delivery = wp_env.db.data[push_worker._delivery_key(sub_key)]
    assert delivery["outcome"] == "failed"
    assert delivery["at"] == "2026-10-13T00:00:00+00:00"
    assert wp_env.db.expiry[push_worker._delivery_key(sub_key)] == 900
    assert wp_env.state.jobs == [
        ("job-1", {"sub_key": sub_key, "outcome": "failed", "status": None})
    ]
    resp = wp_env.client.post("/api/v1/push/receipt", json=body)
    assert resp.status_code == 202
    assert len(wp_env.state.jobs) == 1


def test_receipt_unknown_id_and_validation(wp_env):
    resp = wp_env.client.post("/api/v1/push/receipt", json={"receipt_id": "unknown-1"})
    assert resp.status_code == 202
    assert wp_env.state.jobs == []
    bad = wp_env.client.post(
        "/api/v1/push/receipt", json={"receipt_id": "unknown-1", "outcome": "maybe"}
    )
    assert bad.status_code == 422
    short = wp_env.client.post("/api/v1/push/receipt", json={"receipt_id": "x"})
    assert short.status_code == 422


def test_receipt_survives_database_failures(wp_env):
    wp_env.db.fail_on.add("get")
    resp = wp_env.client.post("/api/v1/push/receipt", json={"receipt_id": "rcpt-99999"})
    assert resp.status_code == 202
    wp_env.db.fail_on.clear()

    wp_env.db.data["push_receipt:rcpt-77777"] = {"job_id": ""}
    wp_env.db.fail_on.update({"delete"})
    resp = wp_env.client.post("/api/v1/push/receipt", json={"receipt_id": "rcpt-77777"})
    assert resp.status_code == 202
    assert wp_env.state.jobs == [
        ("", {"sub_key": "", "outcome": "displayed", "status": None})
    ]

    wp_env.db.fail_on.clear()
    wp_env.db.data["push_receipt:rcpt-66666"] = {"sub_key": "push_subscription:u:x"}
    wp_env.db.fail_on.add("set")
    resp = wp_env.client.post("/api/v1/push/receipt", json={"receipt_id": "rcpt-66666"})
    assert resp.status_code == 202


def _store_sub(env, uuid="uuid-admin", endpoint=EP, auth="old-auth-secret"):
    key = f"push_subscription:{uuid}:{_digest(endpoint)}"
    env.db.data[key] = {
        "endpoint": endpoint,
        "keys": {"p256dh": "P", "auth": auth},
        "user_uuid": uuid,
        "client_ip": "192.168.1.50",
        "user_agent": "Edge",
    }
    return key


def _rekey_body(old_auth="old-auth-secret", old=EP, new=EP2):
    return {
        "old_endpoint": old,
        "old_auth": old_auth,
        "endpoint": new,
        "keys": {"p256dh": "NEWP", "auth": "new-auth"},
    }


def test_rekey_moves_subscription_and_keeps_identity(wp_env):
    old_key = _store_sub(wp_env)
    resp = wp_env.client.post("/api/v1/push/rekey", json=_rekey_body())
    assert resp.status_code == 200
    assert resp.json() == {"success": True, "subscription_id": _digest(EP2)}
    assert old_key not in wp_env.db.data
    new = wp_env.db.data[f"push_subscription:uuid-admin:{_digest(EP2)}"]
    assert new["user_uuid"] == "uuid-admin"
    assert new["client_ip"] == "192.168.1.50"
    assert new["keys"]["auth"] == "new-auth"
    assert new["rekeyed_from"] == _digest(EP)
    assert "webpush_subscription_rekeyed" in wp_env.audit.types()


def test_rekey_retains_subscription_when_replacement_is_unconfirmed(
    wp_env, monkeypatch
):
    from unittest.mock import AsyncMock

    old_key = _store_sub(wp_env)
    monkeypatch.setattr(wp_env.db, "set", AsyncMock(return_value=False))
    response = wp_env.client.post("/api/v1/push/rekey", json=_rekey_body())

    assert response.status_code == 200
    assert response.json() == {"success": False, "subscription_id": ""}
    assert list(wp_env.db.data) == [old_key]
    assert wp_env.audit.types() == []


def test_rekey_with_wrong_secret_is_refused_without_oracle(wp_env):
    old_key = _store_sub(wp_env)
    resp = wp_env.client.post("/api/v1/push/rekey", json=_rekey_body("guess"))
    assert resp.status_code == 200
    assert resp.json() == {"success": False, "subscription_id": ""}
    assert old_key in wp_env.db.data
    assert len(wp_env.db.data) == 1
    assert wp_env.audit.types() == ["webpush_rekey_refused"]
    resp = wp_env.client.post(
        "/api/v1/push/rekey",
        json=_rekey_body(old="https://fcm.googleapis.com/fcm/send/none"),
    )
    assert resp.json() == {"success": False, "subscription_id": ""}


def test_rekey_refuses_record_without_auth_and_audit_failure_is_contained(wp_env):
    _store_sub(wp_env, auth="")
    wp_env.audit.fail = True
    resp = wp_env.client.post("/api/v1/push/rekey", json=_rekey_body())
    assert resp.json()["success"] is False


def test_rekey_scan_failure_and_old_endpoint_validation(wp_env):
    wp_env.db.fail_on.add("scan")
    resp = wp_env.client.post("/api/v1/push/rekey", json=_rekey_body())
    assert resp.json() == {"success": False, "subscription_id": ""}
    bad = wp_env.client.post(
        "/api/v1/push/rekey", json=_rekey_body(old="http://fcm.googleapis.com/x")
    )
    assert bad.status_code == 422


def test_rekey_to_same_endpoint_keeps_record_and_survives_delete_errors(
    wp_env, monkeypatch
):
    key = _store_sub(wp_env)
    wp_env.audit.fail = True
    resp = wp_env.client.post("/api/v1/push/rekey", json=_rekey_body(new=EP))
    assert resp.json()["success"] is True
    assert key in wp_env.db.data

    _store_sub(wp_env, uuid="uuid-2", endpoint=EP2)
    wp_env.db.fail_on.add("delete")
    resp = wp_env.client.post(
        "/api/v1/push/rekey",
        json=_rekey_body(old=EP2, new="https://fcm.googleapis.com/fcm/send/c"),
    )
    assert resp.json()["success"] is True


def test_rekey_walks_scan_pages(wp_env, monkeypatch):
    db = PagedScanDB()
    monkeypatch.setattr(core_db, "db", db)
    wp_env.db = db
    for i in range(3):
        _store_sub(wp_env, uuid=f"u{i}", endpoint=f"{EP}-{i}")
    resp = wp_env.client.post(
        "/api/v1/push/rekey", json=_rekey_body(old=f"{EP}-2", new=f"{EP}-new")
    )
    assert resp.json()["success"] is True
    assert f"push_subscription:u2:{_digest(EP + '-new')}" in db.data


def test_rekey_is_stage2_only(wp_env):
    wp_env.state.admin = False
    assert (
        wp_env.client.post("/api/v1/push/rekey", json=_rekey_body()).status_code == 503
    )
