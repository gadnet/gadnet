from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_admin_routes_b_helpers import (
    MemoryDb,
    module,
    patch_audit,
    real_user,
    user_row,
)
from fastapi import HTTPException, Response

import api.admin.routes.recovery as rc
from api.auth.recovery import withdrawal
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

GOOD_HASH = "ab" * 32


class FakeRecoveryManager:
    def __init__(self):
        self.result: object = True
        self.generated = []

    async def generate_admin_seed_phrase(self, username):
        self.generated.append(username)
        return ["word"] * 12, "Write them down."

    async def process_admin_recovery_hash(self, username, seed_hash):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class FakeBindings:
    def __init__(self):
        self.pages = [
            (
                [
                    SimpleNamespace(certificate_serial="A" * 20),
                    SimpleNamespace(certificate_serial="B" * 20),
                ],
                7,
            ),
            ([SimpleNamespace(certificate_serial="C" * 20)], 0),
        ]
        self.unbound = []
        self.fail_serials = {"B" * 20}

    async def get_all_bindings(self, limit, cursor):
        return self.pages.pop(0)

    async def unbind(self, serial):
        if serial in self.fail_serials:
            raise RuntimeError("iptables")
        self.unbound.append(serial)
        return True


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setattr(
        module("api.auth.services.member_enrolment"),
        "revoke_admin_device_link",
        AsyncMock(return_value=False),
    )
    mgr = FakeRecoveryManager()
    monkeypatch.setattr(rc, "admin_recovery_manager", mgr)
    db = MemoryDb()
    monkeypatch.setattr(withdrawal, "db", db)
    monkeypatch.setattr(
        module("api.admin.ssh.service"), "withdraw_all", AsyncMock(return_value=True)
    )
    users = {"admin": user_row("admin"), "kid": user_row("kid", roles=("user",))}

    async def get_user_safe(name):
        return users.get(name)

    db.get_user_safe = get_user_safe
    monkeypatch.setattr(rc, "db", db)
    statuses: list = []

    async def check(identifier, max_requests, window_seconds):
        return (
            statuses.pop(0)
            if statuses
            else (RateLimitStatus.ALLOWED, {"current_count": 1})
        )

    monkeypatch.setattr(rc.redis_rate_limiter, "check_rate_limit", check)
    monkeypatch.setattr(rc, "get_client_ip", lambda req: "10.0.0.9")
    audit = patch_audit(monkeypatch, rc)
    bindings = FakeBindings()
    monkeypatch.setattr(
        module("api.certificates.network.ip_binding"),
        "cert_ip_binding_manager",
        bindings,
    )
    revoked = []

    async def revoke_all(username, reason, *, strict=False):
        revoked.append((username, reason))

    monkeypatch.setattr(module("api.browser.store"), "revoke_all_for_user", revoke_all)
    alerts = []

    async def notify(alert_id, **kwargs):
        alerts.append((alert_id, kwargs["event_key"]))

    monkeypatch.setattr(
        module("api.infrastructure.notifications.dispatch"),
        "notify_admin_alert",
        notify,
    )
    return SimpleNamespace(
        mgr=mgr,
        db=db,
        users=users,
        statuses=statuses,
        audit=audit,
        bindings=bindings,
        revoked=revoked,
        alerts=alerts,
    )


async def test_generate_seed(env):
    admin = real_user("admin")
    response = Response()
    out = await rc.generate_admin_recovery_seed(
        request=SimpleNamespace(username="admin"),
        response=response,
        current_user=admin,
        csrf_valid=True,
    )
    assert len(out["data"]["seed_words"]) == 12
    assert response.headers["Cache-Control"] == "no-store"
    assert env.mgr.generated == ["admin"]
    with pytest.raises(HTTPException) as exc:
        await rc.generate_admin_recovery_seed(
            request=SimpleNamespace(username="other"),
            response=Response(),
            current_user=admin,
            csrf_valid=True,
        )
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException) as exc:
        await rc.generate_admin_recovery_seed(
            request=SimpleNamespace(username="kid"),
            response=Response(),
            current_user=real_user("kid", roles=("user",)),
            csrf_valid=True,
        )
    assert exc.value.status_code == 403


async def test_verify_admin_access(env):
    out = await rc.verify_admin_access(current_user=real_user("admin"))
    assert out["admin_verified"] is True and out["roles"] == ["admin"]
    with pytest.raises(HTTPException) as exc:
        await rc.verify_admin_access(current_user=real_user("admin", is_active=False))
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException) as exc:
        await rc.verify_admin_access(current_user=real_user("kid", roles=("user",)))
    assert exc.value.status_code == 403


async def test_revoke_all_bindings_counts_successes(env):
    assert await rc._revoke_all_cert_bindings() == 2
    assert env.bindings.unbound == ["A" * 20, "C" * 20]


async def test_revoke_all_bindings_survives_listing_error(env):
    async def broken(limit, cursor):
        raise RuntimeError("redis")

    env.bindings.get_all_bindings = broken
    assert await rc._revoke_all_cert_bindings() == 0


def _req(username="admin", seed_hash=GOOD_HASH):
    return SimpleNamespace(username=username, seed_hash=seed_hash)


HTTP_REQ = SimpleNamespace(client=SimpleNamespace(host="10.0.0.9"))


async def test_emergency_recovery_success(env):
    env.bindings.fail_serials.clear()
    out = await rc.emergency_admin_recovery(_req(), HTTP_REQ)
    assert out.success is True
    assert env.revoked == [("admin", "emergency recovery")]
    assert env.alerts == [("emergency_recovery", "admin")]
    ev = env.audit.events("log_security_event")[-1]
    assert ev["event_type"] == "admin_emergency_recovery_success"
    assert ev["details"]["cert_bindings_revoked"] == 3
    assert GOOD_HASH not in str(ev)


async def test_emergency_recovery_browser_revoke_failure_reports_pending(
    env, monkeypatch
):
    async def broken(username, reason, *, strict=False):
        raise RuntimeError("store down")

    monkeypatch.setattr(module("api.browser.store"), "revoke_all_for_user", broken)
    out = await rc.emergency_admin_recovery(_req(), HTTP_REQ)
    assert out.success is False
    assert out.recovery_completed is True
    assert "browser" in out.withdrawal_pending
    assert (
        env.audit.events("log_security_event")[-1]["event_type"]
        == "admin_emergency_recovery_partial"
    )
    assert any(key.startswith("recovery_withdrawal:") for key in env.db.store)


@pytest.mark.parametrize(
    "request_obj,code,reason",
    [
        (_req(seed_hash="ab"), 422, "invalid_hash_length"),
        (_req(seed_hash="zz" * 32), 422, "non_hex_hash"),
        (_req(username="ghost"), 422, "user_not_found"),
        (_req(username="kid"), 422, "not_admin"),
    ],
)
async def test_emergency_recovery_rejections(env, request_obj, code, reason):
    with pytest.raises(HTTPException) as exc:
        await rc.emergency_admin_recovery(request_obj, HTTP_REQ)
    assert exc.value.status_code == code
    ev = env.audit.events("log_security_event")[-1]
    assert (ev["event_type"], ev["details"]["failure_reason"]) == (
        "admin_emergency_recovery_failed",
        reason,
    )


async def test_emergency_recovery_wrong_seed_rate_limit_and_crash(env):
    env.mgr.result = False
    with pytest.raises(HTTPException) as exc:
        await rc.emergency_admin_recovery(_req(), HTTP_REQ)
    assert exc.value.status_code == 401
    env.statuses.append((RateLimitStatus.LIMITED, {"current_count": 4}))
    with pytest.raises(HTTPException) as exc:
        await rc.emergency_admin_recovery(_req(), HTTP_REQ)
    assert exc.value.status_code == 429
    env.mgr.result = RuntimeError("redis")
    with pytest.raises(HTTPException) as exc:
        await rc.emergency_admin_recovery(_req(), SimpleNamespace(client=None))
    assert exc.value.status_code == 500
    assert (
        env.audit.events("log_security_event")[-1]["details"]["failure_reason"]
        == "internal_error"
    )
