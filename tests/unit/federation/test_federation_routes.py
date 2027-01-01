from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

import api.admin.routes.federation as F
from api.auth.dependencies import verify_csrf_token_state_changing
from api.core.exceptions import HTTPBadRequestError, HTTPServiceUnavailableError


def test_router_is_mounted_under_admin_api_with_csrf_on_every_change():
    from fastapi import FastAPI

    from api.admin.api import admin_api_router

    app = FastAPI()
    app.include_router(admin_api_router)
    assert app.url_path_for("federation_status") == "/admin/api/federation"
    assert app.url_path_for("trust_router") == "/admin/api/federation/routers"

    posts = [r for r in F.federation_router.routes if "POST" in r.methods]
    assert len(posts) == 20
    for route in posts:
        calls = {d.call for d in route.dependant.dependencies}
        assert verify_csrf_token_state_changing in calls, route.path
    for route in F.federation_router.routes:
        assert any(d.call is F.require_admin for d in route.dependant.dependencies)


@pytest.fixture
def user():
    return SimpleNamespace(username="admin")


async def test_changes_require_a_fresh_passkey(monkeypatch, user):
    async def stale(*args, **kwargs):
        return False

    monkeypatch.setattr(F, "has_fresh_proof", stale)
    with pytest.raises(HTTPException) as exc:
        await F.add_fleet(F.AnchorBody(document="{}", fingerprint="a" * 64), None, user)
    assert exc.value.status_code == 401
    assert exc.value.detail["step_up_required"] is True
    assert exc.value.detail["return_to"] == "/admin/federation"


async def test_service_errors_become_translated_400(monkeypatch, user):
    async def fresh(*args, **kwargs):
        return True

    def refuse(*args):
        raise F.service.FederationError("fingerprint_mismatch")

    audits = []

    async def audit(event, username=None, details=None, severity="INFO"):
        audits.append(event)

    monkeypatch.setattr(F, "has_fresh_proof", fresh)
    monkeypatch.setattr(F, "pq_available", lambda: True)
    monkeypatch.setattr(F.service, "add_anchor", refuse)
    monkeypatch.setattr(F.audit_logger, "log_event", audit)
    with pytest.raises(HTTPBadRequestError):
        await F.add_fleet(F.AnchorBody(document="{}", fingerprint="a" * 64), None, user)
    assert audits == []
    assert set(F._messages()) >= {"fingerprint_mismatch", "challenge_unknown"}


async def test_without_post_quantum_support_router_trust_is_disabled(monkeypatch, user):
    monkeypatch.setattr(F, "pq_available", lambda: False)
    with pytest.raises(HTTPServiceUnavailableError):
        await F.create_challenge(user)


async def test_successful_change_is_audited(monkeypatch, user):
    async def fresh(*args, **kwargs):
        return True

    events = []

    async def audit(event, username=None, details=None, severity="INFO"):
        events.append((event, username, details))

    monkeypatch.setattr(F, "has_fresh_proof", fresh)
    monkeypatch.setattr(F, "pq_available", lambda: True)
    monkeypatch.setattr(F.service, "untrust_router", lambda fp: None)

    async def _drop(_fp):
        pass

    monkeypatch.setattr(F.relays, "delete_partner_secrets", _drop)
    monkeypatch.setattr(F.audit_logger, "log_event", audit)
    result = await F.untrust_router(F.FingerprintBody(fingerprint="b" * 64), None, user)
    assert result == {"success": True}
    assert events == [
        ("federation_router_untrusted", "admin", {"router_fingerprint": "b" * 64})
    ]


def test_trusting_a_router_needs_the_fingerprint_tail_read_out():
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        F.TrustBody(fingerprint="b" * 64, label="x")
    with pytest.raises(ValidationError):
        F.TrustBody(fingerprint="b" * 64, confirm="b" * 31)
    assert F.TrustBody(fingerprint="b" * 64, confirm="b" * 32).confirm == "b" * 32
    with pytest.raises(ValidationError):
        F.AnswerBody(document="{}", confirm="b" * 16)
    assert "verifier_fingerprint_mismatch" in F._messages()
    assert "router_fingerprint_mismatch" in F._messages()


async def test_suspend_and_resume_routes_require_step_up_audit_and_wake(
    monkeypatch, user
):
    async def fresh(*args, **kwargs):
        return True

    async def stale(*args, **kwargs):
        return False

    calls = []
    events = []

    async def audit(event, username=None, details=None, severity="INFO"):
        events.append((event, username, details))

    monkeypatch.setattr(F, "pq_available", lambda: True)
    monkeypatch.setattr(F, "audit_logger", SimpleNamespace(log_event=audit))
    monkeypatch.setattr(
        F.service,
        "suspend_router",
        lambda fp, actor, reason: calls.append(("suspend", fp, actor, reason)) or {},
    )
    monkeypatch.setattr(
        F.service,
        "resume_router",
        lambda fp: calls.append(("resume", fp)) or {},
    )
    monkeypatch.setattr(F.serve, "kick_recheck", lambda: calls.append(("kick",)))
    monkeypatch.setattr(
        F.relays, "notify_secrets_changed", lambda: calls.append(("secrets",))
    )
    monkeypatch.setattr(F.gateway, "kick", lambda: calls.append(("gw",)))

    monkeypatch.setattr(F, "has_fresh_proof", stale)
    with pytest.raises(HTTPException) as exc:
        await F.suspend_router(
            F.SuspendBody(fingerprint="a" * 64, reason="maintenance"), None, user
        )
    assert exc.value.status_code == 401
    assert calls == []

    monkeypatch.setattr(F, "has_fresh_proof", fresh)
    assert await F.suspend_router(
        F.SuspendBody(fingerprint="a" * 64, reason="maintenance"), None, user
    ) == {"success": True}
    assert await F.resume_router(
        F.FingerprintBody(fingerprint="a" * 64), None, user
    ) == {"success": True}
    assert calls == [
        ("suspend", "a" * 64, "admin", "maintenance"),
        ("kick",),
        ("secrets",),
        ("gw",),
        ("resume", "a" * 64),
        ("kick",),
        ("secrets",),
        ("gw",),
    ]
    assert events == [
        (
            "federation_router_suspended",
            "admin",
            {"router_fingerprint": "a" * 64, "reason": "maintenance"},
        ),
        (
            "federation_router_resumed",
            "admin",
            {"router_fingerprint": "a" * 64},
        ),
    ]
