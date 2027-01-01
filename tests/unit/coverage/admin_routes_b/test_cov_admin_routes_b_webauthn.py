from __future__ import annotations

import time
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import admin_user, patch_audit
from fastapi import HTTPException

import api.admin.routes.webauthn as wa
from api.admin.models.requests import (
    AdminPasskeyClientErrorRequest,
    WebAuthnSetupRequest,
)
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

_NO_CLIENT = SimpleNamespace(client=None, headers={})


class FakeWebAuthn:
    def __init__(self):
        self.verified = []
        self.revoke_ok = True

    async def generate_registration_options(self, user):
        return {"challenge": "abc", "rp": {"id": "gadnet.lan"}}

    async def verify_registration(
        self, user, response, name, device_name, device_type, device_mac=None
    ):
        self.verified.append((response.raw_id, name, device_name, device_type))
        return SimpleNamespace(
            credential_id="cred-1",
            name=name,
            device_name=device_name,
            device_type=device_type,
            created_at=datetime(2026, 10, 1, tzinfo=UTC),
            aaguid="0000",
        )

    async def list_user_credentials(self, user):
        return [{"id": "cred-1"}]

    async def revoke_credential(self, user, credential_id):
        return self.revoke_ok


@pytest.fixture
def env(monkeypatch):
    mgr = FakeWebAuthn()
    monkeypatch.setattr(wa, "webauthn_manager", mgr)
    synced = []
    state = {"sync_error": None}

    async def sync(username, credential):
        if state["sync_error"]:
            raise state["sync_error"]
        synced.append((username, credential.credential_id))

    monkeypatch.setattr(
        wa.credential_manager, "sync_registered_credential", sync, raising=False
    )
    statuses: list = []

    async def check(identifier, max_requests, window_seconds):
        return statuses.pop(0) if statuses else (RateLimitStatus.ALLOWED, {})

    monkeypatch.setattr(wa.redis_rate_limiter, "check_rate_limit", check)
    audit = patch_audit(monkeypatch, wa)
    return SimpleNamespace(
        mgr=mgr,
        synced=synced,
        state=state,
        statuses=statuses,
        audit=audit,
        u=admin_user(),
    )


async def test_client_error_report(env, monkeypatch):
    report = AdminPasskeyClientErrorRequest(
        error_name="NotAllowedError", rp_id="gadnet.lan"
    )
    resp = await wa.report_webauthn_client_error(report, current_user=env.u, _csrf=True)
    assert resp.status_code == 204
    ev = env.audit.events("log_security_event")[0]
    assert ev["details"]["error_name"] == "NotAllowedError"

    class Broken:
        async def log_security_event(self, **kw):
            raise RuntimeError("audit down")

    monkeypatch.setattr(wa, "audit_logger", Broken())
    resp = await wa.report_webauthn_client_error(report, current_user=env.u, _csrf=True)
    assert resp.status_code == 204


async def test_begin_registration(env):
    out = await wa.begin_webauthn_registration(
        request=WebAuthnSetupRequest(credential_name="Phone"),
        current_user=env.u,
        _csrf=True,
    )
    assert out["options"]["challenge"] == "abc"
    assert out["credential_name"] == "Phone"


async def test_complete_registration(env):
    body = {
        "id": "cred-1",
        "rawId": "cred-1",
        "response": {},
        "credential_name": "Key",
        "device_type": "yubikey",
    }
    out = await wa.complete_webauthn_registration(
        http_request=_NO_CLIENT,
        registration_response=body,
        current_user=env.u,
        _csrf=True,
    )
    assert out["credential"]["created_at"].startswith("2026-10-01")
    assert env.mgr.verified == [("cred-1", "Key", "Key", "yubikey")]
    assert env.synced == [("admin", "cred-1")]
    assert "passkey_registered" in env.audit.event_types()

    env.state["sync_error"] = RuntimeError("redis")
    out = await wa.complete_webauthn_registration(
        http_request=_NO_CLIENT,
        registration_response=body,
        current_user=env.u,
        _csrf=True,
    )
    assert out["success"] is True


async def test_complete_registration_rejections(env):
    with pytest.raises(HTTPException) as exc:
        await wa.complete_webauthn_registration(
            http_request=_NO_CLIENT,
            registration_response={"id": "x"},
            current_user=env.u,
            _csrf=True,
        )
    assert exc.value.status_code == 422
    assert (
        env.audit.events("log_security_event")[-1]["details"]["reason"]
        == "schema_validation"
    )
    env.statuses.append((RateLimitStatus.LIMITED, {"reset_at": time.time() + 30}))
    with pytest.raises(HTTPException) as exc:
        await wa.complete_webauthn_registration(
            http_request=_NO_CLIENT,
            registration_response={},
            current_user=env.u,
            _csrf=True,
        )
    assert exc.value.status_code == 429


async def test_list_and_revoke(env):
    assert await wa.list_webauthn_credentials(current_user=env.u) == {
        "credentials": [{"id": "cred-1"}],
        "count": 1,
    }
    out = await wa.revoke_webauthn_credential(
        credential_id="cred-1", current_user=env.u, _csrf=True
    )
    assert out["success"] is True
    env.mgr.revoke_ok = False
    with pytest.raises(HTTPException) as exc:
        await wa.revoke_webauthn_credential(
            credential_id="cred-1", current_user=env.u, _csrf=True
        )
    assert exc.value.status_code == 404
    assert "passkey_revocation_failed" in env.audit.event_types()
