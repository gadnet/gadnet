from __future__ import annotations

from unittest.mock import AsyncMock, patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.auth.models import User

ROOT = User(
    username="root",
    full_name="Root",
    email="r@gadnet.local",
    hashed_password="",
    roles=["admin"],
)
KID = User(
    username="kid",
    full_name="Kid",
    email="k@gadnet.local",
    hashed_password="",
    roles=["user"],
)

_REPORT = {
    "phase": "create",
    "error_name": "SecurityError",
    "error_message": "The relying party ID is not a registrable domain suffix of, "
    "nor equal to the current domain.",
    "page_host": "admin.gadnet:8443",
    "rp_id": "gadnet",
    "elapsed_ms": 120,
    "client_capabilities": {"relatedOrigins": True},
}


def _client(user: User) -> TestClient:
    from api.admin.routes.webauthn import webauthn_router
    from api.auth.dependencies import (
        get_current_user_from_request,
        verify_csrf_token_state_changing,
    )

    app = FastAPI()
    app.include_router(webauthn_router, prefix="/admin/api")
    app.dependency_overrides[get_current_user_from_request] = lambda: user
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: True
    return TestClient(app)


def test_admin_report_is_logged_and_audited():
    audit = AsyncMock()
    with patch("api.admin.routes.webauthn.audit_logger.log_security_event", audit):
        resp = _client(ROOT).post("/admin/api/webauthn/client-error", json=_REPORT)
    assert resp.status_code == 204
    kwargs = audit.await_args.kwargs
    assert kwargs["event_type"] == "admin_passkey_client_failure"
    assert kwargs["details"]["error_name"] == "SecurityError"
    assert kwargs["details"]["rp_id"] == "gadnet"


def test_report_rejects_malformed_fields():
    bad = dict(_REPORT, error_name="Security Error<script>")
    resp = _client(ROOT).post("/admin/api/webauthn/client-error", json=bad)
    assert resp.status_code == 422
    bad = dict(_REPORT, client_capabilities={"relatedOrigins": "yes"})
    resp = _client(ROOT).post("/admin/api/webauthn/client-error", json=bad)
    assert resp.status_code == 422


def test_non_admin_is_refused():
    resp = _client(KID).post("/admin/api/webauthn/client-error", json=_REPORT)
    assert resp.status_code == 403
