from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import FastAPI
from fastapi.templating import Jinja2Templates
from fastapi.testclient import TestClient

from api.admin.routes import est as admin_est
from api.auth import User
from api.auth.dependencies import (
    get_current_user_from_request,
    require_admin,
    require_est_admin_proof,
)
from api.certificates.est_enrollment import ESTCertRecord, ESTTokenRecord
from api.core.config import ESTConfig
from api.infrastructure.middleware.rate_limiting import RateLimitStatus


@pytest.fixture
def est_admin_client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    app.include_router(admin_est.est_admin_router, prefix="/admin/api")
    admin_user = User(
        username="admin",
        email="admin@gadnet.lan",
        full_name="Admin User",
        hashed_password="!",
        role="admin",
        roles=["admin"],
        is_active=True,
        uuid="admin-uuid-1",
    )
    app.dependency_overrides[get_current_user_from_request] = lambda: admin_user
    app.dependency_overrides[require_est_admin_proof] = lambda: admin_user

    monkeypatch.setattr(
        admin_est,
        "redis_rate_limiter",
        SimpleNamespace(
            check_rate_limit=AsyncMock(return_value=(RateLimitStatus.ALLOWED, {}))
        ),
    )
    monkeypatch.setattr(
        admin_est,
        "audit_logger",
        SimpleNamespace(log_security_event=AsyncMock()),
    )
    monkeypatch.setattr(admin_est, "probe_pqc_kem_available", lambda: True)
    monkeypatch.setattr(admin_est, "pq_supported", lambda: True)
    monkeypatch.setattr(admin_est, "pq_supported_reason", lambda: None)
    return TestClient(app)


@pytest.mark.parametrize(
    ("method", "path", "payload"),
    [
        (
            "put",
            "/admin/api/est/config",
            {
                "enabled": True,
                "pqc_transport_mode": "hybrid",
                "pq_issuance_enabled": False,
                "allowed_zones": ["admin"],
                "reenroll_enabled": True,
                "cert_validity_days": 47,
                "token_ttl_seconds": 900,
                "bind_source_mac": True,
            },
        ),
        (
            "post",
            "/admin/api/est/tokens",
            {"common_name": "dev.gadnet.lan", "profile": "client"},
        ),
        ("delete", "/admin/api/est/tokens/est-abc123", None),
    ],
)
def test_admin_est_mutations_require_fresh_proof(method, path, payload) -> None:
    app = FastAPI()
    app.include_router(admin_est.est_admin_router, prefix="/admin/api")
    admin_user = User(
        username="admin",
        email="admin@gadnet.lan",
        full_name="Admin User",
        hashed_password="!",
        role="admin",
        roles=["admin"],
        is_active=True,
        uuid="admin-uuid-1",
    )
    app.dependency_overrides[require_admin] = lambda: admin_user
    with patch("api.auth.fresh_proof.has_fresh_proof", AsyncMock(return_value=False)):
        client = TestClient(app)
        resp = (
            getattr(client, method)(path, json=payload)
            if payload is not None
            else getattr(client, method)(path)
        )
    assert resp.status_code == 401
    assert resp.json()["detail"]["step_up_required"] is True


def test_admin_est_status_and_config_update(
    est_admin_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = ESTConfig(EST_ENABLED=True, EST_PQC_TRANSPORT_MODE="strict")
    monkeypatch.setattr(
        admin_est, "resolve_effective_est_config", lambda: (cfg, "override")
    )
    monkeypatch.setattr(
        admin_est,
        "get_est_runtime_state",
        lambda: {
            "running": True,
            "port": 8447,
            "pqc_transport_mode": "strict",
            "advertised_groups": ["X25519MLKEM768"],
            "last_error": None,
        },
    )
    monkeypatch.setattr(admin_est, "list_active_tokens", AsyncMock(return_value=[]))
    monkeypatch.setattr(admin_est, "list_est_certificates", AsyncMock(return_value=[]))
    monkeypatch.setattr(admin_est, "save_est_override", lambda _d: None)
    monkeypatch.setattr(admin_est, "reload_est_listener", AsyncMock(return_value=True))

    res = est_admin_client.get("/admin/api/est/status")
    assert res.status_code == 200
    body = res.json()
    assert body["runtime"]["running"] is True
    assert body["config"]["pqc_transport_mode"] == "strict"
    assert body["pqc"]["kem_available"] is True

    put_res = est_admin_client.put(
        "/admin/api/est/config",
        json={
            "enabled": True,
            "pqc_transport_mode": "strict",
            "pq_issuance_enabled": True,
            "allowed_zones": ["admin", "trusted"],
            "reenroll_enabled": True,
            "cert_validity_days": 47,
            "token_ttl_seconds": 900,
            "bind_source_mac": True,
        },
    )
    assert put_res.status_code == 200
    assert admin_est.reload_est_listener.await_count == 1

    bad_put = est_admin_client.put(
        "/admin/api/est/config",
        json={
            "enabled": True,
            "pqc_transport_mode": "hybrid",
            "pq_issuance_enabled": False,
            "allowed_zones": ["wan"],
            "reenroll_enabled": True,
            "cert_validity_days": 47,
            "token_ttl_seconds": 900,
            "bind_source_mac": True,
        },
    )
    assert bad_put.status_code == 422


def test_admin_est_tokens_and_certificates(
    est_admin_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = datetime.now(UTC)
    tok = ESTTokenRecord(
        token_id="est-abc123",
        token_hash="deadbeef",
        device_mac="aa:bb:cc:dd:ee:ff",
        device_name="nas",
        common_name="nas.gadnet.lan",
        profile="server_client",
        signature_algorithm="pq",
        san_domains=["nas.gadnet.lan"],
        san_ips=[],
        validity_days=47,
        bind_source_mac=True,
        created_by="admin",
        created_at=now.isoformat(),
        expires_at=(now + timedelta(minutes=15)).isoformat(),
    )
    monkeypatch.setattr(
        admin_est,
        "create_enrollment_token",
        AsyncMock(return_value=(tok, "one-time-secret")),
    )
    monkeypatch.setattr(admin_est, "list_active_tokens", AsyncMock(return_value=[tok]))
    monkeypatch.setattr(
        admin_est, "revoke_enrollment_token", AsyncMock(return_value=True)
    )

    created = est_admin_client.post(
        "/admin/api/est/tokens",
        json={
            "common_name": "nas.gadnet.lan",
            "device_mac": "aa:bb:cc:dd:ee:ff",
            "profile": "server_client",
            "signature_algorithm": "pq",
        },
    )
    assert created.status_code == 201
    cjson = created.json()
    assert cjson["secret"] == "one-time-secret"
    assert "X25519MLKEM768" in cjson["curl_enroll_cmd"]
    assert "/.well-known/est/pq/simpleenroll" in cjson["enroll_url"]

    listed = est_admin_client.get("/admin/api/est/tokens")
    assert listed.status_code == 200
    assert listed.json()["count"] == 1
    assert "token_hash" not in listed.json()["tokens"][0]

    deleted = est_admin_client.delete("/admin/api/est/tokens/est-abc123")
    assert deleted.status_code == 200

    cert = ESTCertRecord(
        serial_number="123456",
        common_name="nas.gadnet.lan",
        device_mac="aa:bb:cc:dd:ee:ff",
        profile="server_client",
        signature_algorithm="pq",
        issued_at=now.isoformat(),
        expires_at=(now + timedelta(days=47)).isoformat(),
        negotiated_tls_group="X25519MLKEM768",
        hybrid_pqc=True,
    )
    monkeypatch.setattr(
        admin_est, "list_est_certificates", AsyncMock(return_value=[cert])
    )
    monkeypatch.setattr(
        admin_est, "revoke_est_certificate", AsyncMock(return_value=cert)
    )

    certs_res = est_admin_client.get("/admin/api/est/certificates")
    assert certs_res.status_code == 200
    assert certs_res.json()["certificates"][0]["hybrid_pqc"] is True

    rev_res = est_admin_client.delete("/admin/api/est/certificates/123456")
    assert rev_res.status_code == 200


def test_est_server_html_template_renders_cleanly() -> None:
    tpl_dir = Path("router/api/templates")
    env = Jinja2Templates(directory=str(tpl_dir)).env
    env.globals["_"] = lambda s: s
    env.globals["current_locale"] = lambda: "en"
    env.globals["asset_version"] = "test"
    template = env.get_template("est_server.html")
    html = template.render(
        request=SimpleNamespace(url=SimpleNamespace(path="/admin/est")),
        current_page="est",
        breadcrumb="EST Server",
        csrf_token="csrf-test",
        csp_nonce="nonce-test",
        debug_mode=False,
        pq_supported=True,
        pq_unavailable_reason=None,
        pqc_kem_available=True,
    )
    assert "est-server-page" in html
    assert "/static/js/admin-est.js" in html
    assert "/static/css/security-pages.css" in html
    assert "est-tokens-table" in html
    assert "est-certs-table" in html
