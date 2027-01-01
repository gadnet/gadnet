from __future__ import annotations

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from starlette.requests import Request


def _request(client=("192.0.2.5", 40000), headers=None, path="/") -> Request:
    raw = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": path,
            "headers": raw,
            "client": client,
            "query_string": b"",
            "scheme": "https",
            "server": ("router", 8443),
        }
    )


async def test_emergency_request_route_is_gone():
    from api.auth.emergency import endpoints as ep
    from api.core.exceptions import HTTPGoneError

    body = ep.EmergencyAccessRequest.model_construct(
        admin_id="admin", access_type="time_window", reason="locked out"
    )
    with pytest.raises(HTTPGoneError):
        await ep.request_emergency_access(body, _request(), None, True)


@pytest.mark.parametrize(
    ("access_type", "kwargs"),
    [
        ("time_window", {}),
        ("console", {}),
        ("certificate", {}),
        ("recovery_code", {}),
        ("certificate", {"recovery_code": "abcd-efgh-ijkl"}),
    ],
)
async def test_emergency_session_needs_the_proof_its_type_names(
    monkeypatch, access_type, kwargs
):
    from api.security import manager as sm

    create = AsyncMock()
    monkeypatch.setattr(sm.emergency_access, "create_emergency_session", create)
    monkeypatch.setattr(
        sm.emergency_access, "validate_recovery_code", AsyncMock(return_value=True)
    )
    result = await sm.security_manager.create_emergency_admin_session(
        admin_id="admin",
        access_type=access_type,
        ip_address="192.0.2.5",
        user_agent="ua",
        **kwargs,
    )
    assert result is None
    create.assert_not_awaited()


async def test_emergency_client_info_ignores_a_spoofed_forward_header():
    from api.auth.emergency import endpoints as ep

    ip, _ua = await ep.get_client_info(
        _request(headers={"X-Forwarded-For": "203.0.113.9"})
    )
    assert ip == "192.0.2.5"


class _WebAuthnDb:
    def __init__(self, users: dict):
        self.users = users
        self.store: dict = {}

    async def set(self, key, value, **_):
        self.store[key] = value
        return True

    async def get_user_safe(self, username):
        return self.users.get(username)


@pytest.fixture
def webauthn(monkeypatch):
    from api.auth.webauthn import manager as wm

    fake = _WebAuthnDb(
        {
            "admin": {"roles": ["admin"]},
            "member": {"roles": ["user"]},
            "certadmin": {"roles": ["admin"]},
        }
    )
    monkeypatch.setattr(wm, "db", fake)
    mgr = wm.WebAuthnManager()
    monkeypatch.setattr(mgr, "_check_rate_limit", AsyncMock(return_value=True))

    async def creds(username):
        if username in ("admin", "member"):
            return [SimpleNamespace(credential_id=f"REAL-{username}", is_active=True)]
        return []

    monkeypatch.setattr(mgr, "_get_user_credentials", creds)
    return mgr


async def test_unknown_name_gets_a_stable_decoy_not_an_empty_list(webauthn):
    first = await webauthn.generate_authentication_options("nosuchuser")
    again = await webauthn.generate_authentication_options("nosuchuser")
    other = await webauthn.generate_authentication_options("someoneelse")
    real = await webauthn.generate_authentication_options("admin")

    ids = [c["id"] for c in first["allowCredentials"]]
    assert len(ids) == 1 and ids == [c["id"] for c in again["allowCredentials"]]
    assert ids != [c["id"] for c in other["allowCredentials"]]
    assert first["allowCredentials"][0].keys() == real["allowCredentials"][0].keys()
    assert real["allowCredentials"][0]["id"] == "REAL-admin"


async def test_account_without_passkey_looks_like_any_other(webauthn):
    opts = await webauthn.generate_authentication_options("certadmin")
    assert len(opts["allowCredentials"]) == 1


async def test_hints_do_not_reveal_the_admin_role(webauthn):
    admin = await webauthn.generate_authentication_options("admin")
    member = await webauthn.generate_authentication_options("member")
    unknown = await webauthn.generate_authentication_options("nosuchuser")
    assert admin["hints"] == member["hints"] == unknown["hints"]


async def test_discoverable_ceremony_is_unchanged(webauthn):
    opts = await webauthn.generate_authentication_options(None)
    assert opts["allowCredentials"] == []


class _RecoveryDb:
    def __init__(self):
        self.store: dict = {}

    async def get_user_safe(self, username):
        return {"is_admin": True}

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, **_):
        self.store[key] = value
        return True


async def test_a_strangers_wrong_phrase_does_not_lock_the_admin_out(monkeypatch):
    from api.auth.recovery import manager as rm
    from api.infrastructure.middleware.correlation import client_ip_var

    fake = _RecoveryDb()
    monkeypatch.setattr(rm, "db", fake)
    mgr = rm.AdminRecoveryManager()
    monkeypatch.setattr(mgr, "_log_recovery_event", AsyncMock())
    validate = AsyncMock(return_value=False)
    monkeypatch.setattr(mgr, "validate_recovery_seed_hash", validate)

    token = client_ip_var.set("192.0.2.66")
    try:
        assert await mgr.process_admin_recovery_hash("admin", "f" * 64) is False
    finally:
        client_ip_var.reset(token)
    assert validate.await_count == 1

    token = client_ip_var.set("192.0.2.10")
    try:
        await mgr.process_admin_recovery_hash("admin", "e" * 64)
    finally:
        client_ip_var.reset(token)
    assert validate.await_count == 2, "the admin's attempt was rate-limited"

    token = client_ip_var.set("192.0.2.66")
    try:
        assert await mgr.process_admin_recovery_hash("admin", "d" * 64) is False
    finally:
        client_ip_var.reset(token)
    assert validate.await_count == 2, "the per-address cooldown did not hold"


def _ca(tmp_path: Path):
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Intermediate")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "intermediate_ca.crt").write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
    )
    (tmp_path / "intermediate_ca.key").write_bytes(b"unused")
    return key


async def test_scep_pkioperation_issues_nothing(monkeypatch, tmp_path):
    from api.certificates import internal_ca
    from api.routes import scep

    touched: list = []
    fake_ca = SimpleNamespace(
        _load_private_key_with_migration=lambda _p: touched.append("key"),
        _record_issued_certificate=lambda serial, info: touched.append(serial),
    )
    monkeypatch.setattr(internal_ca, "get_internal_ca_manager", lambda: fake_ca)
    monkeypatch.setattr(scep, "db", SimpleNamespace(set=AsyncMock(), get=AsyncMock()))

    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "alice")]))
        .sign(key, hashes.SHA256())
    )
    body = csr.public_bytes(serialization.Encoding.DER)

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/scep",
            "query_string": b"operation=PKIOperation",
            "headers": [],
        },
        receive,
    )
    from api.core.exceptions import HTTPValidationError

    with pytest.raises(HTTPValidationError, match="Invalid SCEP message"):
        await scep.scep_endpoint(request, operation="PKIOperation", message=None)
    assert touched == []


def _dependency_calls(route) -> set:
    seen: set = set()

    def walk(dependant) -> None:
        for sub in dependant.dependencies:
            if sub.call is not None:
                seen.add(sub.call)
            walk(sub)

    walk(route.dependant)
    return seen


def test_scep_challenge_and_pki_debug_need_an_admin():
    from api.auth.dependencies import require_admin
    from api.routes.pki import pki_router
    from api.routes.scep import scep_router

    routes = {r.path: r for r in [*scep_router.routes, *pki_router.routes]}
    for path in ("/scep/challenge", "/debug/chain", "/debug/installed-ca"):
        assert path in routes, path
        assert require_admin in _dependency_calls(routes[path]), path


async def test_pki_health_does_not_echo_exception_text(monkeypatch, tmp_path):
    from api.routes import pki

    (tmp_path / "root_ca.crt").write_bytes(b"not a certificate /etc/secret/path")
    monkeypatch.setattr(pki, "_ca_dir", lambda: tmp_path)
    health = await pki.pki_health()
    assert health["components"]["root_ca"] == {"status": "error"}
    assert str(tmp_path) not in repr(health)


def test_metrics_answers_loopback_only():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from api.app_factory import _add_metrics_route

    app = FastAPI()
    _add_metrics_route(app)
    remote = TestClient(app, client=("192.168.1.50", 50000))
    local = TestClient(app, client=("127.0.0.1", 50000))
    assert remote.get("/metrics").status_code == 404
    assert (
        remote.get("/metrics", headers={"X-Forwarded-For": "127.0.0.1"}).status_code
        == 404
    )
    resp = local.get("/metrics")
    assert resp.status_code == 200
    assert "text/plain" in resp.headers["content-type"]


def _frame_src(csp: str) -> str:
    for part in csp.split(";"):
        part = part.strip()
        if part.startswith("frame-src"):
            return part
    raise AssertionError("no frame-src")


def test_frame_src_is_same_origin_unless_the_route_widens_it():
    from api.infrastructure.middleware.security_headers import (
        SecurityHeadersMiddleware,
    )

    mw = SecurityHeadersMiddleware()
    assert _frame_src(mw._build_csp_header("n")) == "frame-src 'self'"
    assert (
        _frame_src(mw._build_csp_header("n", frame_extra="https:"))
        == "frame-src 'self' https:"
    )
    smuggled = mw._build_csp_header(
        "n", frame_extra="https: 'unsafe-inline'; script-src *"
    )
    assert _frame_src(smuggled) == "frame-src 'self' https:"
    assert "script-src *" not in smuggled


def test_alert_mail_escapes_fields_and_folds_the_subject(monkeypatch):
    from api.infrastructure.notifications import notification_system as ns

    channel = ns.EmailNotificationChannel.__new__(ns.EmailNotificationChannel)
    event = ns.NotificationEvent(
        event_id='e1"><img src=x>',
        event_type="security",
        severity="high",
        title="<script>alert(1)</script>",
        message="<b>bad</b>",
        source="dns<",
        details={"domain": "<svg onload=x>"},
        timestamp="now",
        user_id=None,
        client_ip=None,
    )
    body = channel._create_email_body(event)
    for raw in ("<script>", "<b>bad", "<svg", "<img"):
        assert raw not in body
    assert "&lt;script&gt;" in body
    assert ns._header_safe("a\r\nBcc: x@y\nz") == "a Bcc: x@y z"
