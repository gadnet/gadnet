from __future__ import annotations

import urllib.parse
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from _cov_middleware_helpers import FakeDb, make_cert
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from api.infrastructure.middleware import admin_cert as ac

MW = "api.infrastructure.middleware.admin_cert"
REAL_ACTIVE_ADMIN = ac.AdminCertificateMiddleware._is_active_admin
CLIENT_IP = "192.168.1.50"
ADMIN_HOST = {"host": "admin.gadnet"}


class FakeBindingManager:

    PREFIX_IP_TO_CERT = "ip_cert_binding"

    def __init__(self, identifiers=None, by_uuid=None, by_cert=None):
        self.identifiers = identifiers or {}
        self.by_uuid = by_uuid
        self.by_cert = by_cert
        self.touched: list[tuple[str, str]] = []
        self.updated: list[tuple] = []
        self.bound: list[dict] = []
        self.update_result = True
        self.bind_result = object()
        self.jwt_claims_valid = True
        self.jwt_calls: list[dict] = []

    async def get_identifiers_for_ip(self, ip):
        return self.identifiers

    async def get_binding_by_uuid(self, uuid):
        return self.by_uuid

    async def get_binding(self, serial, identifier_type="cert"):
        return self.by_cert

    async def touch(self, identifier, identifier_type="cert"):
        self.touched.append((identifier, identifier_type))

    async def update_ip(self, identifier, ip, identifier_type):
        self.updated.append((identifier, ip, identifier_type))
        return self.update_result

    async def bind(self, **kwargs):
        self.bound.append(kwargs)
        return self.bind_result

    async def verify_jwt_claims(self, **kwargs):
        self.jwt_calls.append(kwargs)
        return self.jwt_claims_valid


def _binding(username="admin", two_fa=True, user_uuid=None, **identity):
    fields = {
        "certificate_serial": "900",
        "device_uuid": "dev-9",
        "ip_address": CLIENT_IP,
    }
    fields.update(identity)
    return SimpleNamespace(
        username=username,
        two_fa_verified=two_fa,
        zone="admin",
        user_uuid=user_uuid,
        **fields,
    )


@pytest.fixture
def env(monkeypatch):
    db = FakeDb()
    mgr = FakeBindingManager()
    ns = SimpleNamespace(db=db, mgr=mgr, admins={"admin"}, household=False)

    monkeypatch.setattr("api.core.database.db", db)
    monkeypatch.setattr("api.certificates.network.cert_ip_binding_manager", mgr)
    monkeypatch.setattr(f"{MW}.get_client_ip", lambda request: CLIENT_IP)

    async def _is_active_admin(username, *, expected_uuid=None):
        return bool(username) and username in ns.admins

    monkeypatch.setattr(
        ac.AdminCertificateMiddleware,
        "_is_active_admin",
        staticmethod(_is_active_admin),
    )
    monkeypatch.setattr(
        "api.core.admin_state.household_surface_active", lambda: ns.household
    )
    ns.fingerprint = AsyncMock(return_value=(False, True))
    ns.bound_session = AsyncMock(return_value=True)
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware, "_has_bound_session", ns.bound_session
    )
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware, "_verify_device_fingerprint", ns.fingerprint
    )
    ns.extend = AsyncMock()
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware,
        "_extend_transition_token_if_setup_ap",
        ns.extend,
    )
    ns.tracked = []
    monkeypatch.setattr(f"{MW}._track_active_admin_bg", ns.tracked.append)
    return ns


def _client() -> TestClient:
    app = FastAPI()

    @app.get("/{full_path:path}")
    async def echo(full_path: str, request: Request):
        state = request.state
        return {
            "path": full_path,
            "verified": getattr(state, "cert_verified", None),
            "user": getattr(state, "cert_username", None),
            "method": getattr(state, "auth_method", None),
            "tls": getattr(state, "tls_cert_verified", None),
            "device": getattr(state, "device_uuid", None),
            "serial": getattr(state, "cert_serial", None),
        }

    app.add_middleware(ac.AdminCertificateMiddleware)
    return TestClient(app, follow_redirects=False)


def _q(path: str) -> str:
    return urllib.parse.quote(path, safe="/")


def test_non_admin_host_passes_through(env):
    resp = _client().get("/admin/dashboard", headers={"host": "192.168.1.1"})
    assert resp.status_code == 200
    assert resp.json()["verified"] is None


def test_admin_path_on_other_host_is_gated_once_household_active(env):
    env.household = True
    resp = _client().get("/admin/dashboard", headers={"host": "192.168.1.1"})
    assert resp.status_code == 303
    assert resp.headers["location"] == (
        f"/auth/login?reason=cert_required&redirect={_q('/admin/dashboard')}"
    )


def test_bypass_path_on_admin_host_passes(env):
    resp = _client().get("/auth/login", headers=ADMIN_HOST)
    assert resp.status_code == 200
    assert resp.json()["verified"] is None


def test_windows_dev_bypass_requires_all_gates(env, monkeypatch):
    monkeypatch.setattr("api.core.config.IS_WINDOWS", True)
    monkeypatch.setattr("api.core.config.IS_PRODUCTION", False)
    monkeypatch.setenv("GADNET_DEV_CERT_BYPASS", "1")
    monkeypatch.setattr(f"{MW}.get_client_ip", lambda request: "127.0.0.1")
    resp = _client().get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 200
    assert resp.json()["user"] == "windows-test-admin"
    assert resp.json()["device"] == "windows-test-device"


def _webauthn(monkeypatch, claims):
    from api.auth.middleware import AuthenticationMiddleware

    auth = AsyncMock(return_value=claims)
    monkeypatch.setattr(AuthenticationMiddleware, "authorise_jwt_for_request", auth)
    return auth


def test_webauthn_admin_session_is_granted(env, monkeypatch):
    _webauthn(
        monkeypatch,
        {"auth_method": "webauthn", "username": "admin", "sub": "uuid-1"},
    )
    rebind = AsyncMock()
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware, "_maybe_schedule_passkey_rebind", rebind
    )
    client = _client()
    client.cookies.set("gadnet_access_token", "tok")
    resp = client.get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 200
    body = resp.json()
    assert body["verified"] is True and body["user"] == "admin"
    assert body["method"] == "webauthn"
    assert env.tracked == ["admin"]
    assert rebind.await_args.args == ("admin", CLIENT_IP, None)


def test_webauthn_member_session_is_refused_with_json(env, monkeypatch):
    _webauthn(monkeypatch, {"auth_method": "webauthn", "username": "kid"})
    client = _client()
    client.cookies.set("gadnet_access_token", "tok")
    resp = client.get("/admin/api/users", headers=ADMIN_HOST)
    assert resp.status_code == 403
    assert resp.json()["error"] == "admin_role_required"


def test_webauthn_member_browser_goes_to_member_page(env, monkeypatch):
    _webauthn(monkeypatch, {"auth_method": "webauthn", "sub": "kid"})
    client = _client()
    client.cookies.set("gadnet_access_token", "tok")
    resp = client.get("/admin/dashboard", headers=ADMIN_HOST)
    assert resp.status_code == 303
    assert resp.headers["location"] == "/member/"


def test_jwt_check_error_falls_back_to_binding(env, monkeypatch):
    from api.auth.middleware import AuthenticationMiddleware

    monkeypatch.setattr(
        AuthenticationMiddleware,
        "authorise_jwt_for_request",
        AsyncMock(side_effect=RuntimeError("boom")),
    )
    client = _client()
    client.cookies.set("gadnet_access_token", "tok")
    resp = client.get("/admin/x", headers={**ADMIN_HOST, "accept": "application/json"})
    assert resp.status_code == 401
    assert resp.json()["error"] == "certificate_required"


def test_no_binding_api_request_is_401(env):
    resp = _client().get("/api/v1/thing", headers=ADMIN_HOST)
    assert resp.status_code == 401
    assert resp.json()["login_url"] == "/auth/login"


def test_tls_rebind_serial_redirects_to_verify_pin(env, monkeypatch):
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware,
        "_tls_rebind_serial",
        AsyncMock(return_value="1234567890123456789"),
    )
    client = _client()
    resp = client.get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 303
    assert resp.headers["location"] == (
        "/registration/certificate/verify-pin?cert_serial=1234567890123456789"
        f"&reason=rebind&redirect={_q('/admin/x')}"
    )
    resp = client.get("/admin/x", headers={**ADMIN_HOST, "accept": "application/json"})
    assert resp.status_code == 403
    assert resp.json()["certificate_serial"] == "1234567890123456789"


def test_pending_transition_supplies_the_binding(env, monkeypatch):
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware,
        "_check_pending_transition",
        AsyncMock(return_value={"certificate_serial": "777", "device_uuid": None}),
    )
    env.mgr.by_cert = _binding(certificate_serial="777", device_uuid=None)
    env.db.store["cert_revoked:777"] = None
    resp = _client().get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 200
    assert resp.json()["serial"] == "777"
    assert env.mgr.touched == [("777", "cert")]


def test_import_failure_of_binding_manager(env, monkeypatch):
    import builtins

    real_import = builtins.__import__

    def _imp(name, globals=None, locals=None, fromlist=(), level=0):
        if (
            name == "api.certificates.network"
            and fromlist
            and ("cert_ip_binding_manager" in fromlist)
        ):
            raise ImportError("broken")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", _imp)
    client = _client()
    resp = client.get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 303
    assert "reason=service_unavailable" in resp.headers["location"]
    resp = client.get("/api/x", headers=ADMIN_HOST)
    assert resp.status_code == 503
    assert resp.json()["error"] == "auth_service_unavailable"


def test_stale_reverse_key_is_deleted_and_pin_user_sent_to_verify_pin(env, monkeypatch):
    env.mgr.identifiers = {"device_uuid": "dev-uuid-1", "certificate_serial": "55"}
    env.db.store[f"ip_cert_binding:{CLIENT_IP}"] = {"x": 1}
    monkeypatch.setattr(
        "api.certificates.network.ip_binding.is_passkey_cert",
        AsyncMock(return_value=False),
    )
    client = _client()
    resp = client.get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 303
    assert resp.headers["location"].startswith(
        "/registration/certificate/verify-pin?cert_serial=dev-uuid-1&reason=rebind"
    )
    assert f"ip_cert_binding:{CLIENT_IP}" not in env.db.store
    resp = client.get("/api/x", headers=ADMIN_HOST)
    assert resp.status_code == 403
    assert resp.json()["certificate_serial"] == "dev-uuid-1"


def test_stale_reverse_key_passkey_admin_goes_to_login(env, monkeypatch):
    env.mgr.identifiers = {"certificate_serial": "webauthn:abc"}
    checked = []

    async def _is_passkey(ident):
        checked.append(ident)
        return True

    monkeypatch.setattr(
        "api.certificates.network.ip_binding.is_passkey_cert", _is_passkey
    )
    client = _client()
    resp = client.get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 303
    assert "reason=session_expired" in resp.headers["location"]
    assert checked == ["webauthn:abc"]
    resp = client.get("/api/x", headers=ADMIN_HOST)
    assert resp.status_code == 401
    assert resp.json()["error"] == "authentication_required"


def test_passkey_probe_error_is_treated_as_pin_user(env, monkeypatch):
    env.mgr.identifiers = {"certificate_serial": "66"}
    monkeypatch.setattr(
        "api.certificates.network.ip_binding.is_passkey_cert",
        AsyncMock(side_effect=RuntimeError("redis")),
    )
    resp = _client().get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 303
    assert "cert_serial=66&reason=rebind" in resp.headers["location"]


def _bound(env, serial="900", **kw):
    env.mgr.identifiers = {"certificate_serial": serial, "device_uuid": "dev-9"}
    env.mgr.by_uuid = _binding(certificate_serial=serial, **kw)


def test_binding_without_certificate_with_session_grants_and_touches(env, monkeypatch):
    _bound(env)
    note = AsyncMock()
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware, "_note_certificate_not_presented", note
    )
    resp = _client().get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 200
    body = resp.json()
    assert body["verified"] is True and body["tls"] is False
    assert body["device"] == "dev-9" and body["serial"] == "900"
    assert env.mgr.touched == [("dev-9", "uuid")]
    assert note.await_args.args[1:] == ("900", CLIENT_IP)
    assert env.extend.await_args.args == ("dev-9", CLIENT_IP)
    assert env.tracked == ["admin"]


def test_binding_without_certificate_or_session_is_refused(env):
    _bound(env)
    env.bound_session.return_value = False
    resp = _client().get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 303
    assert "reason=authentication_failed" in resp.headers["location"]
    assert env.mgr.touched == []


def test_revoked_certificate_is_rejected(env):
    _bound(env)
    env.db.store["cert_revoked:900"] = {"revoked": True}
    resp = _client().get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 303
    assert "reason=certificate_rejected" in resp.headers["location"]


def test_crl_entry_is_rejected_as_json(env):
    _bound(env)
    env.db.store["crl_entry:900"] = {"x": 1}
    resp = _client().get("/api/x", headers=ADMIN_HOST)
    assert resp.status_code == 401
    assert resp.json()["error"] == "certificate_rejected"


@pytest.mark.parametrize(
    "header", ["X-Client-Cert", "X-SSL-Client-Cert", "SSL_CLIENT_CERT"]
)
def test_certificate_header_cannot_replace_tls_or_bound_session(env, header):
    pem, serial, _ = make_cert(common_name="admin")
    _bound(env, serial=serial)
    env.bound_session.return_value = False
    resp = _client().get(
        "/api/x", headers={**ADMIN_HOST, header: urllib.parse.quote(pem)}
    )
    assert resp.status_code == 401
    assert resp.json()["error"] == "authentication_failed"
    assert env.mgr.touched == []


def test_verified_tls_certificate_is_marked_and_uuid_checked(env, monkeypatch):
    pem, serial, _cert = make_cert()
    _bound(env, serial=serial, user_uuid="u-1")
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware,
        "_verify_tls_certificate",
        AsyncMock(return_value=(True, None)),
    )
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware, "_get_tls_peer_cert_pem", lambda *_: pem
    )
    uuid_check = AsyncMock(return_value=(True, None))
    monkeypatch.setattr(ac.AdminCertificateMiddleware, "_verify_user_uuid", uuid_check)
    resp = _client().get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 200
    assert resp.json()["tls"] is True
    assert uuid_check.await_args.args == (pem, "u-1")
    assert env.db.store[f"cert_presented:{serial}"]["presented"] is True


def test_uuid_mismatch_is_rejected(env, monkeypatch):
    pem, serial, _cert = make_cert()
    _bound(env, serial=serial, user_uuid="u-1")
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware,
        "_verify_tls_certificate",
        AsyncMock(return_value=(True, None)),
    )
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware,
        "_verify_user_uuid",
        AsyncMock(return_value=(False, "uuid_mismatch")),
    )
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware, "_get_tls_peer_cert_pem", lambda *_: pem
    )
    resp = _client().get("/api/x", headers=ADMIN_HOST)
    assert resp.status_code == 401
    assert resp.json()["error"] == "certificate_rejected"


@pytest.mark.parametrize(
    ("passkey", "accept", "status", "needle"),
    [
        (True, "text/html", 303, "/auth/login?reason=session_expired"),
        (False, "text/html", 303, "/registration/certificate/verify-pin?cert_serial"),
        (True, "application/json", 403, "session_expired"),
        (False, "application/json", 403, "2fa_required"),
    ],
)
def test_binding_without_2fa(env, monkeypatch, passkey, accept, status, needle):
    _bound(env, two_fa=False)
    monkeypatch.setattr(
        "api.certificates.network.ip_binding.is_passkey_cert",
        AsyncMock(return_value=passkey),
    )
    resp = _client().get("/admin/x", headers={**ADMIN_HOST, "accept": accept})
    assert resp.status_code == status
    if status == 303:
        assert resp.headers["location"].startswith(needle)
    else:
        assert resp.json()["error"] == needle


def test_invalid_jwt_claims_are_rejected(env, monkeypatch):
    _bound(env)
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware,
        "_verify_jwt_if_present",
        AsyncMock(return_value=False),
    )
    resp = _client().get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 303
    assert "reason=authentication_failed" in resp.headers["location"]


def test_fingerprint_stepup(env):
    _bound(env)
    env.fingerprint.return_value = (True, True)
    client = _client()
    resp = client.get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 303
    assert "reason=fingerprint" in resp.headers["location"]
    resp = client.get("/api/x", headers=ADMIN_HOST)
    assert resp.status_code == 403
    assert resp.json()["error"] == "fingerprint_mismatch"


def test_demoted_admin_binding_is_refused(env):
    _bound(env, username="former")
    resp = _client().get("/admin/dashboard", headers=ADMIN_HOST)
    assert resp.status_code == 303
    assert resp.headers["location"] == "/member/"


def test_binding_by_serial_only_touches_cert(env):
    env.mgr.identifiers = {"certificate_serial": "321"}
    env.mgr.by_cert = _binding(certificate_serial="321", device_uuid=None)
    resp = _client().get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 200
    assert env.mgr.touched == [("321", "cert")]


def test_unhandled_error_fails_closed(env):
    env.mgr.identifiers = None
    client = _client()
    resp = client.get("/admin/x", headers=ADMIN_HOST)
    assert resp.status_code == 303
    assert "reason=internal_error" in resp.headers["location"]
    resp = client.get("/api/x", headers=ADMIN_HOST)
    assert resp.status_code == 500
    assert resp.json()["error"] == "authentication_error"


def test_bypass_path_matching_is_segment_exact():
    with patch(f"{MW}.get_module_logger"):
        mw = ac.AdminCertificateMiddleware(FastAPI())
    assert mw._is_bypass_path("/admin/emergency-recovery") is True
    assert mw._is_bypass_path("/admin/emergency-recovery/step") is True
    assert mw._is_bypass_path("/admin/emergency-recovery-x") is False
    assert mw._is_bypass_path("/static/app.js") is True
    assert mw._is_admin_path("/admin") is True
    assert mw._is_admin_path("/administrator") is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "accept, expected_status", [(b"application/json", 500), (b"text/html", 303)]
)
async def test_downstream_failure_after_passkey_does_not_repeat_request(
    env, monkeypatch, accept, expected_status
):
    from starlette.requests import Request

    _webauthn(monkeypatch, {"auth_method": "webauthn", "username": "admin"})
    env.mgr.identifiers = {"certificate_serial": "123"}
    env.mgr.by_cert = _binding(certificate_serial="123", device_uuid=None)
    for name, result in (
        ("_maybe_schedule_passkey_rebind", None),
        ("_verify_tls_certificate", (True, None)),
        ("_note_certificate_presented", None),
        ("_check_revocation", False),
        ("_verify_jwt_if_present", True),
    ):
        monkeypatch.setattr(
            ac.AdminCertificateMiddleware, name, AsyncMock(return_value=result)
        )
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "scheme": "https",
            "path": "/admin/api/change",
            "query_string": b"",
            "headers": [
                (b"host", b"admin.gadnet"),
                (b"cookie", b"gadnet_access_token=token"),
                (b"accept", accept),
            ],
            "client": (CLIENT_IP, 1234),
            "server": ("admin.gadnet", 443),
        }
    )
    downstream = AsyncMock(side_effect=RuntimeError("operation failed after write"))
    middleware = ac.AdminCertificateMiddleware(FastAPI())
    response = await middleware.dispatch(request, downstream)
    assert response.status_code == expected_status
    downstream.assert_awaited_once_with(request)


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", ["tls_rejected", "cancelled", "revocation_error"])
async def test_revocation_task_is_drained_before_request_finishes(
    env, monkeypatch, outcome
):
    import asyncio

    env.mgr.identifiers = {"certificate_serial": "123"}
    env.mgr.by_cert = _binding(certificate_serial="123", device_uuid=None)
    started = asyncio.Event()
    drained = asyncio.Event()
    transport_started = asyncio.Event()

    async def check_revocation(serial):
        assert serial == "123"
        started.set()
        try:
            if outcome == "revocation_error":
                raise RuntimeError("revocation store unavailable")
            await asyncio.Future()
        finally:
            drained.set()

    async def verify_transport(request, serial, username):
        transport_started.set()
        await started.wait()
        if outcome == "cancelled":
            await asyncio.Future()
        return (
            (True, None)
            if outcome == "revocation_error"
            else (False, "invalid_certificate")
        )

    monkeypatch.setattr(
        ac.AdminCertificateMiddleware,
        "_check_revocation",
        staticmethod(check_revocation),
    )
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware,
        "_verify_tls_certificate",
        staticmethod(verify_transport),
    )
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware, "_note_certificate_presented", AsyncMock()
    )
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "scheme": "https",
            "path": "/admin/change",
            "query_string": b"",
            "headers": [(b"host", b"admin.gadnet"), (b"accept", b"application/json")],
            "client": (CLIENT_IP, 1234),
            "server": ("admin.gadnet", 443),
        }
    )
    downstream = AsyncMock()
    middleware = ac.AdminCertificateMiddleware(FastAPI())
    task = asyncio.create_task(middleware.dispatch(request, downstream))
    try:
        await asyncio.wait_for(transport_started.wait(), timeout=2)
        await asyncio.wait_for(started.wait(), timeout=2)
        if outcome == "cancelled":
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=2)
        else:
            response = await asyncio.wait_for(task, timeout=2)
            assert response.status_code == (
                500 if outcome == "revocation_error" else 401
            )
        assert drained.is_set()
        downstream.assert_not_awaited()
        assert env.mgr.touched == []
        env.extend.assert_not_awaited()
    finally:
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def test_binding_without_certificate_serial_is_refused_before_verification(
    env, monkeypatch
):
    env.mgr.identifiers = {"device_uuid": "device-1"}
    env.mgr.by_uuid = _binding()
    tls = AsyncMock()
    monkeypatch.setattr(ac.AdminCertificateMiddleware, "_verify_tls_certificate", tls)
    response = _client().get(
        "/admin/dashboard", headers={**ADMIN_HOST, "accept": "application/json"}
    )
    assert response.status_code == 401
    assert response.json()["error"] == "certificate_rejected"
    tls.assert_not_awaited()
    assert env.mgr.touched == []


@pytest.mark.parametrize("path", ["/admin/x", "/api/x"])
@pytest.mark.parametrize("stage", ["lookup", "proof"])
@pytest.mark.parametrize(
    "lifetime", ["expired", "equal", "naive", "malformed", "future", "permanent"]
)
def test_binding_lifetime_is_checked_before_identity(
    env, monkeypatch, path, stage, lifetime
):
    from datetime import UTC, datetime, timedelta

    class Clock(datetime):
        @classmethod
        def now(cls, _tz=None):
            return cls(2026, 11, 18, 12, tzinfo=UTC)

    monkeypatch.setattr(ac, "datetime", Clock)
    _bound(env)
    binding = env.mgr.by_uuid
    expiry = {
        "expired": Clock.now() - timedelta(seconds=1),
        "equal": Clock.now(),
        "naive": (Clock.now() + timedelta(hours=1)).replace(tzinfo=None),
        "malformed": "not-a-timestamp",
        "future": Clock.now() + timedelta(hours=1),
        "permanent": None,
    }[lifetime]
    binding.expires_at = (
        expiry if stage == "lookup" else Clock.now() + timedelta(hours=1)
    )
    if stage == "proof":

        async def age_during_verification(*args):
            binding.expires_at = expiry
            return False, True

        env.fingerprint.side_effect = age_during_verification
    response = _client().get(path, headers=ADMIN_HOST)
    if lifetime in ("future", "permanent"):
        assert response.status_code == 200
        assert response.json()["verified"] is True
        assert env.mgr.touched == [("dev-9", "uuid")]
    else:
        assert response.status_code == (401 if path.startswith("/api/") else 303)
        if path.startswith("/api/"):
            assert response.json()["error"] == "session_expired"
        else:
            assert "reason=session_expired" in response.headers["location"]
        assert env.mgr.touched == []
        assert env.tracked == []
        env.extend.assert_not_awaited()


@pytest.mark.parametrize("path", ["/admin/x", "/api/x"])
@pytest.mark.parametrize("stage", ["lookup", "proof"])
@pytest.mark.parametrize(
    "context",
    [
        "serial",
        "device",
        "ip",
        "invalid-ip",
        "missing-device",
        "missing-serial",
        "matching",
        "legacy",
        "equivalent-ipv6",
    ],
)
def test_binding_context_matches_reverse_and_client(
    env, monkeypatch, path, stage, context
):
    _bound(env)
    binding = env.mgr.by_uuid
    binding.certificate_serial = "900"
    binding.device_uuid = "dev-9"
    binding.ip_address = CLIENT_IP
    binding.expires_at = None
    if context == "legacy":
        env.mgr.identifiers = {"certificate_serial": "900", "device_uuid": None}
        binding.device_uuid = None
        env.mgr.by_uuid = None
        env.mgr.by_cert = binding
    if context == "equivalent-ipv6":
        binding.ip_address = "2001:0db8:0000:0000:0000:0000:0000:0001"
        monkeypatch.setattr(ac, "get_client_ip", lambda request: "2001:db8::1")

    def change_context():
        if context == "serial":
            binding.certificate_serial = "OTHER"
        if context == "device":
            binding.device_uuid = "other-device"
        if context == "ip":
            binding.ip_address = "192.168.1.99"
        if context == "invalid-ip":
            binding.ip_address = "not-an-address"
        if context == "missing-device":
            del binding.device_uuid
        if context == "missing-serial":
            del binding.certificate_serial

    if stage == "lookup":
        change_context()
    else:

        async def change_during_proof(*args):
            change_context()
            return False, True

        env.fingerprint.side_effect = change_during_proof
    response = _client().get(path, headers=ADMIN_HOST)
    if context in ("matching", "legacy", "equivalent-ipv6"):
        assert response.status_code == 200
        assert response.json()["verified"] is True
        assert len(env.mgr.touched) == 1
    else:
        assert response.status_code == (401 if path.startswith("/api/") else 303)
        if path.startswith("/api/"):
            assert response.json()["error"] == "authentication_failed"
        else:
            assert "reason=authentication_failed" in response.headers["location"]
        assert env.mgr.touched == []
        assert env.tracked == []
        env.extend.assert_not_awaited()


@pytest.mark.parametrize("path", ["/admin/x", "/api/x"])
@pytest.mark.parametrize(
    "binding_uuid,account_uuid,allowed",
    [
        ("account-a", "account-a", True),
        ("account-a", "account-b", False),
        ("account-a", None, False),
        ("account-a", 7, False),
        (None, "account-a", True),
        ("", "account-a", False),
    ],
)
def test_binding_stands_only_for_its_current_account(
    env, monkeypatch, path, binding_uuid, account_uuid, allowed
):
    _bound(env, user_uuid=binding_uuid)
    monkeypatch.setattr(
        ac.AdminCertificateMiddleware,
        "_is_active_admin",
        staticmethod(REAL_ACTIVE_ADMIN),
    )
    row = {
        "username": "admin",
        "uuid": account_uuid,
        "roles": ["admin"],
        "is_active": True,
    }
    monkeypatch.setattr(
        "api.auth.dependencies.get_user_by_username", AsyncMock(return_value=row)
    )
    response = _client().get(path, headers=ADMIN_HOST)
    if allowed:
        assert response.status_code == 200
        assert response.json()["verified"] is True
        assert len(env.mgr.touched) == 1
    else:
        if path.startswith("/api/"):
            assert response.status_code == 403
            assert response.json()["error"] == "admin_role_required"
        else:
            assert response.status_code == 303
            assert response.headers["location"] == "/member/"
        assert env.mgr.touched == []
        assert env.tracked == []
        env.extend.assert_not_awaited()
