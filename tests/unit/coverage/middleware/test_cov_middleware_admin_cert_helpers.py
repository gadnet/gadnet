from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import jwt
import pytest
from _cov_middleware_helpers import FakeDb, make_cert
from cryptography.hazmat.primitives import serialization
from fastapi import Request

from api.infrastructure.middleware import admin_cert as ac

MW = "api.infrastructure.middleware.admin_cert"


@pytest.fixture
def mw():
    return ac.AdminCertificateMiddleware.__new__(ac.AdminCertificateMiddleware)


@pytest.fixture
def db(monkeypatch):
    from api.core import database

    fake = FakeDb()
    monkeypatch.setattr(database, "_db_instance", fake)
    return fake


def _request(headers=None, cookies=None, transport=None, path="/admin/x"):
    raw = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    if cookies:
        cookie = "; ".join(f"{k}={v}" for k, v in cookies.items())
        raw.append((b"cookie", cookie.encode()))
    scope = {
        "type": "http",
        "method": "GET",
        "path": path,
        "headers": raw,
        "query_string": b"",
        "client": ("192.168.1.9", 1),
    }
    if transport is not None:
        scope["transport"] = transport
    return Request(scope)


class _Transport:
    def __init__(self, der, peercert=True):
        self._der = der
        self._peercert = peercert

    def get_extra_info(self, name):
        if name == "peercert":
            return {"subject": ()} if self._peercert else None
        if name == "ssl_object":
            return SimpleNamespace(getpeercert=lambda binary_form: self._der)
        return None


async def test_track_active_admin_adds_to_set(db):
    ac._track_active_admin_bg("alice")
    for _ in range(5):
        await asyncio.sleep(0)
    assert db.store["admin:active_last_5min"] == {"alice"}
    assert db.expires["admin:active_last_5min"] == 300


async def test_track_active_admin_skips_empty_and_prewarm(db):
    ac._track_active_admin_bg(None)
    ac._track_active_admin_bg("__prewarm__")
    await asyncio.sleep(0)
    assert db.store == {}


def test_track_active_admin_without_loop_is_noop(db):
    ac._track_active_admin_bg("alice")
    assert db.store == {}


async def test_track_active_admin_swallows_db_error(monkeypatch):
    class _Bad:
        async def sadd(self, *a):
            raise ConnectionError("down")

    monkeypatch.setattr("api.core.database.db", _Bad())
    ac._track_active_admin_bg("bob")
    for _ in range(5):
        await asyncio.sleep(0)
    assert not [t for t in ac._BACKGROUND_TASKS if not t.done()]


def test_tls_client_cert_from_transport(mw):
    pem, _serial, cert = make_cert()
    der = cert.public_bytes(serialization.Encoding.DER)
    req = _request(transport=_Transport(der))
    assert mw._get_tls_peer_cert_pem(req) == pem


def test_tls_client_cert_bad_transport_does_not_read_header(mw):
    pem, _serial, _cert = make_cert()
    req = _request(
        headers={"X-SSL-Client-Cert": pem.replace("\n", "%0A")},
        transport=_Transport(b"not-der"),
    )
    assert mw._get_tls_peer_cert_pem(req) is None


def test_tls_client_cert_ignores_non_pem_header(mw):
    req = _request(headers={"X-Client-Cert": "garbage"})
    assert mw._get_tls_peer_cert_pem(req) is None


async def _rebind(mw, monkeypatch, record, pem, verify=(True, None), revoked=False):
    monkeypatch.setattr(mw, "_get_tls_peer_cert_pem", lambda request: pem)
    monkeypatch.setattr(mw, "_verify_tls_certificate", AsyncMock(return_value=verify))
    monkeypatch.setattr(mw, "_check_revocation", AsyncMock(return_value=revoked))
    return await mw._tls_rebind_serial(_request())


async def test_tls_rebind_serial_accepts_pin_certificate(mw, db, monkeypatch):
    pem, serial, _cert = make_cert()
    db.store[f"cert_pin:{serial}"] = {"pin_hash": "h", "username": "admin"}
    assert await _rebind(mw, monkeypatch, None, pem) == serial


@pytest.mark.parametrize(
    "record",
    [
        None,
        {"status": "revoked", "pin_hash": "h"},
        {"two_fa_method": "passkey", "pin_hash": "h"},
        {"username": "admin"},
    ],
)
async def test_tls_rebind_serial_refuses_records(mw, db, monkeypatch, record):
    pem, serial, _cert = make_cert()
    if record is not None:
        db.store[f"cert_pin:{serial}"] = record
    assert await _rebind(mw, monkeypatch, record, pem) is None


async def test_tls_rebind_serial_refuses_failed_verify_or_revoked(mw, db, monkeypatch):
    pem, serial, _cert = make_cert()
    db.store[f"cert_pin:{serial}"] = {"pin_hash": "h", "username": "admin"}
    assert await _rebind(mw, monkeypatch, None, pem, verify=(False, "x")) is None
    assert await _rebind(mw, monkeypatch, None, pem, revoked=True) is None


async def test_tls_rebind_serial_no_pem_and_garbage(mw, monkeypatch):
    monkeypatch.setattr(mw, "_get_tls_peer_cert_pem", lambda request: None)
    assert await mw._tls_rebind_serial(_request()) is None
    monkeypatch.setattr(mw, "_get_tls_peer_cert_pem", lambda request: "junk")
    assert await mw._tls_rebind_serial(_request()) is None


async def test_passkey_rebind_scheduled_for_unbound_address(mw, monkeypatch):
    mgr = SimpleNamespace(get_identifiers_for_ip=AsyncMock(return_value={}))
    monkeypatch.setattr("api.certificates.network.cert_ip_binding_manager", mgr)
    sched = AsyncMock()
    monkeypatch.setattr(
        "api.auth.services.passkey_rebind.schedule_session_rebind", sched
    )
    await mw._maybe_schedule_passkey_rebind("admin", "10.0.0.2", "cred-1")
    await mw._maybe_schedule_passkey_rebind("admin", "10.0.0.2")
    await mw._maybe_schedule_passkey_rebind(None, "10.0.0.2")
    assert [c.args for c in sched.await_args_list] == [
        ("admin", "10.0.0.2", "cred-1"),
        ("admin", "10.0.0.2"),
    ]


async def test_passkey_rebind_skipped_for_bound_address(mw, monkeypatch):
    mgr = SimpleNamespace(
        get_identifiers_for_ip=AsyncMock(return_value={"device_uuid": "d"})
    )
    monkeypatch.setattr("api.certificates.network.cert_ip_binding_manager", mgr)
    sched = AsyncMock()
    monkeypatch.setattr(
        "api.auth.services.passkey_rebind.schedule_session_rebind", sched
    )
    await mw._maybe_schedule_passkey_rebind("admin", "10.0.0.2")
    sched.assert_not_awaited()
    mgr.get_identifiers_for_ip.side_effect = RuntimeError("x")
    await mw._maybe_schedule_passkey_rebind("admin", "10.0.0.2")
    sched.assert_not_awaited()


async def test_verify_user_uuid_matrix(mw):
    plain, _s, _c = make_cert()
    with_uuid, _s2, _c2 = make_cert(san_uri="urn:gadnet:user:abc-123")
    assert await mw._verify_user_uuid(plain, "abc-123") == (False, "no_uuid_in_cert")
    assert await mw._verify_user_uuid(with_uuid, None) == (True, None)
    assert await mw._verify_user_uuid(with_uuid, "abc-123") == (True, None)
    assert await mw._verify_user_uuid(with_uuid, "zzz-999") == (
        False,
        "uuid_mismatch",
    )


async def test_verify_user_uuid_error_allows(mw):
    from api.certificates import certificate_manager

    with patch.object(
        certificate_manager,
        "extract_user_uuid_from_cert",
        side_effect=RuntimeError("x"),
    ):
        assert await mw._verify_user_uuid("pem", "u") == (True, None)


async def test_note_presented_states_swallow_errors(mw, monkeypatch):
    class _Bad:
        async def set(self, *a, **k):
            raise ConnectionError("down")

    monkeypatch.setattr("api.core.database.db", _Bad())
    monkeypatch.setattr("api.certificates.mtls_mode.mtls_active", lambda: True)
    monkeypatch.setattr(
        "api.certificates.network.ip_binding.is_passkey_cert",
        AsyncMock(return_value=False),
    )
    assert await mw._note_certificate_presented("1", "1.1.1.1") is None
    assert await mw._note_certificate_not_presented(_request(), "1", "1.1.1.1") is None


async def test_verify_tls_certificate_outcomes(mw):
    pem, serial, cert = make_cert()
    _, exp_serial, expired = make_cert(
        days_valid=-1, not_before_offset=timedelta(days=-3)
    )
    _, fut_serial, future = make_cert(days_valid=5, not_before_offset=timedelta(days=1))

    def peer(certificate):
        return _request(
            transport=_Transport(certificate.public_bytes(serialization.Encoding.DER))
        )

    assert await mw._verify_tls_certificate(
        _request({"X-Client-Cert": pem}), serial, "admin"
    ) == (False, "no_tls_certificate")
    assert await mw._verify_tls_certificate(peer(cert), "1") == (
        False,
        "certificate_serial_mismatch",
    )
    assert await mw._verify_tls_certificate(peer(cert), serial) == (
        False,
        "certificate_identity_missing",
    )
    assert await mw._verify_tls_certificate(peer(expired), exp_serial) == (
        False,
        "certificate_expired",
    )
    assert await mw._verify_tls_certificate(peer(future), fut_serial) == (
        False,
        "certificate_not_yet_valid",
    )


async def test_verify_tls_certificate_real_chain_rejects_self_signed(mw):
    _, serial, cert = make_cert(common_name="admin")
    request = _request(
        transport=_Transport(cert.public_bytes(serialization.Encoding.DER))
    )
    assert await mw._verify_tls_certificate(request, serial, "admin") == (
        False,
        "certificate_chain_verification_failed",
    )


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        ({"username": "x", "roles": ["admin"], "is_active": True}, True),
        ({"username": "x", "roles": ["user"]}, False),
        ({"username": "x", "roles": ["admin"], "is_active": False}, False),
        (None, False),
    ],
)
async def test_is_active_admin_reads_the_record(monkeypatch, row, expected):
    monkeypatch.setattr(
        "api.auth.dependencies.get_user_by_username", AsyncMock(return_value=row)
    )
    assert await ac.AdminCertificateMiddleware._is_active_admin("x") is expected


async def test_is_active_admin_failure_and_empty(monkeypatch):
    monkeypatch.setattr(
        "api.auth.dependencies.get_user_by_username",
        AsyncMock(side_effect=RuntimeError("redis")),
    )
    assert await ac.AdminCertificateMiddleware._is_active_admin("x") is False
    assert await ac.AdminCertificateMiddleware._is_active_admin(None) is False


async def test_check_revocation_pads_and_reads_both_keys(mw, db):
    start = time.monotonic()
    assert await mw._check_revocation("5") is False
    assert time.monotonic() - start >= 0.045
    db.store["cert_revoked:5"] = True
    assert await mw._do_revocation_check("5", 1) is True


async def test_revocation_check_fails_closed_after_retries(mw, monkeypatch):
    calls = []

    class _Flaky:
        async def get(self, key):
            calls.append(key)
            raise ConnectionError("down")

    monkeypatch.setattr("api.core.database.db", _Flaky())
    monkeypatch.setattr("asyncio.sleep", AsyncMock())
    assert await mw._do_revocation_check("7", 2) is True
    assert calls.count("cert_revoked:7") == 2


async def test_revocation_check_crl_error_slot(mw, monkeypatch):
    class _Half:
        async def get(self, key):
            if key.startswith("crl_entry"):
                raise ConnectionError("down")

    monkeypatch.setattr("api.core.database.db", _Half())
    assert await mw._do_revocation_check("8", 1) is True


def _token(exp_delta, secret=None, **extra):
    from api.core.config import get_config

    cfg = get_config().security
    now = datetime.now(UTC)
    payload = {
        "exp": now + exp_delta,
        "iat": now - timedelta(hours=1),
        "aud": cfg.JWT_AUDIENCE,
        "iss": cfg.JWT_ISSUER,
        **extra,
    }
    return jwt.encode(
        payload, secret or cfg.JWT_SECRET_KEY, algorithm=cfg.JWT_ALGORITHM
    )


def test_jwt_is_merely_expired():
    assert ac.AdminCertificateMiddleware._jwt_is_merely_expired(
        _token(timedelta(minutes=-5))
    )
    assert not ac.AdminCertificateMiddleware._jwt_is_merely_expired(
        _token(timedelta(minutes=-5), secret="x" * 64)
    )
    assert not ac.AdminCertificateMiddleware._jwt_is_merely_expired("garbage")


def _security(monkeypatch, claims):
    sm = SimpleNamespace(verify_jwt_token=lambda token: claims)
    monkeypatch.setattr("api.core.lazy.get_security_manager", lambda: sm)


async def test_verify_jwt_if_present_paths(mw, monkeypatch):
    mgr = SimpleNamespace(verify_jwt_claims=AsyncMock(return_value=True))
    assert await mw._verify_jwt_if_present(_request(), "9", mgr) is None

    _security(monkeypatch, {"certificate_serial": "9", "2fa_verified": True})
    bearer = _request({"authorization": "Bearer abc"})
    assert await mw._verify_jwt_if_present(bearer, "9", mgr) is True
    mgr.verify_jwt_claims.assert_awaited_with(
        certificate_serial="9", jwt_cert_serial="9", jwt_2fa_verified=True
    )

    _security(monkeypatch, {"sub": "admin"})
    assert await mw._verify_jwt_if_present(bearer, "9", mgr) is None


async def test_verify_jwt_if_present_expired_vs_tampered(mw, monkeypatch):
    mgr = SimpleNamespace(verify_jwt_claims=AsyncMock())
    _security(monkeypatch, None)
    expired = _request(cookies={"gadnet_access_token": _token(timedelta(minutes=-1))})
    assert await mw._verify_jwt_if_present(expired, "9", mgr) is None
    forged = _request(cookies={"gadnet_access_token": "a.b.c"})
    assert await mw._verify_jwt_if_present(forged, "9", mgr) is False


async def test_verify_jwt_if_present_error_is_none(mw, monkeypatch):
    def _boom():
        raise RuntimeError("x")

    monkeypatch.setattr("api.core.lazy.get_security_manager", _boom)
    req = _request({"authorization": "Bearer abc"})
    assert await mw._verify_jwt_if_present(req, "9", SimpleNamespace()) is None


@pytest.fixture
def fp(monkeypatch):
    from api.devices import fingerprinting as fpm

    ns = SimpleNamespace(
        verify=AsyncMock(), register=AsyncMock(), recorded=[], module=fpm
    )
    monkeypatch.setattr(fpm.device_fingerprint_manager, "verify_fingerprint", ns.verify)
    monkeypatch.setattr(
        fpm.device_fingerprint_manager, "register_fingerprint", ns.register
    )
    monkeypatch.setattr(
        f"{MW}._record_ua_os_in_background",
        lambda ip, headers: ns.recorded.append(ip),
    )
    monkeypatch.setattr(f"{MW}.get_client_ip", lambda request: "192.168.1.9")
    return ns


@pytest.mark.parametrize(
    ("verdict", "confidence", "expected"),
    [
        ("NEW_DEVICE", 0.0, (False, True)),
        ("MATCH", 1.0, (False, True)),
        ("PARTIAL_MATCH", 0.85, (False, True)),
        ("MISMATCH", 0.2, (True, True)),
        ("MISMATCH", 0.7, (False, True)),
    ],
)
async def test_fingerprint_verdicts(mw, fp, verdict, confidence, expected):
    fp.verify.return_value = (
        getattr(fp.module.FingerprintVerifyResult, verdict),
        confidence,
    )
    req = _request({"user-agent": "Mozilla/5.0"})
    assert await mw._verify_device_fingerprint(req, "42") == expected
    assert fp.verify.await_args.kwargs["certificate_serial"] == "42"
    assert fp.recorded == ["192.168.1.9"]
    assert fp.register.await_count == (1 if verdict == "NEW_DEVICE" else 0)


async def test_fingerprint_unknown_result_and_error(mw, fp):
    fp.verify.return_value = ("other", 0.0)
    assert await mw._verify_device_fingerprint(_request(), "1") == (False, False)
    fp.verify.side_effect = RuntimeError("x")
    assert await mw._verify_device_fingerprint(_request(), "1") == (False, False)


async def test_fingerprint_disabled(mw, fp, monkeypatch):
    cfg = SimpleNamespace(security=SimpleNamespace(DEVICE_FINGERPRINTING_ENABLED=False))
    monkeypatch.setattr("api.core.config.get_config", lambda: cfg)
    assert await mw._verify_device_fingerprint(_request(), "1") == (False, False)
    fp.verify.assert_not_awaited()


async def test_extend_transition_token_only_on_setup_ap(mw, monkeypatch):
    from api.auth.services import zone_assigner

    ext = AsyncMock(return_value=True)
    monkeypatch.setattr(zone_assigner, "extend_transition_token", ext)
    monkeypatch.setattr(
        "api.core.config.is_setup_ap_ip", lambda ip: ip.startswith("192.168.100.")
    )
    await mw._extend_transition_token_if_setup_ap("s1", "192.168.1.5")
    ext.assert_not_awaited()
    await mw._extend_transition_token_if_setup_ap("s1", "192.168.100.5")
    ext.assert_awaited_once_with("s1")
    ext.side_effect = RuntimeError("x")
    assert await mw._extend_transition_token_if_setup_ap("s1", "192.168.100.5") is None


@pytest.fixture
def pending_flow(mw, db, monkeypatch):
    from api.auth.models import User
    from api.certificates.network.ip_binding import CertificateIPBinding

    user = User(
        uuid="account-a",
        username="admin",
        full_name="Admin",
        email="admin@example.test",
        hashed_password="test-only",
        roles=["admin"],
    )
    db.users["admin"] = user.model_dump()
    binding = CertificateIPBinding(
        certificate_serial="OWN",
        device_uuid="device-a",
        username="admin",
        user_uuid="account-a",
        zone="admin",
        ip_address="10.0.0.6",
    )
    owner = {"certificate_serial": "OWN", "device_uuid": "device-a"}
    manager = SimpleNamespace(
        get_pending_binding=AsyncMock(return_value=binding),
        consume_pending_binding=AsyncMock(return_value=owner),
        bind=AsyncMock(),
    )
    monkeypatch.setattr("api.certificates.network.cert_ip_binding_manager", manager)
    monkeypatch.setattr(mw, "_check_revocation", AsyncMock(return_value=False))
    monkeypatch.setattr(mw, "_verify_bound_transport", AsyncMock(return_value=None))
    return manager, binding, owner


async def test_pending_without_request_does_not_read_or_mutate(mw, pending_flow):
    manager, _, _ = pending_flow
    assert await mw._check_pending_transition("10.0.0.7") is None
    manager.get_pending_binding.assert_not_awaited()
    manager.consume_pending_binding.assert_not_awaited()


async def test_pending_transition_requires_original_binding(mw, pending_flow):
    manager, _, _ = pending_flow
    manager.get_pending_binding.return_value = None
    assert await mw._check_pending_transition("10.0.0.7", _request()) is None
    manager.consume_pending_binding.assert_not_awaited()
    manager.bind.assert_not_awaited()


async def test_pending_transition_consumes_authenticated_snapshot(mw, pending_flow):
    manager, binding, owner = pending_flow
    request = _request()
    assert await mw._check_pending_transition("10.0.0.7", request) == owner
    mw._verify_bound_transport.assert_awaited_once_with(request, "OWN", binding)
    manager.consume_pending_binding.assert_awaited_once_with("10.0.0.7", binding)
    manager.bind.assert_not_awaited()


@pytest.mark.parametrize("stage", ["plan", "consume"])
async def test_pending_transition_error_denies(mw, pending_flow, stage):
    manager, _, _ = pending_flow
    target = (
        manager.get_pending_binding
        if stage == "plan"
        else manager.consume_pending_binding
    )
    target.side_effect = RuntimeError("unavailable")
    assert await mw._check_pending_transition("10.0.0.7", _request()) is None
    manager.bind.assert_not_awaited()


async def test_pending_transition_consumer_refusal_denies(mw, pending_flow):
    manager, _, _ = pending_flow
    manager.consume_pending_binding.return_value = None
    assert await mw._check_pending_transition("10.0.0.7", _request()) is None


@pytest.mark.parametrize("fault", ["missing", "inactive", "member"])
async def test_pending_transition_requires_current_admin(mw, db, pending_flow, fault):
    manager, _, _ = pending_flow
    if fault == "missing":
        db.users.clear()
    elif fault == "inactive":
        db.users["admin"]["is_active"] = False
    else:
        db.users["admin"]["roles"] = ["user"]
    assert await mw._check_pending_transition("10.0.0.7", _request()) is None
    manager.consume_pending_binding.assert_not_awaited()


@pytest.mark.parametrize("denial", ["revocation", "transport"])
async def test_pending_transition_requires_unrevoked_transport(
    mw, pending_flow, denial
):
    from starlette.responses import Response

    manager, _, _ = pending_flow
    if denial == "revocation":
        mw._check_revocation.return_value = True
    else:
        mw._verify_bound_transport.return_value = Response(status_code=403)
    assert await mw._check_pending_transition("10.0.0.7", _request()) is None
    manager.consume_pending_binding.assert_not_awaited()


@pytest.mark.parametrize(
    "change,expected",
    [
        ({"username": "other"}, False),
        ({"username": None}, False),
        ({"roles": "administrator"}, False),
        ({"roles": "admin"}, False),
        ({"roles": {"admin": True}}, False),
        ({"roles": ("admin",)}, False),
        ({"is_active": "false"}, False),
        ({"is_active": 1}, False),
        ({}, True),
        ({"is_active": False}, False),
        ({"roles": ["user"]}, False),
    ],
)
async def test_active_admin_record_has_exact_identity_and_types(
    monkeypatch, change, expected
):
    row = {
        "username": "admin",
        "uuid": "account-a",
        "roles": ["admin"],
        "is_active": True,
        **change,
    }
    monkeypatch.setattr(
        "api.auth.dependencies.get_user_by_username", AsyncMock(return_value=row)
    )
    assert await ac.AdminCertificateMiddleware._is_active_admin("admin") is expected
