from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware

MW = "api.infrastructure.middleware.admin_cert"


def _self_signed_pem() -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "admin")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode(), str(
        cert.serial_number
    )


def _request(accept: str = "text/html") -> MagicMock:
    req = MagicMock()
    req.headers = {"host": "admin.gadnet:8443", "accept": accept}
    req.url.path = "/admin/"
    req.method = "GET"
    req.cookies = {}
    req.scope = {}
    req.state = MagicMock()
    return req


def _unbound_manager() -> MagicMock:
    manager = MagicMock()
    manager.get_identifiers_for_ip = AsyncMock(
        return_value={"device_uuid": None, "certificate_serial": None}
    )
    manager.PREFIX_IP_TO_CERT = "ip_cert_binding"
    return manager


async def _dispatch(
    *, peer_pem: str | None, pin_record: dict | None, revoked: bool = False
):
    middleware = AdminCertificateMiddleware(app=MagicMock())
    call_next = AsyncMock(return_value="downstream")
    db = MagicMock()
    db.get = AsyncMock(
        side_effect=lambda key, *a, **k: (
            pin_record if key.startswith("cert_pin:") else None
        )
    )
    with (
        patch(f"{MW}.get_client_ip", return_value="192.168.1.221"),
        patch(f"{MW}.os.environ", {}),
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.certificates.network.cert_ip_binding_manager", _unbound_manager()),
        patch.object(
            AdminCertificateMiddleware,
            "_check_pending_transition",
            AsyncMock(return_value=None),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_get_tls_peer_cert_pem",
            return_value=peer_pem,
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_verify_tls_certificate",
            AsyncMock(return_value=(True, None)),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_check_revocation",
            AsyncMock(return_value=revoked),
        ),
        patch("api.core.database.db", db),
    ):
        return await middleware.dispatch(_request(), call_next)


@pytest.mark.asyncio
async def test_presented_cert_with_pin_record_goes_to_verify_pin():
    pem, serial = _self_signed_pem()
    response = await _dispatch(
        peer_pem=pem,
        pin_record={"pin_hash": "x", "two_fa_method": "pin", "username": "admin"},
    )

    assert response.status_code == 303
    location = response.headers["location"]
    assert location.startswith(
        f"/registration/certificate/verify-pin?cert_serial={serial}&reason=rebind"
    )
    assert "redirect=/admin/" in location


@pytest.mark.asyncio
async def test_no_peer_cert_falls_through_to_login():
    response = await _dispatch(peer_pem=None, pin_record={"pin_hash": "x"})

    assert response.status_code == 303
    assert response.headers["location"].startswith("/auth/login?reason=cert_required")


@pytest.mark.asyncio
async def test_unknown_cert_falls_through_to_login():
    pem, _ = _self_signed_pem()
    response = await _dispatch(peer_pem=pem, pin_record=None)

    assert response.headers["location"].startswith("/auth/login?reason=cert_required")


@pytest.mark.asyncio
async def test_revoked_cert_falls_through_to_login():
    pem, _ = _self_signed_pem()
    response = await _dispatch(
        peer_pem=pem, pin_record={"pin_hash": "x", "status": "revoked"}
    )

    assert response.headers["location"].startswith("/auth/login?reason=cert_required")


@pytest.mark.asyncio
async def test_crl_revoked_cert_falls_through_to_login():
    pem, _ = _self_signed_pem()
    response = await _dispatch(peer_pem=pem, pin_record={"pin_hash": "x"}, revoked=True)

    assert response.headers["location"].startswith("/auth/login?reason=cert_required")


@pytest.mark.asyncio
async def test_passkey_cert_has_no_pin_to_enter():
    pem, _ = _self_signed_pem()
    response = await _dispatch(peer_pem=pem, pin_record={"two_fa_method": "passkey"})

    assert response.headers["location"].startswith("/auth/login?reason=cert_required")


@pytest.mark.asyncio
async def test_api_caller_gets_the_rebind_verify_url_not_a_dead_login_url():
    pem, serial = _self_signed_pem()
    middleware = AdminCertificateMiddleware(app=MagicMock())
    db = MagicMock()
    db.get = AsyncMock(
        side_effect=lambda key, *a, **k: (
            {"pin_hash": "x"} if key.startswith("cert_pin:") else None
        )
    )
    with (
        patch(f"{MW}.get_client_ip", return_value="192.168.1.221"),
        patch(f"{MW}.os.environ", {}),
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.certificates.network.cert_ip_binding_manager", _unbound_manager()),
        patch.object(
            AdminCertificateMiddleware,
            "_check_pending_transition",
            AsyncMock(return_value=None),
        ),
        patch.object(
            AdminCertificateMiddleware, "_get_tls_peer_cert_pem", return_value=pem
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_verify_tls_certificate",
            AsyncMock(return_value=(True, None)),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_check_revocation",
            AsyncMock(return_value=False),
        ),
        patch("api.core.database.db", db),
    ):
        with_cert = await middleware.dispatch(
            _request(accept="application/json"), AsyncMock()
        )
    with (
        patch(f"{MW}.get_client_ip", return_value="192.168.1.221"),
        patch(f"{MW}.os.environ", {}),
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.certificates.network.cert_ip_binding_manager", _unbound_manager()),
        patch.object(
            AdminCertificateMiddleware,
            "_check_pending_transition",
            AsyncMock(return_value=None),
        ),
        patch.object(
            AdminCertificateMiddleware, "_get_tls_peer_cert_pem", return_value=None
        ),
    ):
        without_cert = await middleware.dispatch(
            _request(accept="application/json"), AsyncMock()
        )

    import json

    assert with_cert.status_code == 403
    body = json.loads(with_cert.body)
    assert body["error"] == "binding_data_unavailable"
    assert body["verify_url"].startswith(
        f"/registration/certificate/verify-pin?cert_serial={serial}"
    )
    assert without_cert.status_code == 401
    assert json.loads(without_cert.body)["login_url"] == "/auth/login"


def _bound_manager(serial: str) -> MagicMock:
    binding = MagicMock()
    binding.expires_at = None
    binding.certificate_serial = serial
    binding.device_uuid = None
    binding.ip_address = "192.168.1.6"
    binding.username = "admin"
    binding.user_uuid = None
    binding.two_fa_verified = True
    binding.zone = "admin"
    manager = MagicMock()
    manager.get_identifiers_for_ip = AsyncMock(
        return_value={"device_uuid": None, "certificate_serial": serial}
    )
    manager.get_binding_by_uuid = AsyncMock(return_value=None)
    manager.get_binding = AsyncMock(return_value=binding)
    manager.touch = AsyncMock()
    manager.PREFIX_IP_TO_CERT = "ip_cert_binding"
    return manager


async def _dispatch_bound(*, tls_result, jwt_result):
    middleware = AdminCertificateMiddleware(app=MagicMock())
    _, serial = _self_signed_pem()
    with (
        patch(f"{MW}.get_client_ip", return_value="192.168.1.6"),
        patch(f"{MW}.os.environ", {}),
        patch("api.core.config.IS_WINDOWS", False),
        patch(
            "api.certificates.network.cert_ip_binding_manager", _bound_manager(serial)
        ),
        patch(
            "api.auth.dependencies.get_user_by_username",
            AsyncMock(return_value={"username": "admin", "roles": ["admin"]}),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_verify_tls_certificate",
            AsyncMock(return_value=tls_result),
        ),
        patch.object(
            AdminCertificateMiddleware, "_get_tls_peer_cert_pem", return_value=None
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_check_revocation",
            AsyncMock(return_value=False),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_verify_jwt_if_present",
            AsyncMock(return_value=jwt_result),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_verify_device_fingerprint",
            AsyncMock(return_value=(False, False)),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_extend_transition_token_if_setup_ap",
            AsyncMock(),
        ),
        patch(f"{MW}._track_active_admin_bg"),
    ):
        return await middleware.dispatch(
            _request(), AsyncMock(return_value="downstream")
        )


@pytest.mark.asyncio
async def test_rejected_presented_certificate_is_reported_as_certificate_rejected():
    response = await _dispatch_bound(
        tls_result=(False, "certificate_chain_verification_failed"), jwt_result=None
    )

    assert response.status_code == 303
    assert response.headers["location"].startswith(
        "/auth/login?reason=certificate_rejected&"
    )


@pytest.mark.asyncio
async def test_bad_jwt_claims_stay_authentication_failed():
    response = await _dispatch_bound(tls_result=(True, None), jwt_result=False)

    assert response.status_code == 303
    assert response.headers["location"].startswith(
        "/auth/login?reason=authentication_failed&"
    )


@pytest.mark.asyncio
async def test_bound_ip_without_certificate_or_session_is_refused():
    response = await _dispatch_bound(
        tls_result=(False, "no_tls_certificate"), jwt_result=None
    )

    assert response.status_code == 303
    assert "reason=authentication_failed" in response.headers["location"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "claims, allowed",
    [
        (None, False),
        ({"username": "admin", "certificate_serial": "c1", "2fa_verified": True}, True),
        ({"sub": "admin", "certificate_serial": "c1", "2fa_verified": True}, True),
        (
            {"username": "other", "certificate_serial": "c1", "2fa_verified": True},
            False,
        ),
        (
            {"username": "admin", "certificate_serial": "other", "2fa_verified": True},
            False,
        ),
        (
            {"username": "admin", "certificate_serial": "c1", "2fa_verified": "true"},
            False,
        ),
    ],
)
async def test_certless_session_requires_live_matching_identity(claims, allowed):
    request = _request()
    request.cookies = {"gadnet_access_token": "session-token"}
    if claims is not None:
        claims = {"sid": "session-one", **claims}
    validator = AsyncMock(return_value=claims)
    with patch(
        "api.auth.middleware.AuthenticationMiddleware.authorise_jwt_for_request",
        validator,
    ):
        result = await AdminCertificateMiddleware(MagicMock())._has_bound_session(
            request, "c1", "admin"
        )
    assert result is allowed
    validator.assert_awaited_once_with("session-token", request)


@pytest.mark.asyncio
async def test_certless_session_fails_closed_when_session_store_fails():
    request = _request()
    request.headers["authorization"] = "Bearer session-token"
    with patch(
        "api.auth.middleware.AuthenticationMiddleware.authorise_jwt_for_request",
        AsyncMock(side_effect=RuntimeError("unavailable")),
    ):
        assert not await AdminCertificateMiddleware(MagicMock())._has_bound_session(
            request, "c1", "admin"
        )


_ADMIN_ROW = {"username": "admin", "roles": ["admin"], "is_active": True}


async def _dispatch_bound_with_cookie(*, claims, tls_result, user_row=_ADMIN_ROW):
    middleware = AdminCertificateMiddleware(app=MagicMock())
    _, serial = _self_signed_pem()
    request = _request()
    request.cookies = {"gadnet_access_token": "cookie"}
    tls_verify = AsyncMock(return_value=tls_result)
    with (
        patch(f"{MW}.get_client_ip", return_value="192.168.1.6"),
        patch(f"{MW}.os.environ", {}),
        patch("api.core.config.IS_WINDOWS", False),
        patch(
            "api.auth.middleware.AuthenticationMiddleware.authorise_jwt_for_request",
            AsyncMock(return_value=claims),
        ),
        patch(
            "api.auth.dependencies.get_user_by_username",
            AsyncMock(return_value=user_row),
        ),
        patch(
            "api.certificates.network.cert_ip_binding_manager", _bound_manager(serial)
        ),
        patch.object(AdminCertificateMiddleware, "_verify_tls_certificate", tls_verify),
        patch.object(
            AdminCertificateMiddleware, "_get_tls_peer_cert_pem", return_value=None
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_check_revocation",
            AsyncMock(return_value=False),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_verify_jwt_if_present",
            AsyncMock(return_value=None),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_verify_device_fingerprint",
            AsyncMock(return_value=(False, False)),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_extend_transition_token_if_setup_ap",
            AsyncMock(),
        ),
        patch(f"{MW}._track_active_admin_bg"),
    ):
        response = await middleware.dispatch(
            request, AsyncMock(return_value="downstream")
        )
    return response, tls_verify


@pytest.mark.asyncio
async def test_member_passkey_on_the_admins_bound_ip_is_refused():
    response, tls_verify = await _dispatch_bound_with_cookie(
        claims={"auth_method": "webauthn", "username": "kid", "sub": "kid"},
        tls_result=(True, None),
        user_row={"username": "kid", "roles": ["user"], "is_active": True},
    )

    assert response != "downstream"
    assert response.status_code == 303
    assert response.headers["location"] == "/member/"
    tls_verify.assert_not_awaited()


@pytest.mark.asyncio
async def test_passkey_session_is_admitted_before_any_certificate_work():
    response, tls_verify = await _dispatch_bound_with_cookie(
        claims={"auth_method": "webauthn", "username": "admin", "sub": "admin"},
        tls_result=(False, "certificate_chain_verification_failed"),
    )

    assert response == "downstream"
    tls_verify.assert_not_awaited()


@pytest.mark.asyncio
async def test_pin_session_does_not_override_a_rejected_certificate():
    response, tls_verify = await _dispatch_bound_with_cookie(
        claims={"auth_method": "certificate_pin", "username": "admin"},
        tls_result=(False, "certificate_chain_verification_failed"),
    )

    tls_verify.assert_awaited_once()
    assert response.status_code == 303
    assert response.headers["location"].startswith(
        "/auth/login?reason=certificate_rejected&"
    )
