from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.responses import JSONResponse

from api.certificates import mtls_mode

ROUTES = "api.registration.certificate.verification_routes"
SERIAL = "273868584903047308687103106815307727455824071780"
DEVICE_UUID = "d037cb38-c950-4650-8b1e-000000000001"


def _db(store: dict) -> MagicMock:
    m = MagicMock()
    m.get = AsyncMock(side_effect=lambda key, *a, **k: store.get(key))
    m.get_user_safe = AsyncMock(
        side_effect=lambda username, *a, **k: store.get(f"users:{username}")
    )
    return m


@pytest.mark.asyncio
async def test_certificate_admin_turns_the_listener_to_cert_optional():
    store = {
        "system:admin_configured": {"configured": True, "username": "admin"},
        "users:admin": {
            "uuid": "u1",
            "username": "admin",
            "roles": ["admin"],
            "auth_method": "certificate",
            "certificate_serial": SERIAL,
        },
        f"cert_pin:{SERIAL}": {"pin_hash": "x"},
    }
    with patch.object(mtls_mode, "read_override", return_value=None):
        decision = await mtls_mode.resolve_mtls_mode(_db(store), debug_mode=False)

    assert decision.enabled is True
    assert decision.reason == "auto:certificate-admin"


@pytest.mark.asyncio
async def test_passkey_admin_keeps_cert_none():
    store = {
        "system:admin_configured": {"configured": True, "username": "admin"},
        "users:admin": {"uuid": "u1", "username": "admin", "roles": ["admin"]},
        "user_webauthn_creds:u1": [{"id": "c"}],
    }
    with patch.object(mtls_mode, "read_override", return_value=None):
        decision = await mtls_mode.resolve_mtls_mode(_db(store), debug_mode=False)

    assert decision.enabled is False
    assert decision.reason == "auto:passkey-admin"


@pytest.mark.asyncio
async def test_no_admin_yet_keeps_cert_none():
    with patch.object(mtls_mode, "read_override", return_value=None):
        decision = await mtls_mode.resolve_mtls_mode(_db({}), debug_mode=False)

    assert decision.enabled is False
    assert decision.reason == "auto:no-admin"


@pytest.mark.asyncio
async def test_redis_error_falls_to_cert_none_and_says_so():
    db = MagicMock()
    db.get = AsyncMock(side_effect=RuntimeError("redis down"))
    with patch.object(mtls_mode, "read_override", return_value=None):
        decision = await mtls_mode.resolve_mtls_mode(db, debug_mode=False)

    assert decision.enabled is False
    assert decision.reason == "auto:error"


@pytest.mark.parametrize(
    ("forced", "enabled", "reason"),
    [(True, True, "override:on"), (False, False, "override:off")],
)
@pytest.mark.asyncio
async def test_override_file_wins_over_the_admin_kind(forced, enabled, reason):
    store = {
        "system:admin_configured": {"configured": True, "username": "admin"},
        "users:admin": {"uuid": "u1", "username": "admin", "roles": ["admin"]},
        "user_webauthn_creds:u1": [{"id": "c"}],
    }
    db = _db(store)
    recorded = []
    with (
        patch.object(mtls_mode, "read_override", return_value=forced),
        patch.object(
            mtls_mode, "_record_admin_kind", side_effect=lambda k, d: recorded.append(k)
        ),
    ):
        decision = await mtls_mode.resolve_mtls_mode(db, debug_mode=False)

    assert (decision.enabled, decision.reason) == (enabled, reason)
    assert recorded == ["passkey"]


@pytest.mark.asyncio
async def test_admin_kind_is_recorded_for_root_scripts(tmp_path):
    store = {
        "system:admin_configured": {"configured": True, "username": "admin"},
        "users:admin": {"uuid": "u1", "username": "admin", "roles": ["admin"]},
        "user_webauthn_creds:u1": [{"id": "c"}],
    }
    path = tmp_path / "admin-authenticator-kind"
    with (
        patch.object(mtls_mode, "read_override", return_value=None),
        patch.object(mtls_mode, "admin_kind_state_path", return_value=path),
    ):
        await mtls_mode.resolve_mtls_mode(_db(store), debug_mode=False)
    assert path.read_text(encoding="utf-8").strip() == "passkey"


def test_read_override_parses_only_one_and_zero(tmp_path):
    path = tmp_path / "mtls_enabled"
    with patch.object(mtls_mode, "override_path", return_value=path):
        assert mtls_mode.read_override(False) is None
        path.write_text("1\n")
        assert mtls_mode.read_override(False) is True
        path.write_text("0")
        assert mtls_mode.read_override(False) is False
        path.write_text("auto")
        assert mtls_mode.read_override(False) is None


def _self_signed(serial: int) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "admin")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _request() -> MagicMock:
    request = MagicMock()
    request.headers = {"user-agent": "pytest"}
    request.cookies = {}
    request.scope = {}
    return request


def _limiter() -> SimpleNamespace:
    return SimpleNamespace(
        check_auth_rate_limit=AsyncMock(return_value=(True, {})),
        record_auth_failure=AsyncMock(),
        record_auth_success=AsyncMock(),
    )


def _manager(bound: bool) -> MagicMock:
    manager = MagicMock()
    manager.get_identifiers_for_ip = AsyncMock(
        return_value=(
            {"device_uuid": DEVICE_UUID, "certificate_serial": SERIAL}
            if bound
            else {"device_uuid": None, "certificate_serial": None}
        )
    )
    manager.get_binding = AsyncMock(return_value=None)

    async def owned_binding(identifier, **kwargs):
        return await manager.get_binding(identifier)

    manager.get_owned_binding = AsyncMock(side_effect=owned_binding)
    from api.certificates.network.ip_binding import CertificateIPBinding

    manager.bind = AsyncMock(side_effect=lambda **kw: CertificateIPBinding(**kw))
    manager.mark_2fa_verified = AsyncMock(return_value=True)
    return manager


async def _post_pin(*, mtls: bool, bound: bool, peer_pem: str | None, chain_ok=True):
    from api.registration.certificate.schemas import CertificatePinVerifyRequest
    from api.registration.certificate.verification_routes import verify_certificate_pin

    store = {
        f"cert_pin:{SERIAL}": {
            "username": "admin",
            "pin_hash": "x",
            "roles": ["admin"],
            "device_uuid": DEVICE_UUID,
            "certificate_serial": SERIAL,
        },
        f"cert_pin:device:{DEVICE_UUID}": {
            "username": "admin",
            "certificate_serial": SERIAL,
        },
    }
    fake_db = SimpleNamespace(
        get_user_safe=AsyncMock(
            return_value={
                "uuid": "test-account",
                "username": "admin",
                "full_name": "Admin",
                "email": "admin@example.com",
                "hashed_password": "x",
                "roles": ["admin"],
                "is_active": True,
            }
        ),
        get=AsyncMock(side_effect=lambda key, *a, **k: store.get(key)),
        delete=AsyncMock(return_value=True),
    )
    validate = AsyncMock(
        return_value=SimpleNamespace(
            is_valid=True,
            is_locked=False,
            is_revoked=False,
            error_message=None,
            remaining_seconds=None,
            username="admin",
        )
    )
    limiter = _limiter()
    manager = _manager(bound)
    complete = AsyncMock(return_value=(JSONResponse({"success": True}), {"a": "t"}))
    limiter.create_2fa_complete_response = complete
    with (
        patch(f"{ROUTES}.get_client_ip", return_value="192.168.1.221"),
        patch(f"{ROUTES}.db", fake_db),
        patch("api.registration.certificate._helpers.token_utils.db", fake_db),
        patch(f"{ROUTES}._pin_rate_limiter", return_value=limiter),
        patch(
            f"{ROUTES}.pin_validator",
            SimpleNamespace(validate_certificate_pin=validate),
        ),
        patch(f"{ROUTES}.create_2fa_complete_response", complete),
        patch(f"{ROUTES}.handle_vlan_transition", AsyncMock(return_value=None)),
        patch(
            f"{ROUTES}.build_admin_migration_descriptor",
            AsyncMock(return_value={"admin_migration_pending": True}),
        ),
        patch(f"{ROUTES}.set_auth_cookie", MagicMock()),
        patch(
            f"{ROUTES}.audit_logger", SimpleNamespace(log_security_event=AsyncMock())
        ),
        patch("api.certificates.network.cert_ip_binding_manager", manager),
        patch("api.certificates.network.ip_binding.cert_ip_binding_manager", manager),
        patch("api.certificates.mtls_mode.mtls_active", return_value=mtls),
        patch("api.certificates.tls_peer.get_tls_peer_cert_pem", return_value=peer_pem),
        patch(
            "api.certificates.certificate_manager",
            SimpleNamespace(verify_certificate=AsyncMock(return_value=chain_ok)),
        ),
    ):
        body = CertificatePinVerifyRequest(device_uuid=DEVICE_UUID, cert_pin="1234")
        response = await verify_certificate_pin(_request(), body)
    return response, validate, limiter


@pytest.mark.asyncio
async def test_unbound_caller_without_certificate_is_refused_before_the_pin():
    response, validate, limiter = await _post_pin(mtls=True, bound=False, peer_pem=None)

    assert response.status_code == 403
    assert b"certificate_required" in response.body
    validate.assert_not_awaited()
    limiter.record_auth_failure.assert_awaited_once()


@pytest.mark.asyncio
async def test_unbound_caller_with_someone_elses_certificate_is_refused():
    other = _self_signed(int(SERIAL) + 1)
    response, validate, _ = await _post_pin(mtls=True, bound=False, peer_pem=other)

    assert response.status_code == 403
    assert b"certificate_mismatch" in response.body
    validate.assert_not_awaited()


@pytest.mark.asyncio
async def test_unbound_caller_with_a_bad_chain_is_refused():
    pem = _self_signed(int(SERIAL))
    response, validate, _ = await _post_pin(
        mtls=True, bound=False, peer_pem=pem, chain_ok=False
    )

    assert response.status_code == 403
    validate.assert_not_awaited()


@pytest.mark.asyncio
async def test_unbound_caller_with_its_own_certificate_reaches_the_pin():
    pem = _self_signed(int(SERIAL))
    response, validate, _ = await _post_pin(mtls=True, bound=False, peer_pem=pem)

    assert response.status_code == 200
    validate.assert_awaited_once()


@pytest.mark.asyncio
async def test_cert_none_listener_keeps_the_pin_only_rebind():
    response, validate, _ = await _post_pin(mtls=False, bound=False, peer_pem=None)

    assert response.status_code == 200
    validate.assert_awaited_once()


@pytest.mark.asyncio
async def test_bound_caller_never_needs_the_certificate():
    response, validate, _ = await _post_pin(mtls=True, bound=True, peer_pem=None)

    assert response.status_code == 200
    validate.assert_awaited_once()


@pytest.mark.asyncio
async def test_pin_session_is_marked_certificate_pin_not_webauthn():
    response, _, limiter = await _post_pin(mtls=True, bound=True, peer_pem=None)

    assert response.status_code == 200
    complete = limiter.create_2fa_complete_response
    complete.assert_awaited_once()
    assert complete.await_args.kwargs["auth_method"] == "certificate_pin"


@pytest.mark.asyncio
async def test_pin_page_shows_the_certificate_required_message_instead_of_the_form():
    from api.registration.certificate.verification_routes import verify_pin_page

    store = {f"cert_pin:{SERIAL}": {"pin_hash": "x", "username": "admin"}}
    fake_db = SimpleNamespace(
        get=AsyncMock(side_effect=lambda key, *a, **k: store.get(key)),
        set=AsyncMock(return_value=True),
    )
    captured: dict = {}

    def _render(request=None, name=None, context=None, **kwargs):
        captured.update(context or {})
        return JSONResponse({"rendered": name})

    request = _request()
    request.state = SimpleNamespace(csp_nonce=None)
    with (
        patch(f"{ROUTES}.get_client_ip", return_value="192.168.1.221"),
        patch(f"{ROUTES}.db", fake_db),
        patch(f"{ROUTES}._templates.TemplateResponse", side_effect=_render),
        patch("api.certificates.network.cert_ip_binding_manager", _manager(False)),
        patch(
            "api.certificates.network.ip_binding.cert_ip_binding_manager",
            _manager(False),
        ),
        patch("api.certificates.mtls_mode.mtls_active", return_value=True),
        patch("api.certificates.tls_peer.get_tls_peer_cert_pem", return_value=None),
    ):
        await verify_pin_page(
            request, cert_serial=SERIAL, redirect="/admin/", reason="rebind"
        )

    assert captured["tls_cert_required"] is True
    assert captured["redirect"] == "/admin/"
