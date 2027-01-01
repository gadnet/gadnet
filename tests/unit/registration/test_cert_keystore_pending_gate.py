from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.responses import JSONResponse
from test_verify_installation_keystore import (  # noqa: F401
    PEM,
    SERIAL,
    TOKEN,
    VERIFICATION,
    _body,
    _Db,
    _generate_body,
    _request,
    evaluate,
    main_loop,
    supersede_env,
)

from api.registration.certificate import tls_probe

ROUTES = "api.registration.certificate.verification_routes"
DEVICE_UUID = "9e4cef24-1d3f-43aa-9c1e-000000000000"


@pytest.fixture
def store(monkeypatch):
    db = _Db()
    monkeypatch.setattr("api.core.database.db", db)
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: False)
    return db


@pytest.mark.asyncio
async def test_pending_marker_names_its_admin_and_the_proof_clears_it(store):
    await tls_probe.mark_keystore_pending(SERIAL, "admin", DEVICE_UUID, "u1")

    pending = await tls_probe.keystore_pending_for_user("admin")
    assert pending is not None and pending["serial"] == SERIAL
    assert await tls_probe.keystore_pending_for_user("someone-else") is None

    await tls_probe.mark_keystore_verified(SERIAL, "192.168.1.2", "ua")
    assert await tls_probe.keystore_pending_record() is None


@pytest.mark.asyncio
async def test_a_proof_for_another_serial_leaves_the_marker(store):
    await tls_probe.mark_keystore_pending(SERIAL, "admin", DEVICE_UUID, "u1")
    await tls_probe.mark_keystore_verified("1234", "192.168.1.2", "ua")
    assert await tls_probe.keystore_pending_record() is not None


@pytest.mark.asyncio
async def test_waived_environments_neither_write_nor_enforce(store, monkeypatch):
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: True)
    await tls_probe.mark_keystore_pending(SERIAL, "admin", DEVICE_UUID, "u1")
    assert tls_probe.KEYSTORE_PENDING_KEY not in store.store
    store.store[tls_probe.KEYSTORE_PENDING_KEY] = {
        "serial": SERIAL,
        "username": "admin",
    }
    assert await tls_probe.keystore_pending_for_user("admin") is None


@pytest.mark.asyncio
async def test_no_marker_means_nothing_pending(store):
    assert await tls_probe.keystore_pending_for_user("admin") is None


def _verify_pin_patches(pending, issue, manager, mint):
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
        get=AsyncMock(return_value={"roles": ["admin"]}),
        delete=AsyncMock(return_value=True),
    )
    limiter = SimpleNamespace(
        check_auth_rate_limit=AsyncMock(return_value=(True, {})),
        record_auth_failure=AsyncMock(),
        record_auth_success=AsyncMock(),
    )
    pin_ok = SimpleNamespace(
        is_valid=True,
        is_locked=False,
        is_revoked=False,
        error_message=None,
        remaining_seconds=None,
        username="admin",
    )
    return [
        patch(f"{ROUTES}.get_client_ip", return_value="192.168.1.2"),
        patch(f"{ROUTES}.db", fake_db),
        patch("api.registration.certificate._helpers.token_utils.db", fake_db),
        patch(f"{ROUTES}.create_2fa_complete_response", issue),
        patch(f"{ROUTES}.handle_vlan_transition", AsyncMock(return_value=None)),
        patch(
            f"{ROUTES}.build_admin_migration_descriptor",
            AsyncMock(return_value={}),
        ),
        patch(f"{ROUTES}.set_auth_cookie", MagicMock()),
        patch(f"{ROUTES}._pin_rate_limiter", return_value=limiter),
        patch(
            f"{ROUTES}.audit_logger", SimpleNamespace(log_security_event=AsyncMock())
        ),
        patch(
            f"{ROUTES}.pin_validator",
            SimpleNamespace(validate_certificate_pin=AsyncMock(return_value=pin_ok)),
        ),
        patch(
            "api.registration.certificate.tls_probe.keystore_pending_for_user",
            AsyncMock(return_value=pending),
        ),
        patch("api.registration.certificate.core_routes.mint_certificate_resume", mint),
        patch("api.certificates.network.ip_binding.cert_ip_binding_manager", manager),
        patch("api.certificates.network.cert_ip_binding_manager", manager),
    ]


async def _verify_pin(pending):
    from contextlib import ExitStack

    from api.registration.certificate.schemas import CertificatePinVerifyRequest
    from api.registration.certificate.verification_routes import verify_certificate_pin

    issue = AsyncMock(return_value=(JSONResponse({"success": True}), {"a": "t"}))
    manager = MagicMock()
    from api.certificates.network.ip_binding import CertificateIPBinding

    manager.bind = AsyncMock(side_effect=lambda **kw: CertificateIPBinding(**kw))
    manager.mark_2fa_verified = AsyncMock(return_value=True)
    manager.get_binding = AsyncMock(return_value=None)

    async def owned_binding(identifier, **kwargs):
        return await manager.get_binding(identifier)

    manager.get_owned_binding = AsyncMock(side_effect=owned_binding)
    manager.get_identifiers_for_ip = AsyncMock(
        return_value={"device_uuid": None, "certificate_serial": None}
    )
    mint = AsyncMock(return_value="/registration/certificate/setup?resume=1")
    request = MagicMock()
    request.headers = {"user-agent": "pytest"}
    request.cookies = {}
    body = CertificatePinVerifyRequest(device_uuid=SERIAL, cert_pin="1234")
    with ExitStack() as stack:
        for p in _verify_pin_patches(pending, issue, manager, mint):
            stack.enter_context(p)
        response = await verify_certificate_pin(request, body)
    return response, issue, manager, mint


@pytest.mark.asyncio
async def test_right_pin_with_pending_proof_gets_a_resume_link_not_a_session():
    pending = {"serial": SERIAL, "username": "admin", "device_uuid": DEVICE_UUID}
    response, issue, manager, mint = await _verify_pin(pending)

    assert response.status_code == 409
    import json

    payload = json.loads(response.body)
    assert payload["error"] == "certificate_not_installed"
    assert payload["resume_url"] == "/registration/certificate/setup?resume=1"
    issue.assert_not_awaited()
    manager.mark_2fa_verified.assert_not_awaited()
    manager.bind.assert_not_awaited()
    mint.assert_awaited_once()


@pytest.mark.asyncio
async def test_right_pin_without_pending_proof_signs_in_as_before():
    response, issue, manager, mint = await _verify_pin(None)
    issue.assert_awaited_once()
    mint.assert_not_awaited()


@pytest.mark.asyncio
async def test_resume_link_round_trips_only_while_pending(monkeypatch, store):
    from urllib.parse import parse_qs, urlparse

    from api.registration.certificate import core_routes

    monkeypatch.setattr(core_routes, "db", store)
    await tls_probe.mark_keystore_pending(SERIAL, "admin", DEVICE_UUID, "u1")
    pending = await tls_probe.keystore_pending_record()

    url = await core_routes.mint_certificate_resume(pending, "192.168.1.2")
    query = parse_qs(urlparse(url).query)
    setup_id, token = query["setup_id"][0], query["token"][0]
    assert query["resume"] == ["1"]
    core_routes.CertificateGenerateRequest(
        setup_id=setup_id,
        session_token=token,
        csr_pem="-----BEGIN CERTIFICATE REQUEST-----\n"
        + "A" * 80
        + "\n-----END CERTIFICATE REQUEST-----",
        cert_pin_hash="a" * 64,
        cert_pin_salt="b" * 32,
        admin_username="admin",
    )

    record = await core_routes._load_certificate_resume(setup_id, token)
    assert record is not None and record["device_uuid"] == DEVICE_UUID
    verification = store.store[f"cert_verification:{record['verification_token']}"]
    assert verification["cert_serial"] == SERIAL
    assert verification["device_uuid"] == DEVICE_UUID

    assert await core_routes._load_certificate_resume(setup_id, "x" * 43) is None
    await tls_probe.mark_keystore_verified(SERIAL, "192.168.1.2", "ua")
    assert await core_routes._load_certificate_resume(setup_id, token) is None


@pytest.mark.asyncio
async def test_supersede_allowed_while_pending_despite_setup_complete(
    supersede_env, monkeypatch, tmp_path
):
    env = supersede_env
    marker = tmp_path / ".setup-complete"
    marker.write_text("admin_flag_marked")
    monkeypatch.setattr(
        "api.network.wireless.setup_ap._SETUP_COMPLETE_FLAG", str(marker)
    )
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: False)
    env.db.store[tls_probe.KEYSTORE_PENDING_KEY] = {
        "serial": SERIAL,
        "username": "admin",
    }
    body = _generate_body({"device_uuid": "9e4cef24", "verification_token": TOKEN})
    assert await env.routes._supersede_previous_issuance(body, "192.168.1.2") is None
    assert env.revoked == [(int(SERIAL), "superseded")]


@pytest.mark.asyncio
async def test_supersede_refused_after_proof_with_setup_complete(
    supersede_env, monkeypatch, tmp_path
):
    env = supersede_env
    marker = tmp_path / ".setup-complete"
    marker.write_text("admin_flag_marked")
    monkeypatch.setattr(
        "api.network.wireless.setup_ap._SETUP_COMPLETE_FLAG", str(marker)
    )
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: False)
    body = _generate_body({"device_uuid": "9e4cef24", "verification_token": TOKEN})
    response = await env.routes._supersede_previous_issuance(body, "192.168.1.2")
    assert response is not None and response.status_code == 403
    assert env.revoked == []


@pytest.mark.asyncio
async def test_own_handshake_certificate_is_a_proof(evaluate, main_loop):
    main_loop.store[tls_probe.KEYSTORE_PENDING_KEY] = {
        "serial": SERIAL,
        "username": "admin",
    }
    with (
        patch("api.certificates.tls_peer.get_tls_peer_cert_pem", return_value=PEM),
        patch(
            "api.certificates.tls_peer.verify_peer_cert_for",
            AsyncMock(return_value=(True, None)),
        ),
    ):
        ok, reason, error = await evaluate(_request(), _body(None), VERIFICATION, False)
    assert (ok, reason, error) == (True, "verified", None)
    assert tls_probe.keystore_verified_key(SERIAL) in main_loop.store
    assert tls_probe.KEYSTORE_PENDING_KEY not in main_loop.store


@pytest.mark.asyncio
async def test_own_handshake_with_another_certificate_falls_through(
    evaluate, main_loop
):
    with (
        patch("api.certificates.tls_peer.get_tls_peer_cert_pem", return_value=PEM),
        patch(
            "api.certificates.tls_peer.verify_peer_cert_for",
            AsyncMock(return_value=(False, "certificate_serial_mismatch")),
        ),
    ):
        ok, reason, _ = await evaluate(_request(), _body(None), VERIFICATION, False)
    assert (ok, reason) == (False, "probe_missing")


def test_download_step_draws_one_frame_and_collapses_the_guide():
    template = (
        Path(__file__).resolve().parents[3]
        / "router/api"
        / "templates"
        / "setup_certificate.html"
    ).read_text(encoding="utf-8")
    start = template.index('<div id="step-download"')
    end = template.index('id="verify-install-btn"', start)
    step = template[start:end]
    assert not re.search(r'class="[^"]*portal-surface-box', step)
    guide = step[step.index("<details") : step.index(">", step.index("<details"))]
    assert 'id="install-guide"' in guide
    assert " open" not in guide
    assert "portal-install-steps" in guide
