from __future__ import annotations

import contextlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_registration_helpers import (
    FakeDb,
    audit_mock,
    build_ca,
    install_db,
    json_body,
    make_custom_csr,
    make_request,
    shared_rsa_key,
)
from cryptography import x509

from api.auth.services.session_validator import SessionValidationResult
from api.auth.services.user_factory import UserCreationResult
from api.auth.services.zone_assigner import ZoneAssignmentResult
from api.registration.certificate import core_routes as cr
from api.registration.certificate import tls_probe

SETUP_ID = "A" * 24
TOKEN = "B" * 40
PIN_HASH = "ab" * 32
PIN_SALT = "cd" * 16


@pytest.fixture
def env(monkeypatch, tmp_path):
    from api.admin import setup as admin_setup
    from api.auth import security_lock
    from api.certificates import network as cert_network
    from api.devices import fingerprinting
    from api.network import setup_ap_manager
    from api.network.wireless import setup_ap
    from api.startup import first_boot

    fake = install_db(monkeypatch, FakeDb())
    audit = audit_mock()
    monkeypatch.setattr(cr, "audit_logger", audit)
    monkeypatch.setattr(cr, "_REPLAY_POLL_ATTEMPTS", 1)
    monkeypatch.setattr(cr, "_REPLAY_POLL_INTERVAL_SECONDS", 0)

    monkeypatch.setattr(
        setup_ap_manager, "is_admin_configured", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(
        setup_ap_manager, "is_client_on_setup_ap", MagicMock(return_value=True)
    )
    monkeypatch.setattr(setup_ap, "_SETUP_COMPLETE_FLAG", str(tmp_path / "done"))

    validator = SimpleNamespace(
        validate_for_certificate=AsyncMock(
            return_value=SessionValidationResult(is_valid=True)
        )
    )
    monkeypatch.setattr(cr, "session_validator", validator)

    async def _create_admin_user(**kwargs):
        fake.users[kwargs["username"]] = {
            "uuid": kwargs["user_uuid"],
            "username": kwargs["username"],
            "certificate_serial": kwargs.get("certificate_serial"),
        }
        return UserCreationResult(success=True, is_new_user=True)

    factory = SimpleNamespace(
        create_admin_user=AsyncMock(side_effect=_create_admin_user)
    )
    monkeypatch.setattr(cr, "admin_user_factory", factory)
    zones = SimpleNamespace(
        assign_admin_device=AsyncMock(return_value=ZoneAssignmentResult(success=True))
    )
    monkeypatch.setattr(cr, "zone_assigner", zones)
    pins = SimpleNamespace(cleanup=AsyncMock())
    monkeypatch.setattr(cr, "setup_pin_manager", pins)

    marker_calls: list = []
    monkeypatch.setattr(
        first_boot, "mark_first_boot_complete", lambda: marker_calls.append(1)
    )
    monkeypatch.setattr(
        admin_setup.setup_manager, "complete_initial_admin_setup", AsyncMock()
    )
    monkeypatch.setattr(
        fingerprinting.device_fingerprint_manager,
        "register_fingerprint",
        AsyncMock(return_value=True),
    )
    monkeypatch.setattr(
        cert_network.cert_ip_binding_manager, "unbind_by_uuid", AsyncMock()
    )

    @contextlib.asynccontextmanager
    async def _no_lock(_name):
        yield

    monkeypatch.setattr(security_lock, "account_lock", _no_lock)

    ca_manager, root, inter, recorded = build_ca(tmp_path)
    ca_manager.ensure_ca_infrastructure = AsyncMock(return_value={"success": True})
    ca_manager.ensure_ca_bundle = AsyncMock()
    serials = iter(range(1000, 2000))
    ca_manager._get_next_serial_number = AsyncMock(side_effect=lambda: next(serials))
    ca_manager.revoke_certificate = AsyncMock(
        return_value={"success": True, "enforcement_pending": False}
    )

    monkeypatch.setattr(
        "api.certificates.internal_ca.InternalCAManager", lambda: ca_manager
    )
    return SimpleNamespace(
        db=fake,
        audit=audit,
        ap=setup_ap_manager,
        validator=validator,
        factory=factory,
        zones=zones,
        pins=pins,
        ca=ca_manager,
        inter=inter,
        markers=marker_calls,
        cert_network=cert_network,
        tmp=tmp_path,
    )


def _body(csr: str, **overrides):
    data = {
        "setup_id": SETUP_ID,
        "session_token": TOKEN,
        "csr_pem": csr,
        "cert_pin_hash": PIN_HASH,
        "cert_pin_salt": PIN_SALT,
        "admin_username": "Chief",
        "device_fingerprint": {
            "ua_family": "Chrome",
            "display_class": "small",
            "timezone_offset": 60,
            "lang_primary": "pl",
        },
    }
    data.update(overrides)
    return cr.CertificateGenerateRequest(**data)


async def _generate(env, ip="192.168.5.20", **overrides):
    csr, _ = make_custom_csr(shared_rsa_key(), subject="Chief")
    response = await cr.generate_client_certificate(
        make_request(ip=ip), _body(csr, **overrides)
    )
    return response, csr


def test_get_domain_host_replaces_ip():
    config = SimpleNamespace(network=SimpleNamespace(GADNET_PORT=8443))
    assert cr._get_domain_host("192.168.5.1:9000", config).endswith(":9000")
    assert cr._get_domain_host("192.168.5.1", config).startswith("setup.")
    assert cr._get_domain_host("admin.gadnet.lan", config) == "admin.gadnet.lan:8443"


def test_request_model_validators():
    csr, _ = make_custom_csr(shared_rsa_key(), pem=True)
    body = _body(csr, cert_pin_hash="AB" * 32)
    assert body.cert_pin_hash == "ab" * 32
    with pytest.raises(ValueError, match="PEM footer"):
        _body("-----BEGIN CERTIFICATE REQUEST-----" + "x" * 120)
    with pytest.raises(ValueError, match="must be PEM or JSON"):
        _body("y" * 120)
    with pytest.raises(ValueError, match="hex-encoded"):
        _body(csr, cert_pin_hash="z" * 64)


def test_parse_fingerprint_factors_unknown_display_class():
    data = cr.DeviceFingerprintData.model_construct(
        ua_family="Safari", display_class="weird", timezone_offset=0, lang_primary="en"
    )
    factors, info = cr._parse_fingerprint_factors(data)
    assert factors.display_class.value == "unknown"
    assert info == {"ua_family": "Safari", "display_class": "weird"}


@pytest.mark.asyncio
async def test_setup_finalized_sources(env, monkeypatch):
    assert await cr._setup_finalized() is False
    env.db.store["restart:heartbeat"] = 1
    assert await cr._setup_finalized() is True
    del env.db.store["restart:heartbeat"]
    env.db.fail_get.add("restart:in_progress")
    assert await cr._setup_finalized() is True
    env.db.fail_get.clear()
    (env.tmp / "done").write_text("1")
    assert await cr._setup_finalized() is True


@pytest.mark.asyncio
async def test_generate_issues_real_certificate_and_records_state(env):
    response, _csr = await _generate(env)
    assert response.status_code == 200, response.body
    body = json_body(response)
    leaf = x509.load_pem_x509_certificate(body["certificate_pem"].encode())
    assert leaf.issuer == env.inter.subject
    assert leaf.serial_number == 1000
    assert body["redirect_url"].endswith("/registration/certificate/service-restarting")

    device_uuid = body["device_uuid"]
    store = env.db.store
    assert store["cert_pin:1000"]["pin_hash"] == PIN_HASH
    assert store[f"cert_pin:device:{device_uuid}"]["certificate_serial"] == 1000
    pending = store["device_auth_pending:1000"]
    assert (
        pending["status"] == "confirmed" and pending["confirmed_by"] == "initial_setup"
    )
    assert pending["device_fingerprint_hash"]
    assert store["setup_verified_key:192.168.5.20"]["username"] == "Chief"
    verification = store[f"cert_verification:{body['verification_token']}"]
    assert verification["cert_serial"] == "1000"
    issued = store[cr._cert_issued_key(SETUP_ID)]
    assert issued["payload"] == body
    for record in (
        store["cert_pin:1000"],
        store["setup_verified_key:192.168.5.20"],
        verification,
        issued,
    ):
        assert record["device_uuid"] == device_uuid
        assert (
            record["user_uuid"]
            == env.factory.create_admin_user.await_args.kwargs["user_uuid"]
        )
        assert record["username"] == "Chief"
    assert verification["public_key_pem"] == issued["public_key_pem"]
    assert env.markers == [1]
    env.pins.cleanup.assert_awaited_once_with(SETUP_ID)
    env.zones.assign_admin_device.assert_awaited_once()
    assert env.zones.assign_admin_device.await_args.kwargs["defer_ip_migration"] is True
    events = [
        c.kwargs["event_type"] for c in env.audit.log_security_event.await_args_list
    ]
    assert events == ["admin_certificate_generated"]


@pytest.mark.asyncio
async def test_generate_replay_from_new_address_returns_same_payload(env):
    first, csr = await _generate(env)
    env.ap.is_admin_configured.return_value = True
    replay = await cr.generate_client_certificate(
        make_request(ip="192.168.5.77"), _body(csr)
    )
    assert replay.status_code == 200
    assert json_body(replay) == json_body(first)
    assert env.db.store["setup_verified_key:192.168.5.77"]["username"] == "Chief"
    assert (
        env.audit.log_security_event.await_args.kwargs["event_type"]
        == "admin_certificate_replayed"
    )


@pytest.mark.asyncio
async def test_generate_replay_refused_for_other_session_or_key(env):
    await _generate(env)
    env.ap.is_admin_configured.return_value = True
    csr_other, _ = make_custom_csr(None)
    refused = await cr.generate_client_certificate(make_request(), _body(csr_other))
    assert refused.status_code == 403

    csr, _ = make_custom_csr(shared_rsa_key())
    other_token = await cr.generate_client_certificate(
        make_request(), _body(csr, session_token="C" * 40)
    )
    assert other_token.status_code == 403

    env.db.store[cr._cert_issued_key(SETUP_ID)]["payload"] = None
    no_payload = await cr.generate_client_certificate(make_request(), _body(csr))
    assert no_payload.status_code == 403


@pytest.mark.asyncio
async def test_replay_waits_for_inflight_issue(env, monkeypatch):
    csr, _ = make_custom_csr(shared_rsa_key())
    body = _body(csr)
    env.db.store[cr._cert_issue_inflight_key(SETUP_ID)] = {
        "session_token_hash": cr._setup_token_hash(TOKEN)
    }
    monkeypatch.setattr(cr, "_REPLAY_POLL_ATTEMPTS", 2)
    monkeypatch.setattr(cr, "_REPLAY_POLL_INTERVAL_SECONDS", 0)
    assert await cr._replay_issued_certificate(body, "10.0.0.1") is None

    public_pem = (
        shared_rsa_key()
        .public_key()
        .public_bytes(
            encoding=cr.serialization.Encoding.PEM,
            format=cr.serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    record = {
        "session_token_hash": cr._setup_token_hash(TOKEN),
        "public_key_pem": public_pem,
        "payload": {"success": True, "x": 1},
        "username": "Chief",
    }
    original_get = env.db.get
    calls = {"n": 0}

    async def _late_get(key, default=None, **kw):
        if key == cr._cert_issued_key(SETUP_ID):
            calls["n"] += 1
            return record if calls["n"] > 1 else None
        return await original_get(key, default)

    env.db.get = _late_get
    response = await cr._replay_issued_certificate(body, "10.0.0.2")
    assert json_body(response) == {"success": True, "x": 1}


@pytest.mark.asyncio
async def test_replay_rejects_invalid_csr(env):
    env.db.store[cr._cert_issued_key(SETUP_ID)] = {
        "session_token_hash": cr._setup_token_hash(TOKEN)
    }
    csr, _ = make_custom_csr(shared_rsa_key(), bad_signature=True)
    assert await cr._replay_issued_certificate(_body(csr), "10.0.0.1") is None


@pytest.mark.asyncio
async def test_generate_blocked_and_validation_failures(env):
    env.ap.is_admin_configured.return_value = True
    response, _ = await _generate(env)
    assert response.status_code == 403

    env.ap.is_admin_configured.return_value = False
    env.validator.validate_for_certificate.return_value = SessionValidationResult(
        is_valid=False, error_message="expired"
    )
    response, _ = await _generate(env)
    assert response.status_code == 400

    env.validator.validate_for_certificate.return_value = SessionValidationResult(
        is_valid=True
    )
    bad_csr, _ = make_custom_csr(shared_rsa_key(), bad_signature=True)
    response = await cr.generate_client_certificate(make_request(), _body(bad_csr))
    assert response.status_code == 400
    assert "Invalid CSR" in response.body.decode()


@pytest.mark.asyncio
async def test_generate_rejects_weak_key_and_ca_failures(env, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric import rsa

    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    csr, _ = make_custom_csr(weak)
    response = await cr.generate_client_certificate(make_request(), _body(csr))
    assert response.status_code == 400
    assert "at least 2048" in response.body.decode()

    env.ca.ensure_ca_infrastructure.return_value = {"success": False, "errors": ["x"]}
    response, _ = await _generate(env)
    assert response.status_code == 500

    env.ca.ensure_ca_infrastructure.return_value = {"success": True}
    env.ca.intermediate_ca_key = env.tmp / "gone.key"
    response, _ = await _generate(env)
    assert response.status_code == 500
    assert "Failed to generate certificate" in response.body.decode()


@pytest.mark.asyncio
async def test_generate_user_creation_failure_and_proof_failure(env, monkeypatch):
    env.factory.create_admin_user.side_effect = None
    env.factory.create_admin_user.return_value = UserCreationResult(
        success=False, error_message="nope"
    )
    response, _ = await _generate(env)
    assert response.status_code == 500
    assert "Failed to create admin user" in response.body.decode()

    env.factory.create_admin_user.return_value = UserCreationResult(success=True)
    monkeypatch.setattr(
        cr, "_mint_setup_proof", AsyncMock(side_effect=RuntimeError("x"))
    )
    response, _ = await _generate(env)
    assert response.status_code == 500
    assert "setup verification" in response.body.decode()


@pytest.mark.asyncio
async def test_generate_zone_failure_marker_error_and_existing_user(env, monkeypatch):
    from api.devices import fingerprinting
    from api.startup import first_boot

    env.db.users["Chief"] = {"uuid": "existing-uuid-0001", "username": "Chief"}
    env.zones.assign_admin_device.return_value = ZoneAssignmentResult(
        success=False, error_message="no zone"
    )

    def _marker_fail():
        raise OSError("read-only")

    monkeypatch.setattr(first_boot, "mark_first_boot_complete", _marker_fail)
    fingerprinting.device_fingerprint_manager.register_fingerprint.side_effect = (
        RuntimeError("fp down")
    )
    response, _ = await _generate(env, device_fingerprint=None)
    assert response.status_code == 200
    assert env.db.store["device_auth_pending:1000"]["status"] == "pending"
    assert env.db.store["cert_pin:1000"]["user_uuid"] == "existing-uuid-0001"


@pytest.mark.asyncio
async def test_generate_unexpected_error_is_500(env, monkeypatch):
    monkeypatch.setattr(
        cr, "_replay_issued_certificate", AsyncMock(side_effect=RuntimeError("boom"))
    )
    response, _ = await _generate(env)
    assert response.status_code == 500


@pytest.mark.asyncio
async def test_generate_supersede_revokes_old_and_issues_new(env):
    first, csr = await _generate(env)
    first_body = json_body(first)
    env.ap.is_admin_configured.return_value = True
    old_uuid = first_body["device_uuid"]
    env.db.users["Chief"]["certificate_serial"] = "1000"
    new_csr, _ = make_custom_csr(None, subject="Chief")
    response = await cr.generate_client_certificate(
        make_request(ip="192.168.5.30"),
        _body(
            new_csr,
            session_token="D" * 40,
            supersede={
                "device_uuid": old_uuid,
                "verification_token": first_body["verification_token"],
            },
        ),
    )
    assert response.status_code == 200, response.body
    body = json_body(response)
    assert body["device_uuid"] != old_uuid
    env.ca.revoke_certificate.assert_awaited_once_with(
        1000, reason="superseded", actor="Chief"
    )
    env.cert_network.cert_ip_binding_manager.unbind_by_uuid.assert_awaited_once_with(
        old_uuid
    )
    assert "cert_pin:1000" not in env.db.store
    assert env.db.store["cert_pin:1001"]["username"] == "Chief"
    env.validator.validate_for_certificate.assert_awaited_once()
    events = [
        c.kwargs["event_type"] for c in env.audit.log_security_event.await_args_list
    ]
    assert "admin_certificate_superseded" in events


@pytest.mark.asyncio
async def test_supersede_refusals(env):
    csr, _ = make_custom_csr(shared_rsa_key())
    proof = {"device_uuid": "dev-1", "verification_token": "v" * 40}
    body = _body(csr, supersede=proof)
    assert (await cr._supersede_previous_issuance(body, "1.1.1.1")).status_code == 403

    env.db.store["cert_verification:" + "v" * 40] = {
        "device_uuid": "dev-1",
        "username": "someone-else",
    }
    assert (await cr._supersede_previous_issuance(body, "1.1.1.1")).status_code == 403

    env.db.store["cert_verification:" + "v" * 40]["username"] = "Chief"
    env.db.store["restart:in_progress"] = "123"
    response = await cr._supersede_previous_issuance(body, "1.1.1.1")
    assert response.status_code == 403
    assert "admin panel" in response.body.decode()


@pytest.mark.asyncio
async def test_supersede_pending_proof_overrides_finalized_and_ledger_failure(
    env, monkeypatch
):
    from api.core.database_keys import DatabaseKeys

    csr, _ = make_custom_csr(shared_rsa_key())
    proof = {"device_uuid": "dev-1", "verification_token": "v" * 40}
    env.db.store["cert_verification:" + "v" * 40] = {
        "device_uuid": "dev-1",
        "username": "Chief",
        "cert_serial": "555",
    }
    env.db.store["restart:in_progress"] = "123"
    env.db.users["Chief"] = {
        "uuid": "uu-1",
        "username": "Chief",
        "certificate_serial": "555",
    }
    monkeypatch.setattr(
        tls_probe,
        "keystore_pending_record",
        AsyncMock(return_value={"serial": "555", "username": "Chief"}),
    )
    env.ca.revoke_certificate.side_effect = RuntimeError("ledger locked")
    env.cert_network.cert_ip_binding_manager.unbind_by_uuid.side_effect = RuntimeError(
        "x"
    )
    result = await cr._supersede_previous_issuance(
        _body(csr, supersede=proof), "1.1.1.1"
    )
    assert result is None
    assert env.db.store["cert_revoked:555"]["reason"] == "superseded"
    saved = env.db.store[DatabaseKeys.user_key_by_uuid("uu-1")]
    assert "certificate_serial" not in saved


@pytest.mark.asyncio
async def test_supersede_user_detach_failure_is_500(env, monkeypatch):
    csr, _ = make_custom_csr(shared_rsa_key())
    proof = {"device_uuid": "dev-1", "verification_token": "v" * 40}
    env.db.store["cert_verification:" + "v" * 40] = {
        "device_uuid": "dev-1",
        "username": "Chief",
    }
    env.db.get_user_safe = AsyncMock(side_effect=RuntimeError("db down"))
    result = await cr._supersede_previous_issuance(
        _body(csr, supersede=proof), "1.1.1.1"
    )
    assert result.status_code == 500


@pytest.mark.asyncio
async def test_mint_and_load_certificate_resume(env, monkeypatch):
    from urllib.parse import parse_qs, urlparse

    pending = {"serial": "9", "device_uuid": "d-9", "username": "Chief"}
    url = await cr.mint_certificate_resume(pending, "10.0.0.5")
    query = parse_qs(urlparse(url).query)
    setup_id, token = query["setup_id"][0], query["token"][0]
    assert query["resume"] == ["1"]
    record = env.db.store[cr._cert_resume_key(setup_id)]
    assert env.db.store[f"cert_verification:{record['verification_token']}"][
        "context"
    ] == ("first_boot_resume")

    monkeypatch.setattr(
        tls_probe, "keystore_pending_record", AsyncMock(return_value=pending)
    )
    loaded = await cr._load_certificate_resume(setup_id, token)
    assert loaded["username"] == "Chief"
    assert await cr._load_certificate_resume(setup_id, "wrong") is None

    tls_probe.keystore_pending_record.return_value = {"username": "other"}
    assert await cr._load_certificate_resume(setup_id, token) is None

    env.db.fail_get.add(cr._cert_resume_key(setup_id))
    assert await cr._load_certificate_resume(setup_id, token) is None


@pytest.fixture
def page_env(env, monkeypatch):
    from api.network.captive_portal import server_manager

    monkeypatch.setattr(
        server_manager, "stop_http_server_after_ca_install", AsyncMock()
    )
    monkeypatch.setattr(server_manager, "ensure_captive_http_listener", AsyncMock())
    from api.core import admin_state

    monkeypatch.setattr(
        admin_state, "is_admin_configured", AsyncMock(return_value=False)
    )
    env.admin_state = admin_state
    env.server_manager = server_manager
    return env


def _page_request(host="setup.gadnet.lan:8443", cookies=None):
    return make_request(
        "/registration/certificate/setup",
        method="GET",
        host=host,
        query=f"setup_id={SETUP_ID}&token={TOKEN}",
        cookies=cookies,
        state={"csp_nonce": "n0nce"},
    )


@pytest.mark.asyncio
async def test_setup_page_renders_wizard(page_env, monkeypatch):
    from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

    monkeypatch.setattr(
        CSRFTokenManager,
        "is_token_valid_for_https_transition",
        AsyncMock(return_value=False),
    )
    page_env.validator.validate_for_certificate.return_value = SessionValidationResult(
        is_valid=True,
        setup_data={"admin_username": "Chief"},
    )
    page_env.db.fail_get.add(f"setup_challenge:{SETUP_ID}")
    request = _page_request(cookies={"csrf_token": "c1"})
    response = await cr.serve_certificate_setup_page(request, SETUP_ID, TOKEN, None)
    assert response.status_code == 200
    assert response.context["admin_username"] == "Chief"
    assert response.context["resume"] is None
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert request.state.csp_connect_extra.startswith("https://setup.gadnet.lan:")
    page_env.server_manager.stop_http_server_after_ca_install.assert_awaited_once()
    page_env.server_manager.ensure_captive_http_listener.assert_awaited_once()


@pytest.mark.asyncio
async def test_setup_page_reconciles_listener_even_when_stop_raises(page_env):
    page_env.server_manager.stop_http_server_after_ca_install.side_effect = (
        RuntimeError("stop interrupted")
    )
    response = await cr.serve_certificate_setup_page(
        _page_request(), SETUP_ID, TOKEN, None
    )
    assert response.status_code == 200
    page_env.server_manager.ensure_captive_http_listener.assert_awaited_once()


@pytest.mark.asyncio
async def test_setup_page_redirects(page_env):
    response = await cr.serve_certificate_setup_page(_page_request(), None, None, None)
    assert response.headers["location"] == "/auth/login?reauthenticate=1"

    response = await cr.serve_certificate_setup_page(
        _page_request(host="192.168.5.1:8443"), SETUP_ID, TOKEN, None
    )
    assert response.status_code == 302
    assert "setup." in response.headers["location"]

    response = await cr.serve_certificate_setup_page(
        _page_request(), SETUP_ID, TOKEN, "1"
    )
    assert response.headers["location"] == "/auth/login?reauthenticate=1"

    page_env.admin_state.is_admin_configured.return_value = True
    response = await cr.serve_certificate_setup_page(
        _page_request(), SETUP_ID, TOKEN, None
    )
    assert response.status_code == 303
    assert response.headers["location"].endswith("/admin/")


@pytest.mark.asyncio
async def test_setup_page_redirects_ipv6_using_configured_hostname(page_env):
    from urllib.parse import parse_qs, urlsplit

    from api.core.config import router_hostname

    response = await cr.serve_certificate_setup_page(
        _page_request(host="[fd00::1]:8443"), SETUP_ID, TOKEN, None
    )

    assert response.status_code == 302
    location = urlsplit(response.headers["location"])
    assert location.scheme == "https"
    assert location.hostname == f"setup.{router_hostname()}"
    assert parse_qs(location.query) == {"setup_id": [SETUP_ID], "token": [TOKEN]}
    assert response.headers["Referrer-Policy"] == "no-referrer"
    page_env.validator.validate_for_certificate.assert_not_awaited()


@pytest.mark.asyncio
async def test_setup_page_resume_and_expired_session(page_env, monkeypatch):
    page_env.server_manager.stop_http_server_after_ca_install.side_effect = (
        RuntimeError("already stopped")
    )
    monkeypatch.setattr(
        cr,
        "_load_certificate_resume",
        AsyncMock(
            return_value={
                "username": "Chief",
                "verification_token": "vt",
                "device_uuid": "dd",
            }
        ),
    )
    page_env.admin_state.is_admin_configured.return_value = True
    response = await cr.serve_certificate_setup_page(
        _page_request(), SETUP_ID, TOKEN, "1"
    )
    assert response.status_code == 200
    assert response.context["resume"] == {
        "verification_token": "vt",
        "device_uuid": "dd",
    }
    page_env.validator.validate_for_certificate.assert_not_awaited()
    page_env.server_manager.stop_http_server_after_ca_install.assert_not_awaited()
    page_env.server_manager.ensure_captive_http_listener.assert_not_awaited()

    page_env.admin_state.is_admin_configured.return_value = False
    page_env.validator.validate_for_certificate.return_value = SessionValidationResult(
        is_valid=False, error_message="gone"
    )
    response = await cr.serve_certificate_setup_page(
        _page_request(), SETUP_ID, TOKEN, None
    )
    assert response.status_code == 403
    assert b"Setup Session Expired" in response.body


@pytest.mark.asyncio
async def test_setup_page_error_renders_reference(page_env, monkeypatch):
    page_env.validator.validate_for_certificate.side_effect = RuntimeError("redis gone")
    response = await cr.serve_certificate_setup_page(
        _page_request(), SETUP_ID, TOKEN, None
    )
    assert response.status_code == 500
    code = response.context["error_code"]
    assert code.startswith("GAD-500-S")
    assert env_trace(page_env, code)["error"] == "redis gone"

    def _broken(*a, **kw):
        raise RuntimeError("no templates")

    monkeypatch.setattr(cr._templates, "TemplateResponse", _broken)
    response = await cr.serve_certificate_setup_page(
        _page_request(), SETUP_ID, TOKEN, None
    )
    assert response.status_code == 500
    assert b"Reference: <code>GAD-500-S" in response.body


def env_trace(env, code):
    return env.db.store[f"setup_error_trace:{code}"]


@pytest.mark.asyncio
async def test_service_restarting_page_reads_lock(env):
    request = make_request("/registration/certificate/service-restarting", method="GET")
    response = await cr.service_restarting_page(request)
    assert response.context["restart_in_progress"] is False
    assert response.context["admin_url"].endswith("/admin/")

    env.db.store["restart:in_progress"] = "4242"
    response = await cr.service_restarting_page(make_request(method="GET"))
    assert response.context["restart_in_progress"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [False, None])
@pytest.mark.parametrize(
    "prefix,occurrence",
    [
        ("cert_issue_inflight:", 1),
        ("device_uuid:", 1),
        ("cert_pin:1000", 1),
        ("cert_pin:device:", 1),
        ("setup_verified_key:", 1),
        ("device_auth_pending:", 1),
        ("device_auth_pending:", 2),
        ("cert_verification:", 1),
        ("cert_issued:", 1),
    ],
)
async def test_generate_requires_confirmed_writes(env, prefix, occurrence, stored):
    original_set = env.db.set
    writes = []
    matches = 0

    async def refused_set(key, value, *args, **kwargs):
        nonlocal matches
        writes.append(key)
        if key.startswith(prefix):
            matches += 1
            if matches == occurrence:
                return stored
        return await original_set(key, value, *args, **kwargs)

    env.db.set = refused_set
    response, _ = await _generate(env)

    assert response.status_code == 500
    assert writes[-1].startswith(prefix)
    assert matches == occurrence
    assert "certificate_pem" not in json_body(response)
    assert not any(
        c.kwargs.get("event_type") == "admin_certificate_generated"
        for c in env.audit.log_security_event.await_args_list
    )
    if prefix in {
        "cert_issue_inflight:",
        "device_uuid:",
        "cert_pin:1000",
        "cert_pin:device:",
    }:
        env.factory.create_admin_user.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [False, None])
async def test_replay_requires_confirmed_proof_at_new_address(env, stored):
    first, csr = await _generate(env)
    assert first.status_code == 200
    env.audit.log_security_event.reset_mock()
    env.ap.is_admin_configured.return_value = True
    original_set = env.db.set

    async def refused_set(key, value, *args, **kwargs):
        if key == "setup_verified_key:192.168.5.77":
            return stored
        return await original_set(key, value, *args, **kwargs)

    env.db.set = refused_set
    response = await cr.generate_client_certificate(
        make_request(ip="192.168.5.77"), _body(csr)
    )

    assert response.status_code == 500
    assert "certificate_pem" not in json_body(response)
    env.audit.log_security_event.assert_not_awaited()
    assert cr._cert_issued_key(SETUP_ID) in env.db.store
    env.db.set = original_set
    retry = await cr.generate_client_certificate(
        make_request(ip="192.168.5.77"), _body(csr)
    )
    assert retry.status_code == 200
    assert json_body(retry) == json_body(first)
    env.factory.create_admin_user.assert_awaited_once()
    env.ca._get_next_serial_number.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [False, None])
@pytest.mark.parametrize("prefix", ["cert_verification:", "cert_setup_resume:"])
async def test_resume_link_requires_confirmed_records(env, prefix, stored):
    original_set = env.db.set
    writes = []

    async def refused_set(key, value, *args, **kwargs):
        writes.append(key)
        if key.startswith(prefix):
            return stored
        return await original_set(key, value, *args, **kwargs)

    env.db.set = refused_set
    pending = {
        "serial": "1000",
        "device_uuid": "device-1",
        "username": "Chief",
        "user_uuid": "user-1",
    }
    with pytest.raises(RuntimeError, match="storage"):
        await cr.mint_certificate_resume(pending, "192.168.5.20")
    assert writes[-1].startswith(prefix)


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [False, None])
async def test_generate_requires_keystore_pending_storage(env, monkeypatch, stored):
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: False)
    original_set = env.db.set

    async def refused_set(key, value, *args, **kwargs):
        if key == tls_probe.KEYSTORE_PENDING_KEY:
            return stored
        return await original_set(key, value, *args, **kwargs)

    env.db.set = refused_set
    response, _ = await _generate(env)

    assert response.status_code == 500
    env.factory.create_admin_user.assert_not_awaited()
    assert "Chief" not in env.db.users
    assert env.markers == []
    env.zones.assign_admin_device.assert_not_awaited()
    env.pins.cleanup.assert_not_awaited()
    assert "setup_verified_key:192.168.5.20" not in env.db.store
    env.audit.log_security_event.assert_not_awaited()


@pytest.mark.asyncio
async def test_pending_keystore_gate_precedes_admin_creation(env, monkeypatch):
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: False)
    create_admin = env.factory.create_admin_user.side_effect

    async def guarded_create(**kwargs):
        pending = env.db.store[tls_probe.KEYSTORE_PENDING_KEY]
        assert pending["serial"] == kwargs["certificate_serial"]
        assert pending["username"] == kwargs["username"]
        assert pending["user_uuid"] == kwargs["user_uuid"]
        return await create_admin(**kwargs)

    env.factory.create_admin_user.side_effect = guarded_create
    response, _ = await _generate(env)
    assert response.status_code == 200
    env.factory.create_admin_user.assert_awaited_once()


@pytest.mark.asyncio
async def test_setup_gate_and_proof_precede_marker_and_completion(env, monkeypatch):
    from api.admin import setup as admin_setup
    from api.startup import first_boot

    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: False)
    order = []
    original_set = env.db.set
    original_create = env.factory.create_admin_user.side_effect
    original_marker = first_boot.mark_first_boot_complete

    async def record_set(key, value, *args, **kwargs):
        stored = await original_set(key, value, *args, **kwargs)
        if key == tls_probe.KEYSTORE_PENDING_KEY:
            order.append("keystore")
        elif key.startswith("setup_verified_key:"):
            order.append("proof")
        return stored

    async def create_admin(**kwargs):
        order.append("admin")
        return await original_create(**kwargs)

    def mark_complete():
        order.append("marker")
        return original_marker()

    async def complete_setup(*args, **kwargs):
        order.append("complete")

    env.db.set = record_set
    env.factory.create_admin_user.side_effect = create_admin
    monkeypatch.setattr(first_boot, "mark_first_boot_complete", mark_complete)
    admin_setup.setup_manager.complete_initial_admin_setup.side_effect = complete_setup

    response, _ = await _generate(env)

    assert response.status_code == 200
    assert order == ["keystore", "admin", "proof", "marker", "complete"]


def _supersede_case(env, monkeypatch):
    csr, _ = make_custom_csr(shared_rsa_key())
    proof = {"device_uuid": "dev-1", "verification_token": "v" * 40}
    proof_key = "cert_verification:" + "v" * 40
    env.db.store[proof_key] = {
        "device_uuid": "dev-1",
        "username": "Chief",
        "cert_serial": "555",
    }
    env.db.users["Chief"] = {
        "uuid": "uu-1",
        "username": "Chief",
        "certificate_serial": "555",
    }
    monkeypatch.setattr(cr, "_setup_finalized", AsyncMock(return_value=False))
    return _body(csr, supersede=proof), proof_key


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "revocation",
    [
        {"success": False, "error": "ledger unavailable"},
        {"success": True, "enforcement_pending": True},
        False,
        None,
    ],
)
async def test_supersede_unconfirmed_revocation_requires_deny_marker(
    env, monkeypatch, revocation
):
    body, _ = _supersede_case(env, monkeypatch)
    env.ca.revoke_certificate.return_value = revocation
    result = await cr._supersede_previous_issuance(body, "192.168.5.20")
    assert result is None
    assert env.db.store["cert_revoked:555"]["reason"] == "superseded"


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [False, None])
async def test_supersede_refused_deny_marker_preserves_proof(env, monkeypatch, stored):
    body, proof_key = _supersede_case(env, monkeypatch)
    env.ca.revoke_certificate.side_effect = RuntimeError("ledger unavailable")
    original_set = env.db.set

    async def refused_set(key, value, *args, **kwargs):
        if key == "cert_revoked:555":
            return stored
        return await original_set(key, value, *args, **kwargs)

    env.db.set = refused_set
    with pytest.raises(RuntimeError, match="storage"):
        await cr._supersede_previous_issuance(body, "192.168.5.20")
    assert proof_key in env.db.store
    env.cert_network.cert_ip_binding_manager.unbind_by_uuid.assert_not_awaited()
    env.audit.log_security_event.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [False, None])
async def test_supersede_refused_detach_preserves_user_and_retry_proof(
    env, monkeypatch, stored
):
    from api.core.database_keys import DatabaseKeys

    body, proof_key = _supersede_case(env, monkeypatch)
    original_set = env.db.set
    user_key = DatabaseKeys.user_key_by_uuid("uu-1")

    async def refused_set(key, value, *args, **kwargs):
        if key == user_key:
            return stored
        return await original_set(key, value, *args, **kwargs)

    env.db.set = refused_set
    result = await cr._supersede_previous_issuance(body, "192.168.5.20")
    assert result.status_code == 500
    assert env.db.users["Chief"]["certificate_serial"] == "555"
    assert proof_key in env.db.store
    env.audit.log_security_event.assert_not_awaited()

    env.db.set = original_set
    assert await cr._supersede_previous_issuance(body, "192.168.5.20") is None
    assert "certificate_serial" not in env.db.store[user_key]
    assert proof_key not in env.db.store


@pytest.mark.asyncio
async def test_generate_never_issues_after_refused_supersede_deny(env, monkeypatch):
    body, proof_key = _supersede_case(env, monkeypatch)
    env.ca.revoke_certificate.return_value = {"success": False}
    original_set = env.db.set

    async def refused_set(key, value, *args, **kwargs):
        if key == "cert_revoked:555":
            return False
        return await original_set(key, value, *args, **kwargs)

    env.db.set = refused_set
    result = await cr.generate_client_certificate(make_request(), body)

    assert result.status_code == 500
    env.ca.ensure_ca_infrastructure.assert_not_awaited()
    env.factory.create_admin_user.assert_not_awaited()
    env.audit.log_security_event.assert_not_awaited()
    assert proof_key in env.db.store


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [False, None])
async def test_supersede_requires_legacy_detach_write(env, monkeypatch, stored):
    body, proof_key = _supersede_case(env, monkeypatch)
    env.db.store["users:Chief"] = dict(env.db.users["Chief"])
    original_set = env.db.set

    async def refused_set(key, value, *args, **kwargs):
        if key == "users:Chief":
            return stored
        return await original_set(key, value, *args, **kwargs)

    env.db.set = refused_set
    result = await cr._supersede_previous_issuance(body, "192.168.5.20")
    assert result.status_code == 500
    assert env.db.store["users:Chief"]["certificate_serial"] == "555"
    assert proof_key in env.db.store
    env.audit.log_security_event.assert_not_awaited()

    env.db.set = original_set
    assert await cr._supersede_previous_issuance(body, "192.168.5.20") is None
    assert "certificate_serial" not in env.db.store["users:Chief"]


@pytest.mark.asyncio
@pytest.mark.parametrize("record", ["current", "legacy", "index"])
async def test_supersede_never_detaches_a_different_certificate(
    env, monkeypatch, record
):
    from api.core.database_keys import DatabaseKeys

    body, proof_key = _supersede_case(env, monkeypatch)
    if record == "current":
        env.db.users["Chief"]["certificate_serial"] = "999"
    elif record == "legacy":
        env.db.store["users:Chief"] = dict(
            env.db.users["Chief"], certificate_serial="999"
        )
    else:
        env.db.store[DatabaseKeys.username_index_key("Chief")] = "another-user"

    result = await cr._supersede_previous_issuance(body, "192.168.5.20")

    assert result.status_code == 500
    if record == "current":
        assert env.db.users["Chief"]["certificate_serial"] == "999"
    elif record == "legacy":
        assert env.db.store["users:Chief"]["certificate_serial"] == "999"
    else:
        assert env.db.store[DatabaseKeys.username_index_key("Chief")] == "another-user"
    assert proof_key in env.db.store
    env.audit.log_security_event.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [False, None])
async def test_supersede_repairs_legacy_lookup_after_index_retry(
    env, monkeypatch, stored
):
    from types import MethodType

    from api.core.database import UnifiedDatabase
    from api.core.database_keys import DatabaseKeys

    body, proof_key = _supersede_case(env, monkeypatch)
    env.db.store["users:Chief"] = dict(env.db.users["Chief"])
    env.db.get_user_by_username = MethodType(
        UnifiedDatabase.get_user_by_username, env.db
    )
    env.db.get_user_safe = MethodType(UnifiedDatabase.get_user_safe, env.db)
    original_set = env.db.set
    index_key = DatabaseKeys.username_index_key("Chief")

    async def refused_set(key, value, *args, **kwargs):
        if key == index_key:
            return stored
        return await original_set(key, value, *args, **kwargs)

    env.db.set = refused_set
    result = await cr._supersede_previous_issuance(body, "192.168.5.20")
    assert result.status_code == 500
    assert proof_key in env.db.store
    env.audit.log_security_event.assert_not_awaited()

    env.db.set = original_set
    assert await cr._supersede_previous_issuance(body, "192.168.5.20") is None
    assert env.db.store[index_key] == "uu-1"
    user = await env.db.get_user_safe("Chief")
    assert "certificate_serial" not in user
    await env.db.set(
        DatabaseKeys.user_key_by_uuid("uu-1"), dict(user, certificate_serial="777")
    )
    assert (await env.db.get_user_safe("Chief"))["certificate_serial"] == "777"
