from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_registration_helpers import (
    FakeDb,
    audit_mock,
    install_db,
    json_body,
    make_request,
)
from pydantic import ValidationError

from api.auth.services import user_factory
from api.auth.services.session_validator import SessionValidationResult
from api.auth.services.user_factory import UserCreationResult
from api.core.exceptions import WebAuthnError
from api.registration.certificate import webauthn_routes as wr

SETUP_ID = "W" * 24
TOKEN = "k" * 40
MOBILE_ID = "mobile-setup-0001"
CRED = {"id": "c", "rawId": "c", "response": {"x": 1}, "type": "public-key"}
ADMIN_ROW = {
    "uuid": "uuid-a",
    "username": "chief",
    "full_name": "Chief",
    "email": "chief@example.com",
    "hashed_password": "x",
    "roles": ["admin"],
}


@pytest.fixture
def env(monkeypatch):
    from api.auth import tokens
    from api.network import setup_ap_manager
    from api.registration.certificate import _helpers

    fake = install_db(monkeypatch, FakeDb(users={"chief": dict(ADMIN_ROW)}))
    audit = audit_mock()
    monkeypatch.setattr(wr, "audit_logger", audit)
    monkeypatch.setattr(user_factory, "audit_logger", audit)
    monkeypatch.setattr(
        setup_ap_manager, "is_admin_configured", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(
        setup_ap_manager, "is_main_wifi_configured", AsyncMock(return_value=False)
    )
    credential = SimpleNamespace(
        credential_id="credential-id-0123456789", name="Key", public_key="PEM"
    )
    manager = SimpleNamespace(
        generate_registration_options=AsyncMock(return_value={"challenge": "c1"}),
        verify_registration_no_persist=AsyncMock(return_value=credential),
        persist_credential=AsyncMock(),
    )
    monkeypatch.setattr(wr, "WebAuthnManager", lambda: manager)
    factory = SimpleNamespace(
        create_admin_user=AsyncMock(
            return_value=UserCreationResult(
                success=True, is_new_user=True, user_data={"uuid": "uuid-a"}
            )
        )
    )
    monkeypatch.setattr(wr, "admin_user_factory", factory)
    validator = SimpleNamespace(
        validate_for_webauthn=AsyncMock(
            return_value=SessionValidationResult(
                is_valid=True, setup_data={"admin_username": "chief"}
            )
        )
    )
    monkeypatch.setattr(wr, "session_validator", validator)
    pins = SimpleNamespace(cleanup=AsyncMock())
    monkeypatch.setattr(wr, "setup_pin_manager", pins)
    vlan = AsyncMock(return_value={"target": "admin"})
    monkeypatch.setattr(_helpers, "handle_vlan_transition", vlan)
    monkeypatch.setattr(
        "api.core.config.is_setup_ap_ip", lambda ip: ip.startswith("10.")
    )
    create_tokens = AsyncMock(
        return_value=SimpleNamespace(access_token="acc", refresh_token="ref")
    )
    monkeypatch.setattr(tokens.token_manager, "create_tokens", create_tokens)
    return SimpleNamespace(
        db=fake,
        audit=audit,
        ap=setup_ap_manager,
        manager=manager,
        factory=factory,
        validator=validator,
        pins=pins,
        vlan=vlan,
        credential=credential,
        create_tokens=create_tokens,
    )


@pytest.fixture
def health(monkeypatch):
    from api.monitoring import health_check

    state = SimpleNamespace(dns=True, certs=True, level="healthy")
    monkeypatch.setattr(
        health_check,
        "_check_dns_resolution",
        AsyncMock(side_effect=lambda *a: state.dns),
    )
    monkeypatch.setattr(health_check, "_check_certificate_files", lambda: state.certs)
    monkeypatch.setattr(
        health_check,
        "_get_health_status_level",
        AsyncMock(side_effect=lambda: state.level),
    )
    return state


@pytest.mark.asyncio
async def test_setup_ready_zone_states(env, health):
    env.db.store["setup:zones_failed"] = {"error": "boom" * 100, "correlation_id": "c"}
    response = await wr.check_setup_ready()
    body = json_body(response)
    assert response.status_code == 503
    assert body["blocker"] == "zones_failed" and len(body["error"]) == 300

    del env.db.store["setup:zones_failed"]
    assert json_body(await wr.check_setup_ready())["blocker"] == "zones_not_started"
    env.db.store["setup:zones_creating"] = "1"
    assert json_body(await wr.check_setup_ready())["blocker"] == "zones_pending"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "dns,certs,level,blocker,ready",
    [
        (True, True, "healthy", None, True),
        (False, False, "unhealthy", "dns_pending", False),
        (True, False, "healthy", "certs_pending", False),
        (True, True, "unhealthy", "health_pending", False),
    ],
)
async def test_setup_ready_service_checks(
    env, health, dns, certs, level, blocker, ready
):
    env.db.store["setup:zones_ready"] = True
    health.dns, health.certs, health.level = dns, certs, level
    body = json_body(await wr.check_setup_ready())
    assert body["ready"] is ready
    assert body["blocker"] == blocker
    assert body["admin_domain"].startswith("admin.")


async def _enrol(env):
    return await wr._enrol_first_admin_credential(
        webauthn_manager=env.manager,
        temp_user=SimpleNamespace(uuid="uuid-a"),
        response=SimpleNamespace(),
        credential_name="n",
        authenticator_attachment="platform",
        device_type="desktop",
        admin_username="chief",
        client_ip="1.1.1.1",
        flow="Direct",
    )


@pytest.mark.asyncio
async def test_enrol_policy_rejection_is_400_and_other_errors_500(env):
    env.manager.verify_registration_no_persist.side_effect = WebAuthnError(
        "policy", details={"client_fault": True, "reason": "attestation none refused"}
    )
    _, _, error = await _enrol(env)
    assert error.status_code == 400
    assert "attestation none refused" in error.body.decode()

    env.manager.verify_registration_no_persist.side_effect = WebAuthnError("server")
    assert (await _enrol(env))[2].status_code == 500
    env.manager.verify_registration_no_persist.side_effect = RuntimeError("x")
    assert (await _enrol(env))[2].status_code == 500
    env.factory.create_admin_user.assert_not_awaited()

    env.manager.verify_registration_no_persist.side_effect = None
    env.manager.verify_registration_no_persist.return_value = None
    assert (await _enrol(env))[2].status_code == 400


@pytest.mark.asyncio
async def test_enrol_user_creation_and_persist_failures(env):
    env.factory.create_admin_user.return_value = UserCreationResult(
        success=False, error_message="exists"
    )
    assert (await _enrol(env))[2].status_code == 500
    env.manager.persist_credential.assert_not_awaited()

    env.factory.create_admin_user.return_value = UserCreationResult(
        success=True, is_new_user=True, user_data={"uuid": "uuid-a"}
    )
    env.manager.persist_credential.side_effect = RuntimeError("disk")
    _, _, error = await _enrol(env)
    assert error.status_code == 500
    assert env.db.deleted_users == ["uuid-a"]


@pytest.mark.asyncio
@pytest.mark.parametrize("reported_deleted", [False, True])
async def test_enrol_rollback_failure_marks_ghost(env, reported_deleted):
    from api.core.database_keys import DatabaseKeys

    env.manager.persist_credential.side_effect = RuntimeError("disk")
    env.db.delete_user_with_indexes = AsyncMock(return_value=reported_deleted)
    key = DatabaseKeys.user_key_by_uuid("uuid-a")
    env.db.store[key] = {"uuid": "uuid-a", "username": "chief", "is_active": True}
    await _enrol(env)
    assert env.db.store[key]["is_ghost"] is True
    assert env.db.store[key]["is_active"] is False
    assert env.audit.log_security_event.await_args.kwargs["event_type"] == (
        "webauthn_rollback_failed"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("new_account,uuid", [(False, "uuid-a"), (True, "other")])
async def test_enrol_leaves_an_unexpected_admin_untouched(env, new_account, uuid):
    env.factory.create_admin_user.return_value = UserCreationResult(
        success=True, is_new_user=new_account, user_data={"uuid": uuid}
    )
    assert (await _enrol(env))[2].status_code == 403
    env.manager.persist_credential.assert_not_awaited()
    assert env.db.deleted_users == []


@pytest.mark.asyncio
async def test_mobile_register_options(env):
    request = make_request()
    assert (
        await wr.mobile_webauthn_register_options(MOBILE_ID, request)
    ).status_code == 400

    env.db.store[f"mobile_setup:{MOBILE_ID}"] = {"parent_setup_id": SETUP_ID}
    env.db.store[f"setup_challenge:{SETUP_ID}"] = {"admin_username": "chief"}
    response = await wr.mobile_webauthn_register_options(MOBILE_ID, request)
    assert json_body(response) == {"challenge": "c1"}
    assert env.db.store[f"mobile_setup:{MOBILE_ID}"]["temp_user_uuid"]
    assert env.manager.generate_registration_options.await_args.args[0].username == (
        "chief"
    )

    env.ap.is_admin_configured.return_value = True
    assert (
        await wr.mobile_webauthn_register_options(MOBILE_ID, request)
    ).status_code == 403

    env.ap.is_admin_configured.side_effect = RuntimeError("x")
    assert (
        await wr.mobile_webauthn_register_options(MOBILE_ID, request)
    ).status_code == 500


def _mobile_body():
    return wr.MobileWebAuthnVerifyRequest(credential=dict(CRED))


@pytest.mark.asyncio
async def test_mobile_verify_success(env):
    env.db.store[f"mobile_setup:{MOBILE_ID}"] = {
        "parent_setup_id": SETUP_ID,
        "temp_user_uuid": "uuid-a",
        "webauthn_challenge_expires": (
            datetime.now(UTC) + timedelta(minutes=5)
        ).isoformat(),
    }

    async def check_not_published(**_kwargs):
        assert not env.db.store[f"mobile_setup:{MOBILE_ID}"].get("completed")
        return {"target": "admin"}

    env.vlan.side_effect = check_not_published
    response = await wr.mobile_webauthn_verify(
        MOBILE_ID, make_request(), _mobile_body()
    )
    body = json_body(response)
    cred_id = env.credential.credential_id
    assert body["device_uuid"] == cred_id
    session = env.db.store[f"mobile_setup:{MOBILE_ID}"]
    assert session["completed"] is True and session["auth_method"] == "passkey"
    assert session["vlan_transition"] == {"target": "admin"}
    assert env.db.store[f"cert_pin:{cred_id}"]["two_fa_method"] == "passkey"
    verification = env.db.store[f"cert_verification:{body['verification_token']}"]
    assert verification["context"] == "first_boot_setup_mobile"
    assert env.audit.log_security_event.await_args.kwargs["event_type"] == (
        "mobile_passkey_registered"
    )


@pytest.mark.asyncio
async def test_mobile_verify_rejections(env):
    request = make_request()
    assert (
        await wr.mobile_webauthn_verify(MOBILE_ID, request, _mobile_body())
    ).status_code == 400

    env.db.store[f"mobile_setup:{MOBILE_ID}"] = {
        "webauthn_challenge_expires": (datetime.now(UTC) - timedelta(1)).isoformat()
    }
    response = await wr.mobile_webauthn_verify(MOBILE_ID, request, _mobile_body())
    assert "Challenge expired" in response.body.decode()

    env.db.store[f"mobile_setup:{MOBILE_ID}"] = {"webauthn_challenge_expires": "junk"}
    response = await wr.mobile_webauthn_verify(MOBILE_ID, request, _mobile_body())
    assert "Invalid challenge data" in response.body.decode()

    env.db.store[f"mobile_setup:{MOBILE_ID}"] = {"parent_setup_id": SETUP_ID}
    env.manager.verify_registration_no_persist.side_effect = RuntimeError("bad")
    response = await wr.mobile_webauthn_verify(MOBILE_ID, request, _mobile_body())
    assert response.status_code == 500

    env.ap.is_admin_configured.return_value = True
    assert (
        await wr.mobile_webauthn_verify(MOBILE_ID, request, _mobile_body())
    ).status_code == 403
    env.ap.is_admin_configured.side_effect = RuntimeError("x")
    assert (
        await wr.mobile_webauthn_verify(MOBILE_ID, request, _mobile_body())
    ).status_code == 500


def test_mobile_body_validation():
    with pytest.raises(ValidationError, match="Missing required credential field"):
        wr.MobileWebAuthnVerifyRequest(credential={"id": "x"})
    with pytest.raises(ValidationError):
        wr.MobileWebAuthnVerifyRequest(credential="nope")


def _direct(**kw):
    return wr.DirectPasskeyRequest(setup_id=SETUP_ID, session_token=TOKEN, **kw)


@pytest.mark.asyncio
async def test_direct_register_options(env):
    response = await wr.direct_passkey_register_options(make_request(), _direct())
    assert json_body(response) == {"challenge": "c1"}
    stored = env.db.store[f"direct_passkey_challenge:{SETUP_ID}"]
    assert stored["admin_username"] == "chief"
    assert stored["challenge"] == "c1"
    assert stored["temp_user_uuid"] == (
        env.manager.generate_registration_options.await_args.args[0].uuid
    )
    assert env.manager.generate_registration_options.await_args.kwargs == {
        "allow_platform": True
    }

    env.validator.validate_for_webauthn.return_value = SessionValidationResult(
        is_valid=False, error_message="expired"
    )
    assert (
        await wr.direct_passkey_register_options(make_request(), _direct())
    ).status_code == 400
    env.ap.is_admin_configured.return_value = True
    assert (
        await wr.direct_passkey_register_options(make_request(), _direct())
    ).status_code == 403
    env.ap.is_admin_configured.side_effect = RuntimeError("x")
    assert (
        await wr.direct_passkey_register_options(make_request(), _direct())
    ).status_code == 500


@pytest.mark.asyncio
async def test_direct_options_require_confirmed_binding(env):
    env.db.set = AsyncMock(return_value=False)
    response = await wr.direct_passkey_register_options(make_request(), _direct())
    assert response.status_code == 500
    assert "challenge" not in json_body(response)


def _client_error(**kw):
    return wr.DirectPasskeyClientErrorRequest(
        setup_id=SETUP_ID, session_token=TOKEN, **kw
    )


@pytest.mark.asyncio
async def test_direct_client_error_report(env):
    body = _client_error(
        error_name="NotAllowedError",
        elapsed_ms=1200,
        client_capabilities={"relatedOrigins": False},
        platform="Android 14",
    )
    response = await wr.direct_passkey_client_error(make_request(), body)
    assert response.status_code == 204
    details = env.audit.log_security_event.await_args.kwargs["details"]
    assert details["error_name"] == "NotAllowedError"
    assert details["client_capabilities"] == {"relatedOrigins": False}

    env.audit.log_security_event.reset_mock()
    env.validator.validate_for_webauthn.return_value = SessionValidationResult(
        is_valid=False
    )
    await wr.direct_passkey_client_error(make_request(), body)
    env.audit.log_security_event.assert_not_awaited()

    env.ap.is_admin_configured.return_value = True
    await wr.direct_passkey_client_error(make_request(), body)
    env.ap.is_admin_configured.side_effect = RuntimeError("x")
    assert (
        await wr.direct_passkey_client_error(make_request(), body)
    ).status_code == 204
    env.audit.log_security_event.assert_not_awaited()


def test_client_error_capability_bounds():
    with pytest.raises(ValidationError, match="at most 8"):
        _client_error(client_capabilities={f"k{i}": True for i in range(9)})
    with pytest.raises(ValidationError, match="invalid key"):
        _client_error(client_capabilities={"bad key": True})
    assert _client_error(client_capabilities=None).client_capabilities is None


def _direct_verify():
    return wr.DirectPasskeyVerifyRequest(
        setup_id=SETUP_ID, session_token=TOKEN, credential=dict(CRED)
    )


def _store_direct_binding(env, **overrides):
    env.db.store[f"direct_passkey_challenge:{SETUP_ID}"] = {
        "admin_username": "chief",
        "temp_user_uuid": "uuid-a",
        "challenge": "c1",
        **overrides,
    }


@pytest.mark.asyncio
async def test_direct_verify_success_mints_proof_and_cookie(env):
    _store_direct_binding(env)
    env.db.store[f"setup_challenge:{SETUP_ID}"] = {"x": 1}
    response = await wr.direct_passkey_verify(
        make_request(ip="10.0.0.9"), _direct_verify()
    )
    body = json_body(response)
    assert body["session_ready"] is True and body["auth_proof"] == "webauthn_cookie"
    assert body["connection_type"] == "wifi"
    assert body["wifi_setup_required"] is True
    assert (
        env.manager.verify_registration_no_persist.await_args.kwargs[
            "expected_challenge"
        ]
        == "c1"
    )
    assert (
        env.db.store[f"cert_verification:{body['verification_token']}"]["user_uuid"]
        == "uuid-a"
    )
    assert env.db.store["setup_verified_key:10.0.0.9"]["auth_method"] == "webauthn"
    assert f"direct_passkey_challenge:{SETUP_ID}" not in env.db.store
    assert f"setup_challenge:{SETUP_ID}" not in env.db.store
    env.pins.cleanup.assert_awaited_once_with(SETUP_ID)
    assert "gadnet_access_token=acc" in ";".join(response.headers.getlist("set-cookie"))


@pytest.mark.asyncio
async def test_direct_verify_without_tokens_and_rejections(env):
    _store_direct_binding(env)
    env.create_tokens.side_effect = RuntimeError("jwt")
    body = json_body(await wr.direct_passkey_verify(make_request(), _direct_verify()))
    assert body["session_ready"] is False and body["connection_type"] == "lan"

    assert (
        await wr.direct_passkey_verify(make_request(), _direct_verify())
    ).status_code == 400

    env.validator.validate_for_webauthn.return_value = SessionValidationResult(
        is_valid=False, error_message="x"
    )
    assert (
        await wr.direct_passkey_verify(make_request(), _direct_verify())
    ).status_code == 400
    env.ap.is_admin_configured.return_value = True
    assert (
        await wr.direct_passkey_verify(make_request(), _direct_verify())
    ).status_code == 403
    env.ap.is_admin_configured.side_effect = RuntimeError("x")
    assert (
        await wr.direct_passkey_verify(make_request(), _direct_verify())
    ).status_code == 500


@pytest.mark.asyncio
@pytest.mark.parametrize("raise_error", [True, False])
async def test_direct_verify_proof_write_failure_is_tolerated(env, raise_error):
    _store_direct_binding(env)
    original_set = env.db.set

    async def _set(key, value, expire=None, **kw):
        if key.startswith("setup_verified_key:"):
            if raise_error:
                raise RuntimeError("redis full")
            return False
        return await original_set(key, value, expire=expire)

    env.db.set = _set
    body = json_body(await wr.direct_passkey_verify(make_request(), _direct_verify()))
    assert body["session_ready"] is True


@pytest.mark.asyncio
async def test_direct_verify_enrolment_error_returned(env):
    _store_direct_binding(env)
    env.manager.verify_registration_no_persist.return_value = None
    response = await wr.direct_passkey_verify(make_request(), _direct_verify())
    assert response.status_code == 400


@pytest.mark.asyncio
async def test_direct_verify_answers_when_user_readback_misses(env):
    _store_direct_binding(env)
    env.db.users.clear()
    response = await wr.direct_passkey_verify(make_request(), _direct_verify())
    assert response is not None
    body = json_body(response)
    assert body["verification_token"]
    assert body["session_ready"] is False
    env.create_tokens.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "overrides",
    [{"uuid": "other"}, {"roles": ["operator"]}, {"is_active": False}],
)
async def test_direct_verify_session_requires_current_admin(env, overrides):
    _store_direct_binding(env)
    env.db.users["chief"].update(overrides)
    response = await wr.direct_passkey_verify(make_request(), _direct_verify())
    assert json_body(response)["session_ready"] is False
    assert "set-cookie" not in response.headers
    assert not any(key.startswith("setup_verified_key:") for key in env.db.store)
    env.create_tokens.assert_not_awaited()
    env.vlan.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "overrides",
    [{"admin_username": "other"}, {"temp_user_uuid": None}, {"challenge": None}],
)
async def test_direct_verify_requires_valid_session_binding(env, overrides):
    _store_direct_binding(env, **overrides)
    response = await wr.direct_passkey_verify(make_request(), _direct_verify())
    assert response.status_code == 400
    env.manager.verify_registration_no_persist.assert_not_awaited()
    env.factory.create_admin_user.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "prefix", ["cert_pin:", "cert_pin:device:", "cert_verification:"]
)
async def test_direct_verify_does_not_return_unconfirmed_installation(env, prefix):
    _store_direct_binding(env)
    original_set = env.db.set

    async def set_record(key, value, expire=None):
        if key.startswith(prefix):
            return False
        return await original_set(key, value, expire=expire)

    env.db.set = set_record
    response = await wr.direct_passkey_verify(make_request(), _direct_verify())
    assert response.status_code == 500
    assert "verification_token" not in json_body(response)
    env.pins.cleanup.assert_not_awaited()
    env.vlan.assert_not_awaited()
    env.create_tokens.assert_not_awaited()


@pytest.mark.asyncio
async def test_direct_verify_keeps_session_after_pin_cleanup_failure(env):
    _store_direct_binding(env)
    env.pins.cleanup.side_effect = RuntimeError("PIN cleanup failed")
    response = await wr.direct_passkey_verify(make_request(), _direct_verify())
    assert json_body(response)["session_ready"] is True
    assert f"direct_passkey_challenge:{SETUP_ID}" not in env.db.store
