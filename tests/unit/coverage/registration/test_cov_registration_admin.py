from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_registration_helpers import (
    FakeDb,
    audit_mock,
    install_db,
    json_body,
    make_request,
)
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from api.auth.services import user_factory
from api.auth.services.session_validator import SessionValidationResult
from api.auth.services.user_factory import UserCreationResult
from api.registration import admin_registration as ar
from api.registration import device_registration as dr

SETUP_ID = "S" * 24
TOKEN = "T" * 40
CRED = {"id": "cred-1", "rawId": "cred-1", "response": {"a": 1}, "type": "public-key"}


@pytest.fixture
def env(monkeypatch):
    from api.network import setup_ap_manager

    fake = install_db(monkeypatch, FakeDb())
    audit = audit_mock()
    monkeypatch.setattr(ar, "audit_logger", audit)
    monkeypatch.setattr(user_factory, "audit_logger", audit)
    monkeypatch.setattr(
        setup_ap_manager, "is_admin_configured", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(
        setup_ap_manager, "is_client_on_setup_ap", MagicMock(return_value=True)
    )
    validator = SimpleNamespace(
        validate_for_webauthn=AsyncMock(
            return_value=SessionValidationResult(
                is_valid=True, setup_data={"admin_username": "Chief"}
            )
        )
    )
    monkeypatch.setattr(ar, "session_validator", validator)
    return SimpleNamespace(
        db=fake, audit=audit, ap=setup_ap_manager, validator=validator
    )


def test_validate_admin_username_variants():
    assert ar.validate_admin_username("Chief") == (True, "", "chief")
    assert ar.validate_admin_username("ab")[1].startswith("Admin username must be at")
    assert "must not exceed" in ar.validate_admin_username("a" * 60)[1]
    assert ar.validate_admin_username("bad name!")[1] == (
        "Admin username contains invalid characters"
    )


@pytest.mark.parametrize(
    "ua,attachment,expected",
    [
        ("Mozilla (Windows NT 10.0)", None, ("Windows Hello (Desktop)", "desktop")),
        ("Macintosh; Intel Mac OS X", None, ("Touch ID (Mac)", "desktop")),
        ("iPhone OS 17", None, ("Face ID / Touch ID (iOS)", "phone")),
        ("iPad OS 17", None, ("Face ID / Touch ID (iOS)", "tablet")),
        ("Linux; Android 14", None, ("Biometric (Android)", "phone")),
        ("X11; Linux x86_64", None, ("Security Key (Linux)", "desktop")),
        ("", None, ("Admin Device (Setup)", "platform")),
        ("Windows", "cross-platform", ("Security Key (Desktop)", "desktop")),
        ("curl/8", "cross-platform", ("Security Key (Setup)", "platform")),
    ],
)
def test_detect_device_name(ua, attachment, expected):
    assert ar._detect_device_name(ua, attachment) == expected


def test_setup_id_validator_and_credential_depth():
    with pytest.raises(ValueError):
        ar._validate_setup_id_format("bad id!")
    assert ar._validate_setup_id_format(SETUP_ID) == SETUP_ID
    with pytest.raises(ValidationError, match="Missing required credential field"):
        ar.WebAuthnCompleteRequest(
            setup_id=SETUP_ID, session_token=TOKEN, credential={"id": "x"}
        )
    deep: dict = {"v": 1}
    for _ in range(7):
        deep = {"n": deep}
    with pytest.raises(ValidationError, match="maximum depth"):
        ar.WebAuthnCompleteRequest(
            setup_id=SETUP_ID,
            session_token=TOKEN,
            credential={**CRED, "extra": [deep]},
        )
    with pytest.raises(ValidationError):
        ar.WebAuthnCompleteRequest(
            setup_id=SETUP_ID, session_token=TOKEN, credential="nope"
        )


@pytest.mark.asyncio
async def test_validate_pin_blocked_when_admin_exists(env):
    env.ap.is_admin_configured.return_value = True
    response = await ar.validate_admin_pin(
        make_request(), ar.PinValidationRequest(setup_id=SETUP_ID, pin="123456")
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_validate_pin_success_grants_guest_access(env, monkeypatch):
    from api.infrastructure.setup import setup_pin_manager
    from api.network.firewall import firewall_manager

    monkeypatch.setattr(
        setup_pin_manager, "validate_pin", AsyncMock(return_value=(True, "ok", None))
    )
    add = AsyncMock(return_value=True)
    monkeypatch.setattr(firewall_manager, "add_device_to_zone", add)
    env.db.store[f"pin_validation_session:{SETUP_ID}"] = {"session_token": "sess-tok"}
    env.db.store["captive_portal:pending:aa"] = {
        "mac_address": "aa:bb:cc:dd:ee:ff",
        "ip_address": "192.168.5.20",
    }
    env.db.store["captive_portal:pending:bb"] = {
        "mac_address": "11:22:33:44:55:66",
        "ip_address": "192.168.5.99",
    }

    response = await ar.validate_admin_pin(
        make_request(ip="192.168.5.20"),
        ar.PinValidationRequest(setup_id=SETUP_ID, pin="123456"),
    )
    body = json_body(response)
    assert response.status_code == 200
    assert body["session_token"] == "sess-tok"
    assert body["redirect_url"].endswith(f"/admin/setup/{SETUP_ID}?pin_validated=1")
    add.assert_awaited_once_with(
        mac_address="aa:bb:cc:dd:ee:ff", zone="guest", temporary=True, duration_hours=2
    )
    events = [
        c.kwargs["event_type"] for c in env.audit.log_security_event.await_args_list
    ]
    assert events == ["setup_pin_validated", "firewall_rule_granted"]


@pytest.mark.asyncio
async def test_validate_pin_success_without_mac_or_firewall_error(env, monkeypatch):
    from api.infrastructure.setup import setup_pin_manager

    monkeypatch.setattr(
        setup_pin_manager, "validate_pin", AsyncMock(return_value=(True, "ok", None))
    )
    env.db.store[f"pin_validation_session:{SETUP_ID}"] = {"session_token": "t"}
    response = await ar.validate_admin_pin(
        make_request(), ar.PinValidationRequest(setup_id=SETUP_ID, pin="123456")
    )
    assert response.status_code == 200

    env.db.keys = AsyncMock(side_effect=RuntimeError("boom"))
    response = await ar.validate_admin_pin(
        make_request(), ar.PinValidationRequest(setup_id=SETUP_ID, pin="123456")
    )
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_validate_pin_success_but_session_missing(env, monkeypatch):
    from api.infrastructure.setup import setup_pin_manager

    monkeypatch.setattr(
        setup_pin_manager, "validate_pin", AsyncMock(return_value=(True, "ok", None))
    )
    response = await ar.validate_admin_pin(
        make_request(), ar.PinValidationRequest(setup_id=SETUP_ID, pin="123456")
    )
    assert response.status_code == 500


@pytest.mark.asyncio
async def test_validate_pin_failure_and_rate_limit(env, monkeypatch):
    from api.infrastructure.setup import setup_pin_manager

    monkeypatch.setattr(
        setup_pin_manager,
        "validate_pin",
        AsyncMock(return_value=(False, "Wrong PIN", None)),
    )
    response = await ar.validate_admin_pin(
        make_request(), ar.PinValidationRequest(setup_id=SETUP_ID, pin="000000")
    )
    assert response.status_code == 400
    assert json_body(response) == {"success": False, "message": "Wrong PIN"}
    assert (
        env.audit.log_security_event.await_args.kwargs["event_type"]
        == "setup_pin_validation_failed"
    )

    setup_pin_manager.validate_pin.return_value = (False, "Locked", 300)
    response = await ar.validate_admin_pin(
        make_request(), ar.PinValidationRequest(setup_id=SETUP_ID, pin="000000")
    )
    assert response.status_code == 429
    assert json_body(response)["retry_after"] == 300

    setup_pin_manager.validate_pin.side_effect = RuntimeError("boom")
    response = await ar.validate_admin_pin(
        make_request(), ar.PinValidationRequest(setup_id=SETUP_ID, pin="000000")
    )
    assert response.status_code == 500


def _begin_body():
    return ar.WebAuthnBeginRequest(setup_id=SETUP_ID, session_token=TOKEN)


@pytest.mark.asyncio
async def test_webauthn_begin_success_stores_context(env, monkeypatch):
    from api.auth.webauthn import webauthn_manager

    gen = AsyncMock(return_value={"challenge": "ch-1", "rp": {}})
    monkeypatch.setattr(webauthn_manager, "generate_registration_options", gen)
    response = await ar.begin_admin_webauthn(make_request(), _begin_body())
    assert response.status_code == 200
    assert json_body(response)["options"]["challenge"] == "ch-1"
    stored = env.db.store[f"webauthn_setup:{SETUP_ID}"]
    assert stored["username"] == "chief"
    assert stored["challenge"] == "ch-1"
    assert env.db.expires[f"webauthn_setup:{SETUP_ID}"] == 600
    assert gen.await_args.args[0].username == "chief"


@pytest.mark.asyncio
async def test_webauthn_begin_rejects_unconfirmed_context_write(env, monkeypatch):
    from api.auth.webauthn import webauthn_manager

    monkeypatch.setattr(
        webauthn_manager,
        "generate_registration_options",
        AsyncMock(return_value={"challenge": "fixture", "rp": {}}),
    )
    monkeypatch.setattr(env.db, "set", AsyncMock(return_value=False))
    result = await ar.begin_admin_webauthn(make_request(), _begin_body())

    assert result.status_code == 500
    assert "options" not in json_body(result)


@pytest.mark.asyncio
async def test_webauthn_begin_rejections(env, monkeypatch):
    env.ap.is_admin_configured.return_value = True
    assert (
        await ar.begin_admin_webauthn(make_request(), _begin_body())
    ).status_code == 403

    env.ap.is_admin_configured.return_value = False
    env.validator.validate_for_webauthn.return_value = SessionValidationResult(
        is_valid=False, error_message="expired"
    )
    response = await ar.begin_admin_webauthn(make_request(), _begin_body())
    assert response.status_code == 400

    env.validator.validate_for_webauthn.return_value = SessionValidationResult(
        is_valid=True, setup_data=None
    )
    response = await ar.begin_admin_webauthn(make_request(), _begin_body())
    assert response.status_code == 400

    env.validator.validate_for_webauthn.return_value = SessionValidationResult(
        is_valid=True, setup_data={"admin_username": "x!"}
    )
    response = await ar.begin_admin_webauthn(make_request(), _begin_body())
    assert response.status_code == 400

    env.validator.validate_for_webauthn.side_effect = RuntimeError("down")
    response = await ar.begin_admin_webauthn(make_request(), _begin_body())
    assert response.status_code == 500


def _complete_body(credential=None):
    return ar.WebAuthnCompleteRequest(
        setup_id=SETUP_ID, session_token=TOKEN, credential=credential or dict(CRED)
    )


@pytest.fixture
def complete_env(env, monkeypatch):
    from api.auth import tokens
    from api.auth.webauthn import webauthn_manager
    from api.registration.certificate import _helpers

    credential = SimpleNamespace(
        credential_id="cred-abcdef0123456789xyz", name="Key", public_key="PEM"
    )
    verify = AsyncMock(return_value=credential)
    persist = AsyncMock(return_value=None)
    monkeypatch.setattr(webauthn_manager, "verify_registration_no_persist", verify)
    monkeypatch.setattr(webauthn_manager, "persist_credential", persist)
    factory = SimpleNamespace(
        create_admin_user=AsyncMock(
            return_value=UserCreationResult(
                success=True, is_new_user=True, user_data={"uuid": "u-1"}
            )
        )
    )
    monkeypatch.setattr(ar, "admin_user_factory", factory)
    vlan = AsyncMock(return_value={"needed": False})
    monkeypatch.setattr(_helpers, "handle_vlan_transition", vlan)
    create_tokens = AsyncMock(
        return_value=SimpleNamespace(access_token="acc-token", refresh_token="r")
    )
    monkeypatch.setattr(tokens.token_manager, "create_tokens", create_tokens)
    env.db.store[f"webauthn_setup:{SETUP_ID}"] = {
        "username": "Chief",
        "user_uuid": "u-1",
    }
    env.db.users["chief"] = {
        "uuid": "u-1",
        "username": "chief",
        "full_name": "Chief",
        "email": "chief@example.com",
        "hashed_password": "x",
        "roles": ["admin"],
    }
    env.credential = credential
    env.verify = verify
    env.persist = persist
    env.factory = factory
    env.vlan = vlan
    env.create_tokens = create_tokens
    return env


@pytest.mark.asyncio
async def test_webauthn_complete_success_sets_cookie_and_cleans_up(complete_env):
    env = complete_env
    env.db.store["captive_portal:pending:x"] = {
        "mac_address": "aa:aa:aa:aa:aa:aa",
        "ip_address": "192.168.5.20",
    }
    env.db.store[f"setup_challenge:{SETUP_ID}"] = {"x": 1}
    request = make_request(headers={"user-agent": "iPhone OS 17"})
    response = await ar.complete_admin_webauthn(request, _complete_body())
    body = json_body(response)
    assert response.status_code == 200
    assert body["device_uuid"] == "cred-abcdef0123456789xyz"
    assert body["connection_type"] == "wifi"
    assert body["vlan_transition"] == {"needed": False}
    assert "gadnet_access_token=acc-token" in response.headers["set-cookie"]
    token = body["verification_token"]
    assert env.db.store[f"cert_verification:{token}"]["key_storage_method"] == (
        "tpm_webauthn"
    )
    assert f"webauthn_setup:{SETUP_ID}" not in env.db.store
    assert f"setup_challenge:{SETUP_ID}" not in env.db.store
    assert env.db.store["setup_authorized_mac:aa:aa:aa:aa:aa:aa"] == SETUP_ID
    assert "admin_registration:in_progress" not in env.db.store
    verify_kwargs = env.verify.await_args.kwargs
    assert verify_kwargs["device_name"] == "Security Key (iOS)"
    env.persist.assert_awaited_once()
    assert env.create_tokens.await_args.kwargs["extra_claims"]["setup_session"] is True


@pytest.mark.asyncio
async def test_webauthn_complete_lan_client_without_tokens(complete_env):
    env = complete_env
    env.ap.is_client_on_setup_ap.return_value = False
    env.create_tokens.side_effect = RuntimeError("jwt down")
    response = await ar.complete_admin_webauthn(
        make_request(ip="192.168.1.50"), _complete_body()
    )
    body = json_body(response)
    assert response.status_code == 200
    assert body["connection_type"] == "lan"
    assert "re-authenticate" in body["message"]
    assert "set-cookie" not in response.headers


@pytest.mark.asyncio
async def test_webauthn_complete_lock_conflicts(complete_env):
    env = complete_env
    env.db.store["admin_registration:in_progress"] = SETUP_ID
    response = await ar.complete_admin_webauthn(make_request(), _complete_body())
    assert response.status_code == 202
    assert env.db.store["admin_registration:in_progress"] == SETUP_ID

    env.db.store["admin_registration:in_progress"] = "other-setup-id-xxxxxxxx"
    response = await ar.complete_admin_webauthn(make_request(), _complete_body())
    assert response.status_code == 409
    assert json_body(response)["error"] == "another_admin_registration_in_progress"
    assert env.db.store["admin_registration:in_progress"] == "other-setup-id-xxxxxxxx"
    env.verify.assert_not_awaited()


@pytest.mark.asyncio
async def test_webauthn_complete_early_rejections(complete_env):
    env = complete_env
    env.ap.is_admin_configured.return_value = True
    assert (
        await ar.complete_admin_webauthn(make_request(), _complete_body())
    ).status_code == 403
    env.ap.is_admin_configured.return_value = False

    env.validator.validate_for_webauthn.return_value = SessionValidationResult(
        is_valid=False, error_message="bad token"
    )
    assert (
        await ar.complete_admin_webauthn(make_request(), _complete_body())
    ).status_code == 400
    env.validator.validate_for_webauthn.return_value = SessionValidationResult(
        is_valid=True
    )

    del env.db.store[f"webauthn_setup:{SETUP_ID}"]
    assert (
        await ar.complete_admin_webauthn(make_request(), _complete_body())
    ).status_code == 400

    env.db.store[f"webauthn_setup:{SETUP_ID}"] = {"username": "?!"}
    assert (
        await ar.complete_admin_webauthn(make_request(), _complete_body())
    ).status_code == 400


@pytest.mark.asyncio
async def test_webauthn_complete_user_creation_refused(complete_env):
    env = complete_env
    env.factory.create_admin_user.return_value = UserCreationResult(
        success=False, error_message="exists"
    )
    response = await ar.complete_admin_webauthn(make_request(), _complete_body())
    assert response.status_code == 403
    env.persist.assert_not_awaited()
    assert "admin_registration:in_progress" not in env.db.store


@pytest.mark.asyncio
async def test_webauthn_complete_persist_failure_rolls_back_user(complete_env):
    env = complete_env
    env.persist.side_effect = RuntimeError("disk full")
    response = await ar.complete_admin_webauthn(make_request(), _complete_body())
    assert response.status_code == 500
    assert env.db.deleted_users == ["u-1"]
    assert "admin_registration:in_progress" not in env.db.store


@pytest.mark.asyncio
async def test_webauthn_complete_leaves_existing_admin_untouched(complete_env):
    env = complete_env
    env.factory.create_admin_user.return_value = UserCreationResult(
        success=True, is_new_user=False, user_data={"uuid": "u-1"}
    )
    response = await ar.complete_admin_webauthn(make_request(), _complete_body())
    assert response.status_code == 403
    env.persist.assert_not_awaited()
    assert env.db.deleted_users == []


@pytest.mark.asyncio
async def test_webauthn_complete_rollback_failure_marks_ghost(complete_env):
    from api.core.database_keys import DatabaseKeys

    env = complete_env
    env.persist.side_effect = RuntimeError("disk full")
    env.db.delete_user_with_indexes = AsyncMock(side_effect=RuntimeError("no"))
    ghost_key = DatabaseKeys.user_key_by_uuid("u-1")
    env.db.store[ghost_key] = {"uuid": "u-1", "username": "chief"}
    response = await ar.complete_admin_webauthn(make_request(), _complete_body())
    assert response.status_code == 500
    ghost = env.db.store[ghost_key]
    assert ghost["disabled"] is True and ghost["is_ghost"] is True
    assert ghost["is_active"] is False
    assert ghost["ghost_reason"] == "webauthn_rollback_failed"
    events = [
        c.kwargs["event_type"] for c in env.audit.log_security_event.await_args_list
    ]
    assert "webauthn_rollback_failed" in events


@pytest.mark.asyncio
async def test_pin_status_rate_limit_and_results(env, monkeypatch):
    from api.infrastructure.setup import setup_pin_manager

    expires = datetime.now(UTC) + timedelta(seconds=90)
    monkeypatch.setattr(
        setup_pin_manager,
        "get_pin_status",
        AsyncMock(return_value={"expires_at": expires, "remaining_seconds": 90}),
    )
    request = make_request(ip="10.1.1.1")
    response = await ar.get_admin_pin_status(request, SETUP_ID)
    assert json_body(response) == {
        "success": True,
        "expires_at": expires.isoformat(),
        "remaining_seconds": 90,
    }
    assert env.db.store["pin_status_rate:10.1.1.1"] == {"count": 1}

    setup_pin_manager.get_pin_status.return_value = None
    assert (await ar.get_admin_pin_status(request, SETUP_ID)).status_code == 404

    setup_pin_manager.get_pin_status.side_effect = RuntimeError("x")
    assert (await ar.get_admin_pin_status(request, SETUP_ID)).status_code == 500

    env.db.store["pin_status_rate:10.1.1.1"] = {"count": 30}
    assert (await ar.get_admin_pin_status(request, SETUP_ID)).status_code == 429


@pytest.mark.asyncio
async def test_pin_status_survives_rate_store_failure(env, monkeypatch):
    from api.infrastructure.setup import setup_pin_manager

    monkeypatch.setattr(
        setup_pin_manager,
        "get_pin_status",
        AsyncMock(return_value={"expires_at": None}),
    )
    env.db.fail_get.add("pin_status_rate:192.168.5.20")
    response = await ar.get_admin_pin_status(make_request(), SETUP_ID)
    assert json_body(response) == {
        "success": True,
        "expires_at": None,
        "remaining_seconds": 0,
    }


@pytest.mark.asyncio
async def test_session_status_flags(env):
    response = await ar.get_session_status(make_request(), SETUP_ID)
    assert json_body(response) == {
        "success": True,
        "pin_validated": False,
        "webauthn_started": False,
        "can_resume": False,
    }
    env.db.store[f"pin_validation_session:{SETUP_ID}"] = {"validated": True}
    env.db.store[f"webauthn_setup:{SETUP_ID}"] = {"username": "x"}
    body = json_body(await ar.get_session_status(make_request(), SETUP_ID))
    assert body["pin_validated"] and body["webauthn_started"] and body["can_resume"]

    env.db.fail_get.add(f"pin_validation_session:{SETUP_ID}")
    assert (await ar.get_session_status(make_request(), SETUP_ID)).status_code == 500


@pytest.mark.asyncio
async def test_install_ca_page_renders_with_fingerprint(env, monkeypatch):
    from api.routes import pki

    monkeypatch.setattr(pki, "compute_root_ca_fingerprint", lambda: "AB:CD:EF")
    env.validator.validate_for_webauthn.return_value = SessionValidationResult(
        is_valid=True
    )
    response = await ar.serve_install_ca_page(
        make_request("/registration/admin/install-ca", method="GET"),
        setup_id=SETUP_ID,
        token=TOKEN,
    )
    assert response.status_code == 200
    assert response.context["ca_fingerprint"] == "AB:CD:EF"
    assert response.context["setup_id"] == SETUP_ID


@pytest.mark.asyncio
async def test_install_ca_page_expired_and_error(env, monkeypatch):
    env.validator.validate_for_webauthn.return_value = SessionValidationResult(
        is_valid=False, error_message="expired"
    )
    response = await ar.serve_install_ca_page(
        make_request(method="GET"), setup_id=SETUP_ID, token=TOKEN
    )
    assert response.status_code == 403
    assert b"Session Expired" in response.body

    env.validator.validate_for_webauthn.side_effect = RuntimeError("x")
    response = await ar.serve_install_ca_page(
        make_request(method="GET"), setup_id=SETUP_ID, token=TOKEN
    )
    assert response.status_code == 500


@pytest.fixture
def device_client(monkeypatch):
    from api.auth.dependencies import get_current_user
    from api.auth.models import User

    manager = SimpleNamespace(
        verify_pin_and_public_key=AsyncMock(return_value=(True, "verified")),
        complete_device_setup=AsyncMock(return_value=(True, "done")),
        get_setup_status=AsyncMock(return_value={"state": "pending"}),
    )
    monkeypatch.setattr(dr, "setup_manager", manager)
    app = FastAPI()
    app.include_router(dr.device_registration_router)
    user = User(
        username="owner",
        full_name="Owner",
        email="owner@example.com",
        hashed_password="x",
        roles=["user"],
    )
    app.dependency_overrides[get_current_user] = lambda: user
    return TestClient(app), manager


def test_device_verify_pin_paths(device_client):
    client, manager = device_client
    payload = {
        "setup_id": "s1",
        "pin": "123456",
        "device_public_key": "PEM",
        "signed_challenge": "sig",
    }
    response = client.post("/registration/device/verify-pin", json=payload)
    assert response.json() == {
        "success": True,
        "message": "verified",
        "next_step": "device_registration",
    }
    assert manager.verify_pin_and_public_key.await_args.kwargs["client_ip"] == "unknown"

    manager.verify_pin_and_public_key.return_value = (False, "bad pin")
    response = client.post("/registration/device/verify-pin", json=payload)
    assert response.status_code == 400 and response.json()["message"] == "bad pin"

    manager.verify_pin_and_public_key.side_effect = RuntimeError("x")
    assert (
        client.post("/registration/device/verify-pin", json=payload).status_code == 500
    )


def test_device_complete_paths(device_client):
    from fastapi import HTTPException

    client, manager = device_client
    payload = {"setup_id": "s1", "device_name": "Tab", "mac_address": "aa"}
    response = client.post("/registration/device/complete", json=payload)
    assert response.status_code == 200 and response.json()["device_name"] == "Tab"
    kwargs = manager.complete_device_setup.await_args.kwargs
    assert kwargs["user"].username == "owner"
    assert kwargs["device_registration"]["device_type"] == "mobile"

    manager.complete_device_setup.return_value = (False, "nope")
    assert client.post("/registration/device/complete", json=payload).status_code == 400

    manager.complete_device_setup.side_effect = HTTPException(status_code=418)
    assert client.post("/registration/device/complete", json=payload).status_code == 418

    manager.complete_device_setup.side_effect = RuntimeError("kaboom")
    response = client.post("/registration/device/complete", json=payload)
    assert response.status_code == 500 and "kaboom" in response.json()["message"]


def test_device_status_paths(device_client):
    client, manager = device_client
    assert client.get("/registration/device/status/abc").json() == {
        "success": True,
        "status": {"state": "pending"},
    }
    manager.get_setup_status.return_value = None
    assert client.get("/registration/device/status/abc").status_code == 404
    manager.get_setup_status.side_effect = RuntimeError("x")
    assert client.get("/registration/device/status/abc").status_code == 500


@pytest.mark.asyncio
async def test_webauthn_complete_answers_when_user_readback_misses(complete_env):
    env = complete_env
    env.db.users.clear()
    response = await ar.complete_admin_webauthn(make_request(), _complete_body())
    assert response is not None
    assert json_body(response)["verification_token"]


@pytest.mark.asyncio
async def test_attestation_failure_never_materializes_an_admin(complete_env):
    env = complete_env
    env.verify.side_effect = RuntimeError("invalid attestation")
    response = await ar.complete_admin_webauthn(make_request(), _complete_body())
    assert response.status_code == 500
    env.factory.create_admin_user.assert_not_awaited()
    env.persist.assert_not_awaited()
    assert f"webauthn_setup:{SETUP_ID}" in env.db.store
    assert "admin_registration:in_progress" not in env.db.store
    assert not any(key.startswith("cert_verification:") for key in env.db.store)
    assert "set-cookie" not in response.headers


@pytest.mark.asyncio
async def test_cancelled_attestation_releases_only_the_registration_lock(complete_env):
    env = complete_env
    entered = asyncio.Event()

    async def verify(*args, **kwargs):
        entered.set()
        await asyncio.Future()

    env.verify.side_effect = verify
    task = asyncio.create_task(
        ar.complete_admin_webauthn(make_request(), _complete_body())
    )
    try:
        await asyncio.wait_for(entered.wait(), timeout=2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=2)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    env.factory.create_admin_user.assert_not_awaited()
    env.persist.assert_not_awaited()
    assert f"webauthn_setup:{SETUP_ID}" in env.db.store
    assert "admin_registration:in_progress" not in env.db.store
