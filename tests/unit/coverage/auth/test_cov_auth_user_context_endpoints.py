from __future__ import annotations

import datetime as _dt
import hashlib
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_auth_helpers import install_db, make_request, make_user
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import api.auth.user_context.endpoints as uce
from api.auth.models import (
    ActiveUserSession,
    UserContextHeartbeatRequest,
    UserContextLoginRequest,
    UserContextLogoutRequest,
    UserSessionPolicy,
)
from api.auth.schemas import CreatePolicyRequest, PasskeyVerifyRequest
from api.core.database_keys import DatabaseKeys
from api.core.exceptions import (
    HTTPAuthenticationError,
    HTTPAuthorizationError,
    HTTPConflictError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
    ValidationError,
)

MAC = "aa:bb:cc:dd:ee:01"
CLIENT = "192.168.1.50"
RL = "api.infrastructure.middleware.rate_limiting.check_auth_rate_limit"


@pytest.fixture
def db(monkeypatch):
    return install_db(monkeypatch)


@pytest.fixture
def uca(monkeypatch):
    fake = MagicMock()
    monkeypatch.setattr(uce, "user_context_authenticator", fake)
    return fake


@pytest.fixture
def audit(monkeypatch):
    mock = MagicMock()
    mock.log_auth_attempt = AsyncMock(side_effect=RuntimeError("audit down"))
    mock.log_security_event = AsyncMock()
    monkeypatch.setattr("api.infrastructure.logging.audit_logger.audit_logger", mock)
    return mock


def _session(**kw):
    data = {
        "device_mac": MAC,
        "username": "kid1",
        "zone": "trusted",
        "ip_address": CLIENT,
        "policy_id": "p1",
        "expires_at": _dt.datetime.now(_dt.UTC) + _dt.timedelta(hours=1),
    }
    data.update(kw)
    return ActiveUserSession(**data)


def _cert():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kid1")])
    now = _dt.datetime.now(_dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(31337)
        .not_valid_before(now)
        .not_valid_after(now + _dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def test_session_ip_ignores_supplied_value():
    req = make_request()
    assert uce._session_ip(req, "10.9.9.9") == CLIENT
    assert uce._session_ip(req, None) == CLIENT


async def test_user_context_login(uca):
    login = UserContextLoginRequest(
        device_mac=MAC, username="kid1", ip_address="9.9.9.9"
    )
    uca.authenticate_user_context = AsyncMock(return_value=(True, "ok", _session()))
    resp = await uce.user_context_login(make_request(), login)
    assert resp.success is True and resp.session.zone == "trusted"
    assert uca.authenticate_user_context.await_args.args[0].ip_address == CLIENT

    uca.authenticate_user_context = AsyncMock(return_value=(False, "denied", None))
    with pytest.raises(HTTPAuthenticationError):
        await uce.user_context_login(make_request(), login)
    uca.authenticate_user_context = AsyncMock(side_effect=RuntimeError())
    with pytest.raises(HTTPInternalError):
        await uce.user_context_login(make_request(), login)


async def _cert_login(cert_pem, pin="1234"):
    return await uce.user_context_login_certificate(
        make_request(method="POST"),
        cert_pem=cert_pem,
        cert_pin=pin,
        device_mac=MAC,
        ip_address=None,
    )


async def test_cert_login_gates(db, uca):
    from api.infrastructure.middleware.rate_limiting import RateLimitStatus

    with patch(RL, AsyncMock(return_value=(RateLimitStatus.LIMITED, {}))):
        with pytest.raises(HTTPRateLimitError):
            await _cert_login(_cert())
    with patch(RL, AsyncMock(return_value=(RateLimitStatus.ALLOWED, {}))):
        with pytest.raises(HTTPAuthorizationError):
            await _cert_login(_cert())
        db.store[f"captive_portal:pending:{MAC}"] = {"ip_address": "10.0.0.1"}
        with pytest.raises(HTTPAuthorizationError):
            await _cert_login(_cert())
        db.store[f"captive_portal:pending:{MAC}"] = {"ip_address": CLIENT}
        with pytest.raises(HTTPValidationError):
            await _cert_login("not a pem")
        with pytest.raises(HTTPAuthenticationError):
            await _cert_login(_cert())
        db.store["cert_pin:31337"] = {
            "locked_until": (
                _dt.datetime.now(_dt.UTC) + _dt.timedelta(minutes=5)
            ).isoformat()
        }
        with pytest.raises(HTTPRateLimitError):
            await _cert_login(_cert())
    with patch(RL, AsyncMock(side_effect=RuntimeError())):
        with pytest.raises(HTTPInternalError):
            await _cert_login(_cert())


async def test_cert_login_wrong_pin_lockout_ladder(db, uca):
    from api.infrastructure.middleware.rate_limiting import RateLimitStatus

    db.store[f"captive_portal:pending:{MAC}"] = {"ip_address": CLIENT}
    salt = "s"
    db.store["cert_pin:31337"] = {
        "pin_hash": hashlib.sha256(b"1234" + salt.encode()).hexdigest(),
        "pin_salt": salt,
        "attempts": 1,
        "locked_until": None,
    }
    pem = _cert()
    with patch(RL, AsyncMock(return_value=(RateLimitStatus.ALLOWED, {}))):
        with pytest.raises(HTTPAuthenticationError):
            await _cert_login(pem, pin="9999")
        assert db.store["cert_pin:31337"]["attempts"] == 2
        assert db.store["cert_pin:31337"]["locked_until"] is None

        db.store["cert_pin:31337"]["attempts"] = 2
        with pytest.raises(HTTPAuthenticationError):
            await _cert_login(pem, pin="9999")
        first = _dt.datetime.fromisoformat(db.store["cert_pin:31337"]["locked_until"])
        assert first - _dt.datetime.now(_dt.UTC) < _dt.timedelta(minutes=6)

        db.store["cert_pin:31337"].update(attempts=6, locked_until=None)
        with pytest.raises(HTTPAuthenticationError):
            await _cert_login(pem, pin="9999")
        second = _dt.datetime.fromisoformat(db.store["cert_pin:31337"]["locked_until"])
        assert second - _dt.datetime.now(_dt.UTC) > _dt.timedelta(minutes=25)

        db.store["cert_pin:31337"].update(attempts=9, locked_until=None)
        with pytest.raises(HTTPAuthenticationError):
            await _cert_login(pem, pin="9999")
        row = db.store["cert_pin:31337"]
        assert row.get("status") != "revoked"
        expiry = _dt.datetime.fromisoformat(row["locked_until"])
        assert expiry - _dt.datetime.now(_dt.UTC) > _dt.timedelta(hours=23)


@pytest.mark.parametrize("unconfirmed", ["copies", "write", "malformed"])
async def test_cert_login_requires_confirmed_pin_state(
    db, uca, monkeypatch, unconfirmed
):
    from api.infrastructure.middleware.rate_limiting import RateLimitStatus

    db.store[f"captive_portal:pending:{MAC}"] = {"ip_address": CLIENT}
    row = {"pin_hash": hashlib.sha256(b"1234salt").hexdigest(), "pin_salt": "salt"}
    db.store["cert_pin:31337"] = row
    if unconfirmed == "copies":
        monkeypatch.setattr(
            db,
            "read_durable_records",
            AsyncMock(return_value=(row, {**row, "attempts": 2})),
        )
    elif unconfirmed == "write":
        monkeypatch.setattr(
            db, "replace_matching_durable", AsyncMock(return_value=False)
        )
    else:
        row["locked_until"] = "not-a-date"
    uca.authenticate_with_certificate = AsyncMock()
    with patch(RL, AsyncMock(return_value=(RateLimitStatus.ALLOWED, {}))):
        with pytest.raises(HTTPAuthenticationError):
            await _cert_login(_cert())
    uca.authenticate_with_certificate.assert_not_awaited()
    assert db.store["cert_pin:31337"] is row


async def test_cert_login_success_upgrades_legacy_hash(db, uca):
    from api.infrastructure.middleware.rate_limiting import RateLimitStatus

    db.store[f"captive_portal:pending:{MAC}"] = {"ip_address": CLIENT}
    db.store["cert_pin:31337"] = {
        "pin_hash": hashlib.sha256(b"1234salt").hexdigest(),
        "pin_salt": "salt",
        "username": "kid1",
    }
    uca.authenticate_with_certificate = AsyncMock(return_value=(True, "ok", _session()))
    pem = _cert()
    with patch(RL, AsyncMock(return_value=(RateLimitStatus.ALLOWED, {}))):
        resp = await _cert_login(pem)
        assert resp.session.username == "kid1"
        row = db.store["cert_pin:31337"]
        assert row["pin_hash"].startswith("$argon2") and "pin_salt" not in row
        assert row["attempts"] == 0

        uca.authenticate_with_certificate = AsyncMock(
            return_value=(False, "no policy", None)
        )
        with pytest.raises(HTTPAuthenticationError):
            await _cert_login(pem)
        uca.authenticate_with_certificate.assert_awaited_once_with(
            cert_pem=pem, device_mac=MAC, ip_address=CLIENT
        )


async def test_passkey_challenge():
    wm = MagicMock()
    wm.generate_authentication_options = AsyncMock(return_value={"challenge": "c"})
    from starlette.responses import Response

    with patch("api.auth.webauthn.manager.webauthn_manager", wm):
        assert await uce.user_context_passkey_challenge(make_request(), Response()) == {
            "challenge": "c"
        }
        assert wm.generate_authentication_options.await_args.kwargs["username"] is None
        wm.generate_authentication_options = AsyncMock(side_effect=RuntimeError())
        with pytest.raises(HTTPInternalError):
            await uce.user_context_passkey_challenge(make_request(), Response())


async def test_passkey_verify(db, uca, audit):
    req = PasskeyVerifyRequest(device_mac=MAC, credential={"id": "c"})
    wm = MagicMock()
    with (
        patch("api.auth.webauthn.manager.webauthn_manager", wm),
        patch("api.auth.schemas.WebAuthnAuthenticationResponse", MagicMock()),
    ):
        with pytest.raises(HTTPAuthorizationError):
            await uce.user_context_passkey_verify(make_request(), req)
        db.store[f"captive_portal:pending:{MAC}"] = {"ip_address": "10.1.1.1"}
        with pytest.raises(HTTPAuthorizationError):
            await uce.user_context_passkey_verify(make_request(), req)
        db.store[f"captive_portal:pending:{MAC}"] = {"ip_address": CLIENT}

        wm.verify_authentication = AsyncMock(side_effect=RuntimeError("bad sig"))
        with pytest.raises(HTTPAuthenticationError):
            await uce.user_context_passkey_verify(make_request(), req)

        wm.verify_authentication = AsyncMock(return_value=("cred", make_user("kid1")))
        uca.authenticate_with_passkey = AsyncMock(return_value=(False, "nope", None))
        with pytest.raises(HTTPAuthenticationError):
            await uce.user_context_passkey_verify(make_request(), req)

        uca.authenticate_with_passkey = AsyncMock(return_value=(True, "ok", _session()))
        resp = await uce.user_context_passkey_verify(make_request(), req)
        assert resp.success is True
        assert uca.authenticate_with_passkey.await_args.kwargs["username"] == "kid1"

        uca.authenticate_with_passkey = AsyncMock(side_effect=KeyError())
        with pytest.raises(HTTPInternalError):
            await uce.user_context_passkey_verify(make_request(), req)
    methods = {
        c.kwargs["failure_reason"] for c in audit.log_auth_attempt.await_args_list[:2]
    }
    assert methods == {"passkey_verification_failed", "session_creation_failed"}


async def test_heartbeat_and_logout(uca):
    hb = UserContextHeartbeatRequest(device_mac=MAC, session_id="s")
    uca.process_heartbeat = AsyncMock(return_value=(True, "ok"))
    assert (await uce.user_context_heartbeat(hb)).message == "ok"
    uca.process_heartbeat = AsyncMock(return_value=(False, "expired"))
    with pytest.raises(HTTPAuthenticationError):
        await uce.user_context_heartbeat(hb)
    uca.process_heartbeat = AsyncMock(side_effect=RuntimeError())
    with pytest.raises(HTTPInternalError):
        await uce.user_context_heartbeat(hb)

    lo = UserContextLogoutRequest(device_mac=MAC)
    uca.logout_user_context = AsyncMock(return_value=(True, "1 session(s) terminated"))
    resp = await uce.user_context_logout(lo)
    assert resp.success is True and resp.message.startswith("1 session")
    uca.logout_user_context = AsyncMock(side_effect=RuntimeError())
    with pytest.raises(HTTPInternalError):
        await uce.user_context_logout(lo)


async def test_session_status(uca, monkeypatch):
    own = MagicMock()
    own.validate_device_access = AsyncMock(return_value=True)
    monkeypatch.setattr(uce, "device_ownership_manager", own)
    uca.check_session_status = AsyncMock(return_value={"session_id": "s"})
    user = make_user("boss")
    assert await uce.get_session_status(MAC, user) == {"session_id": "s"}
    own.validate_device_access.assert_awaited_once_with(
        mac_address=MAC, current_user=user, operation="view"
    )
    uca.check_session_status = AsyncMock(return_value=None)
    with pytest.raises(HTTPNotFoundError):
        await uce.get_session_status(MAC, user)
    own.validate_device_access = AsyncMock(side_effect=RuntimeError())
    with pytest.raises(HTTPInternalError):
        await uce.get_session_status(MAC, user)


def _create(**kw):
    data = {
        "username": "kid1",
        "device_name": "phone",
        "session_mode": "per_user",
        "allowed_zones": ["trusted"],
    }
    data.update(kw)
    return CreatePolicyRequest(**data)


async def test_create_policy(db, audit):
    admin = make_user("boss")
    out = await uce.create_session_policy(_create(), admin)
    key = DatabaseKeys.user_session_policy_key("kid1", None)
    assert db.store[key]["policy_id"] == out["policy_id"]
    assert out["policy_id"] in db.sets["user_policies:kid1"]
    assert audit.log_security_event.await_args.kwargs["event_type"] == (
        "session_policy_created"
    )
    with pytest.raises(HTTPConflictError):
        await uce.create_session_policy(_create(), admin)


async def test_create_policy_validation_errors(db, audit):
    from api.auth.models import CalendarRestrictions, TimeRange, WeeklySchedule

    admin = make_user("boss")
    sched = WeeklySchedule(monday=[TimeRange(start="08:00", end="09:00")])
    with patch(
        "api.scheduling.schedule_validator.ScheduleValidator.validate_schedule",
        return_value=(False, "overlap"),
    ):
        with pytest.raises(HTTPValidationError):
            await uce.create_session_policy(_create(schedule=sched), admin)
    with patch(
        "api.scheduling.calendar_manager.CalendarManager.validate_restrictions",
        return_value=(False, "bad"),
    ):
        with pytest.raises(HTTPValidationError):
            await uce.create_session_policy(
                _create(calendar_restrictions=CalendarRestrictions()), admin
            )
    db.set = AsyncMock(side_effect=RuntimeError())
    with pytest.raises(HTTPInternalError):
        await uce.create_session_policy(_create(device_mac=MAC), admin)


def _store_policy(db, **kw):
    data = {
        "username": "kid1",
        "device_name": "phone",
        "session_mode": "per_user",
        "created_by": "boss",
        "allowed_zones": ["trusted"],
    }
    data.update(kw)
    policy = UserSessionPolicy(**data)
    db.store[
        DatabaseKeys.user_session_policy_key(policy.username, policy.device_mac)
    ] = policy.model_dump()
    db.sets.setdefault(f"user_policies:{policy.username}", set()).add(policy.policy_id)
    return policy


async def test_list_and_get_policy(db):
    admin = make_user("boss")
    p1 = _store_policy(db, policy_id="p1")
    _store_policy(db, policy_id="p2", username="kid2")
    _store_policy(db, policy_id="p3", device_mac=MAC)
    db.sets["user_policies:kid1"].discard("p3")
    assert [
        p["policy_id"]
        for p in (await uce.list_session_policies("kid1", admin))["policies"]
    ] == ["p1"]
    all_ids = {
        p["policy_id"]
        for p in (await uce.list_session_policies(None, admin))["policies"]
    }
    assert all_ids == {"p1", "p2", "p3"}
    assert (await uce.get_session_policy("p1", admin))["username"] == p1.username
    with pytest.raises(HTTPNotFoundError):
        await uce.get_session_policy("zzz", admin)
    db.scan = AsyncMock(side_effect=RuntimeError())
    with pytest.raises(HTTPInternalError):
        await uce.list_session_policies(None, admin)
    with pytest.raises(HTTPInternalError):
        await uce.get_session_policy("p1", admin)


async def test_update_policy(db, audit):
    admin = make_user("boss")
    _store_policy(db, policy_id="p1")
    _store_policy(db, policy_id="p9", device_mac="aa:bb:cc:dd:ee:09")
    with pytest.raises(HTTPNotFoundError):
        await uce.update_session_policy("nope", _create(), admin)

    out = await uce.update_session_policy(
        "p1", _create(device_mac=MAC, timeout_minutes=30), admin
    )
    assert out["policy"]["timeout_minutes"] == 30
    assert DatabaseKeys.user_session_policy_key("kid1", None) not in db.store
    assert (
        db.store[DatabaseKeys.user_session_policy_key("kid1", MAC)]["policy_id"] == "p1"
    )

    with pytest.raises(HTTPConflictError):
        await uce.update_session_policy(
            "p1", _create(device_mac="aa:bb:cc:dd:ee:09"), admin
        )
    from api.auth.models import TimeRange, WeeklySchedule

    sched = WeeklySchedule(monday=[TimeRange(start="08:00", end="09:00")])
    with patch(
        "api.scheduling.schedule_validator.ScheduleValidator.validate_schedule",
        return_value=(False, "x"),
    ):
        with pytest.raises(ValidationError):
            await uce.update_session_policy(
                "p1", _create(device_mac=MAC, schedule=sched), admin
            )
    db.set = AsyncMock(side_effect=RuntimeError())
    with pytest.raises(HTTPInternalError):
        await uce.update_session_policy("p1", _create(device_mac=MAC), admin)


async def test_delete_policy(db, audit):
    admin = make_user("boss")
    _store_policy(db, policy_id="p1")
    out = await uce.delete_session_policy("p1", admin)
    assert out == {"success": True, "message": "Policy deleted"}
    assert "p1" not in db.sets["user_policies:kid1"]
    with pytest.raises(HTTPNotFoundError):
        await uce.delete_session_policy("p1", admin)
    db.scan = AsyncMock(side_effect=RuntimeError())
    with pytest.raises(HTTPInternalError):
        await uce.delete_session_policy("p1", admin)


async def test_templates_and_holidays():
    out = await uce.get_schedule_templates()
    assert set(out["templates"]) == {"business_hours", "weekends", "24_7"}
    assert out["templates"]["business_hours"]["monday"][0]["start"] == "08:00"
    hol = await uce.get_holidays("PL", 2026)
    assert hol["year"] == 2026 and any(
        h["date"] == "2026-01-01" for h in hol["holidays"]
    )
    with patch(
        "api.scheduling.calendar_manager.CalendarManager.get_holidays",
        return_value=None,
    ):
        with pytest.raises(HTTPValidationError):
            await uce.get_holidays("XX")
    cur = await uce.get_holidays()
    assert cur["year"] == _dt.datetime.now(_dt.UTC).year
