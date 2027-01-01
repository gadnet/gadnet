from __future__ import annotations

import datetime as _dt
import hashlib
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_auth_helpers import install_db

from api.auth.services.pin_validator import PINValidator
from api.auth.services.session_validator import SessionTokenValidator
from api.auth.services.two_fa_manager import (
    TwoFAManager,
    TwoFAMethod,
    TwoFANotConfiguredError,
)
from api.auth.services.user_factory import AdminUserFactory
from api.core.database_keys import DatabaseKeys

UUID = "12345678-1234-1234-1234-123456789abc"


@pytest.fixture
def db(monkeypatch, tmp_path):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    fake = install_db(monkeypatch)
    fake.get_user_safe = AsyncMock(side_effect=lambda u: fake.users.get(u))
    return fake


@pytest.fixture
def audit(monkeypatch):
    mock = MagicMock()
    mock.log_security_event = AsyncMock(side_effect=RuntimeError("audit down"))
    monkeypatch.setattr("api.infrastructure.logging.audit_logger.audit_logger", mock)
    return mock


async def test_user_factory_creates_new_admin(db, audit):
    from api.auth.constants import CERTIFICATE_ONLY_PASSWORD, WEBAUTHN_ONLY_PASSWORD

    db.create_user_atomic = AsyncMock(return_value=(True, None))
    with patch(
        "api.infrastructure.system.lbu_debounce.schedule_lbu_commit_debounced",
        side_effect=RuntimeError("no lbu"),
    ) as lbu:
        res = await AdminUserFactory().create_admin_user(
            "boss", "webauthn", client_ip="1.2.3.4", user_uuid=UUID
        )
    assert res.success and res.is_new_user
    assert res.user_data["hashed_password"] == WEBAUTHN_ONLY_PASSWORD
    assert res.user_data["created_ip"] == "1.2.3.4" and res.user_data["uuid"] == UUID
    lbu.assert_called_once_with("admin user created")
    assert audit.log_security_event.await_args.kwargs["event_type"] == (
        "admin_user_created"
    )

    res = await AdminUserFactory().create_admin_user(
        "boss2", "certificate", certificate_serial=42, email="a@b.c"
    )
    assert res.user_data["hashed_password"] == CERTIFICATE_ONLY_PASSWORD
    assert res.user_data["certificate_serial"] == "42"
    kwargs = db.create_user_atomic.await_args.kwargs
    assert kwargs["email"] == "a@b.c"


async def test_user_factory_conflicts(db):
    factory = AdminUserFactory()
    db.create_user_atomic = AsyncMock(return_value=(False, "Email already exists"))
    res = await factory.create_admin_user("boss", "webauthn")
    assert res.error_message == "Email already in use"
    db.create_user_atomic = AsyncMock(return_value=(False, None))
    res = await factory.create_admin_user("boss", "webauthn")
    assert res.error_message == "User creation failed - please try again"

    db.users["member"] = {"username": "member", "roles": ["user"]}
    res = await factory.create_admin_user("member", "webauthn")
    assert res.success is False and "Security error" in res.error_message

    db.users["boss"] = {"username": "boss", "roles": ["admin"], "uuid": UUID}
    res = await factory.create_admin_user("boss", "certificate", certificate_serial="S")
    assert res.success and res.is_new_user is False
    assert db.store[DatabaseKeys.user_key_by_uuid(UUID)]["certificate_serial"] == "S"

    db.users["legacy"] = {"username": "legacy", "roles": ["admin"]}
    await factory.create_admin_user("legacy", "certificate", certificate_serial="T")
    assert db.store["users:legacy"]["certificate_serial"] == "T"

    db.create_user_atomic = AsyncMock(side_effect=RuntimeError("redis"))
    res = await factory.create_admin_user("boss", "webauthn")
    assert res.success is False and res.error_message == "redis"
    assert (await factory.get_user("boss"))["uuid"] == UUID


async def test_two_fa_status_lookups(db):
    mgr = TwoFAManager()
    assert (await mgr.get_2fa_status("S1")).is_configured is False
    db.store[f"cert_2fa_config:device:{UUID}"] = {"method": "passkey", "username": "b"}
    status = await mgr.get_2fa_status(UUID)
    assert status.method == TwoFAMethod.PASSKEY and status.username == "b"
    assert (await mgr.get_2fa_status(UUID, "uuid")).is_configured
    db.store["cert_2fa_config:S1"] = {"username": "c"}
    assert (await mgr.get_2fa_status("S1", "cert")).method == TwoFAMethod.PIN

    db.store["cert_pin:device:dev"] = {"username": "d"}
    assert (await mgr.get_2fa_status("dev", "uuid")).username == "d"
    db.store["cert_pin:S2"] = {"username": "e"}
    assert (await mgr.get_2fa_status("S2", "cert")).username == "e"
    other_uuid = "abcdefab-1234-1234-1234-123456789abc"
    db.store[f"cert_pin:device:{other_uuid}"] = {"username": "f"}
    assert (await mgr.get_2fa_status(other_uuid)).username == "f"
    assert (await mgr.get_2fa_status("S2")).username == "e"


async def test_two_fa_verify_required_and_mark(db, audit):
    mgr = TwoFAManager()
    with pytest.raises(TwoFANotConfiguredError):
        await mgr.verify_2fa_required("S9")
    db.store["cert_pin:S9"] = {"username": "x"}
    assert await mgr.verify_2fa_required("S9") is True

    binding = MagicMock()
    binding.mark_2fa_verified = AsyncMock(return_value=True)
    with patch("api.certificates.network.cert_ip_binding_manager", binding):
        assert await mgr.mark_2fa_verified("S9", "pin", "1.2.3.4", "cert") is True
        binding.mark_2fa_verified.assert_awaited_once_with("S9", "pin", "cert")
        binding.mark_2fa_verified = AsyncMock(side_effect=RuntimeError())
        assert await mgr.mark_2fa_verified("S9", "pin") is False
    assert audit.log_security_event.await_count == 2


async def test_session_validator(db):
    pin_mgr = MagicMock()
    sessions: dict = {}
    pin_mgr.get_validation_session = AsyncMock(
        side_effect=lambda sid: sessions.get(sid)
    )
    v = SessionTokenValidator()
    with patch("api.infrastructure.setup.setup_pin_manager", pin_mgr):
        res = await v.validate_session_token("s1", "tok", "1.1.1.1")
        assert res.error_message == "Session expired or invalid"

        sessions["s1"] = {"session_token": "good"}
        assert (await v.validate_session_token("s1", "bad", "ip")).error_message == (
            "Invalid session token"
        )

        old = (_dt.datetime.now(_dt.UTC) - _dt.timedelta(minutes=30)).isoformat()
        sessions["s1"] = {"session_token": "good", "validated_at": old}
        assert (await v.validate_session_token("s1", "good", "ip")).error_message == (
            "Session expired"
        )

        sessions["s1"] = {
            "session_token": "good",
            "validated_at": "garbage",
            "validated_ip": hashlib.sha256(b"9.9.9.9").hexdigest(),
            "source": "file",
        }
        db.store["setup_challenge:s1"] = {"admin_username": "boss"}
        res = await v.validate_for_webauthn("s1", "good", "1.1.1.1")
        assert res.is_valid and res.username == "boss"
        assert res.setup_data == {"admin_username": "boss"}

        sessions["s1"] = {
            "session_token": "good",
            "username": "chief",
            "validated_ip": "1.1.1.1",
        }
        res = await v.validate_session_token("s1", "good", "2.2.2.2", verify_ip=True)
        assert res.is_valid and res.username == "chief"
        res = await v.validate_for_certificate("s1", "good", "1.1.1.1")
        assert res.username == "chief"


def _legacy(pin="1234", salt="salt", **extra):
    row = {
        "username": "boss",
        "pin_hash": hashlib.sha256((pin + salt).encode()).hexdigest(),
        "pin_salt": salt,
    }
    row.update(extra)
    return row


@pytest.fixture
def alerts():
    with patch(
        "api.auth.services.admin_alerts.announce_admin_auth_failure", AsyncMock()
    ) as mock:
        yield mock


async def test_pin_validator_lookup_and_state_errors(db, audit, alerts):
    pv = PINValidator()
    with patch("asyncio.sleep", AsyncMock()):
        res = await pv.validate_certificate_pin("S1", "1234", "ip")
    assert res.error_message == "Certificate not found or PIN not configured"

    db.store["cert_pin:S1"] = _legacy(status="revoked")
    res = await pv.validate_certificate_pin("S1", "1234", "ip", identifier_type="cert")
    assert res.is_revoked is True

    future = (_dt.datetime.now(_dt.UTC) + _dt.timedelta(minutes=5)).isoformat()
    db.store[f"cert_pin:device:{UUID}"] = _legacy(locked_until=future, attempts=3)
    res = await pv.validate_certificate_pin(UUID, "1234", "ip", identifier_type="uuid")
    assert res.is_locked and res.attempts == 3 and res.remaining_seconds > 0

    db.store["cert_pin:S2"] = {"username": "boss", "pin_hash": "abc"}
    res = await pv.validate_certificate_pin("S2", "1234", "ip")
    assert res.error_message == "PIN configuration error"


async def test_pin_validator_success_upgrades_and_accepts_argon(db, audit, alerts):
    pv = PINValidator()
    past = (_dt.datetime.now(_dt.UTC) - _dt.timedelta(minutes=5)).isoformat()
    db.store["cert_pin:S1"] = _legacy(locked_until=past, attempts=2)
    res = await pv.validate_certificate_pin("S1", "1234", "10.0.0.1")
    assert res.is_valid and res.username == "boss"
    row = db.store["cert_pin:S1"]
    assert row["pin_hash"].startswith("$argon2") and "pin_salt" not in row
    assert row["attempts"] == 0 and row["last_verified_ip"] == "10.0.0.1"
    assert (await pv.validate_certificate_pin("S1", "1234", "ip")).is_valid

    status = await pv.get_pin_status("S1")
    assert status == {
        "configured": True,
        "username": "boss",
        "created_at": None,
        "attempts": 0,
        "is_locked": False,
        "is_revoked": False,
    }
    assert await pv.get_pin_status("none", "cert") is None
    db.store[f"cert_pin:device:{UUID}"] = {"username": "u", "locked_until": "x"}
    assert (await pv.get_pin_status(UUID, "uuid"))["is_locked"] is True
    assert (await pv.get_pin_status(UUID))["username"] == "u"


async def test_pin_validator_lockout_ladder(db, audit, alerts):
    pv = PINValidator()
    expectations = [
        (1, None, "not locked yet"),
        (3, _dt.timedelta(minutes=5), "locked for a while"),
        (7, _dt.timedelta(minutes=30), "locked for a while"),
        (10, _dt.timedelta(days=365), "was revoked"),
    ]
    for attempts, lock, outcome in expectations:
        db.store["cert_pin:S1"] = _legacy(attempts=attempts - 1)
        res = await pv.validate_certificate_pin("S1", "9999", "ip")
        assert res.is_valid is False and res.attempts == attempts
        row = db.store["cert_pin:S1"]
        if lock is None:
            assert "locked_until" not in row
        else:
            until = _dt.datetime.fromisoformat(row["locked_until"])
            assert until - _dt.datetime.now(_dt.UTC) > lock - _dt.timedelta(minutes=1)
        assert outcome in alerts.await_args.kwargs["reason"]
    assert db.store["cert_pin:S1"]["status"] == "revoked"

    db.store["cert_pin:S1"] = _legacy(attempts=9)
    res = await pv.validate_certificate_pin("S1", "9999", "ip", caller_bound=False)
    assert res.is_revoked is False
    assert db.store["cert_pin:S1"].get("status") is None
    assert "unbound address" in alerts.await_args.kwargs["reason"]


async def test_member_certificate_pin(db, audit, alerts):
    pv = PINValidator()
    with patch("asyncio.sleep", AsyncMock()):
        assert (
            await pv.validate_member_certificate_pin("", "1234", "ip")
        ).is_valid is False
    db.store["member_cert_pin:M1"] = _legacy(attempts=9)
    res = await pv.validate_member_certificate_pin("M1", "0000", "ip")
    assert res.is_valid is False and res.is_revoked is False
    assert db.store["member_cert_pin:M1"]["attempts"] == 10
    alerts.assert_not_awaited()
    events = [c.kwargs["event_type"] for c in audit.log_security_event.await_args_list]
    assert events == [
        "member_certificate_pin_bruteforce",
        "member_certificate_pin_failed",
    ]
    db.store["member_cert_pin:M1"] = _legacy()
    assert (await pv.validate_member_certificate_pin("M1", "1234", "ip")).is_valid
    assert audit.log_security_event.await_args.kwargs["event_type"] == (
        "member_certificate_pin_success"
    )
