from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_auth_helpers import install_db, make_user

from api.auth.user_authenticator import UserAuthenticator
from api.core.database_keys import DatabaseKeys
from api.core.exceptions import AuthenticationError

STRONG = "Str0ng!Passw0rd#"


@pytest.fixture
def db(monkeypatch, tmp_path):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    fake = install_db(monkeypatch)
    fake.get_user_safe = AsyncMock(side_effect=lambda u: fake.users.get(u))
    fake.users["alice"] = make_user("alice", roles=["user"]).model_dump()
    return fake


@pytest.fixture
def sm():
    mgr = MagicMock()
    mgr.is_account_locked = AsyncMock(return_value=(False, None))
    mgr.record_failed_attempt = AsyncMock()
    mgr.reset_failed_attempts = AsyncMock()
    mgr.verify_password_async = AsyncMock(return_value=True)
    mgr.hash_password_async = AsyncMock(return_value="new-hash")
    return mgr


@pytest.fixture
def ua(sm):
    auth = UserAuthenticator()
    auth._security_manager = sm
    return auth


@pytest.fixture
def audit(monkeypatch):
    mock = MagicMock()
    mock.log_security_event = AsyncMock()
    mock.log_auth_attempt = AsyncMock(side_effect=RuntimeError("audit down"))
    monkeypatch.setattr("api.infrastructure.logging.audit_logger.audit_logger", mock)
    return mock


def test_security_manager_lazy_property():
    auth = UserAuthenticator()
    from api.security.manager import security_manager

    assert auth.security_manager is security_manager


async def test_authenticate_user_success_updates_last_login(db, ua, sm):
    assert await ua.authenticate_user("", "x") is None
    user = await ua.authenticate_user("  ALICE ", "pw")
    assert user.username == "alice" and user.last_login is not None
    key = DatabaseKeys.user_key_by_uuid(user.uuid)
    assert db.store[key]["username"] == "alice"
    sm.reset_failed_attempts.assert_awaited_once_with("alice")


async def test_authenticate_user_failures(db, ua, sm):
    assert await ua.authenticate_user("ghost", "pw") is None
    sm.record_failed_attempt.assert_awaited_with("ghost", "password")

    sm.verify_password_async = AsyncMock(return_value=False)
    assert await ua.authenticate_user("alice", "pw") is None

    db.users["alice"]["is_active"] = False
    with pytest.raises(AuthenticationError):
        await ua.authenticate_user("alice", "pw")

    sm.is_account_locked = AsyncMock(return_value=(True, {}))
    with pytest.raises(AuthenticationError):
        await ua.authenticate_user("alice", "pw")

    sm.is_account_locked = AsyncMock(side_effect=RuntimeError("redis"))
    with pytest.raises(AuthenticationError):
        await ua.authenticate_user("alice", "pw")
    sm.record_failed_attempt.assert_awaited_with("alice", "system_error")


def _policy(**over):
    sec = {
        "MIN_PASSWORD_LENGTH": 8,
        "MAX_PASSWORD_LENGTH": 20,
        "PASSWORD_REQUIRE_LOWER": True,
        "PASSWORD_REQUIRE_UPPER": True,
        "PASSWORD_REQUIRE_DIGIT": True,
        "PASSWORD_REQUIRE_SPECIAL": True,
    }
    sec.update(over)
    return SimpleNamespace(security=SimpleNamespace(**sec))


async def test_verify_password_strength(ua):
    target = "api.auth.user_authenticator.get_config"
    with patch(target, return_value=_policy()):
        assert (await ua.verify_password_strength(""))["issues"] == [
            "Password cannot be empty"
        ]
        strong = await ua.verify_password_strength(STRONG)
        assert strong["valid"] is True and strong["score"] == 6

        weak = await ua.verify_password_strength("abc")
        assert weak["valid"] is False
        assert "Use at least 8 characters" in weak["recommendations"]
        assert any("uppercase letter" in i for i in weak["issues"])

        common = await ua.verify_password_strength("password")
        assert "Password is too common" in common["issues"]

        pattern = await ua.verify_password_strength("12345678")
        assert "Password contains predictable patterns" in pattern["issues"]

        too_long = await ua.verify_password_strength("Aa1!" * 6)
        assert "Password must be at most 20 characters long" in too_long["issues"]

    with patch(target, return_value=_policy(MIN_PASSWORD_LENGTH=4)):
        short_ok = await ua.verify_password_strength("Ab1!xy")
    assert short_ok["valid"] is True and short_ok["score"] == 5


async def test_check_account_lockout_status(ua, sm):
    sm.is_account_locked = AsyncMock(
        return_value=(True, {"attempts": 5, "locked_until": "t", "reason": "r"})
    )
    status = await ua.check_account_lockout_status("alice")
    assert status["is_locked"] is True and status["failed_attempts"] == 5
    sm.is_account_locked = AsyncMock(return_value=(False, None))
    assert (await ua.check_account_lockout_status("alice"))["locked_until"] is None
    sm.is_account_locked = AsyncMock(side_effect=RuntimeError())
    failsafe = await ua.check_account_lockout_status("alice")
    assert failsafe["is_locked"] is True


async def test_unlock_account(ua, sm, audit):
    assert await ua.unlock_account("alice", "boss") is True
    details = audit.log_security_event.await_args.kwargs["details"]
    assert details["admin_user"] == "boss" and details["action"] == "manual_unlock"
    sm.reset_failed_attempts = AsyncMock(side_effect=RuntimeError())
    assert await ua.unlock_account("alice", "boss") is False


async def test_change_password_rejections(db, ua, sm, audit):
    sm.is_account_locked = AsyncMock(return_value=(True, {}))
    assert (await ua.change_password("alice", "o", STRONG))["message"] == (
        "Account is temporarily locked"
    )
    sm.is_account_locked = AsyncMock(return_value=(False, None))
    assert (await ua.change_password("ghost", "o", STRONG))["message"] == (
        "User not found"
    )
    db.users["alice"]["is_active"] = False
    assert (await ua.change_password("alice", "o", STRONG))["message"] == (
        "Account is disabled"
    )
    db.users["alice"]["is_active"] = True

    sm.verify_password_async = AsyncMock(return_value=False)
    res = await ua.change_password("alice", "wrong", STRONG)
    assert res["message"] == "Current password is incorrect"
    assert audit.log_auth_attempt.await_args.kwargs["failure_reason"] == (
        "invalid_current_password"
    )

    sm.verify_password_async = AsyncMock(return_value=True)
    res = await ua.change_password("alice", "old", "old")
    assert res["message"] == "New password must be different from current password"

    sm.verify_password_async = AsyncMock(side_effect=[True, False])
    res = await ua.change_password("alice", "old", "abc")
    assert res["message"] == "New password does not meet security requirements"
    assert res["issues"] and res["recommendations"]


async def test_change_password_success(db, ua, sm, audit):
    sm.verify_password_async = AsyncMock(side_effect=[True, False])
    with patch("api.auth.user_authenticator.get_config", return_value=_policy()):
        res = await ua.change_password("alice", "old", STRONG)
    assert res["success"] is True and res["password_score"] == 6
    uuid = db.users["alice"]["uuid"]
    assert (
        db.store[DatabaseKeys.user_key_by_uuid(uuid)]["hashed_password"] == "new-hash"
    )
    event = audit.log_security_event.await_args.kwargs
    assert event["event_type"] == "password_change"
    assert event["details"]["password_score"] == "strong"


async def test_change_password_unconfirmed_write(db, ua, sm, audit):
    sm.verify_password_async = AsyncMock(side_effect=[True, False])
    db.set = AsyncMock(return_value=False)
    with patch("api.auth.user_authenticator.get_config", return_value=_policy()):
        res = await ua.change_password("alice", "old", STRONG)
    assert res["success"] is False
    assert res["message"] == "Password change could not be saved"
    audit.log_security_event.assert_not_awaited()
    audit.log_auth_attempt.assert_not_awaited()


async def test_change_password_system_error(db, ua, sm, audit):
    sm.is_account_locked = AsyncMock(side_effect=RuntimeError("down"))
    res = await ua.change_password("alice", "old", STRONG)
    assert res["success"] is False and res["message"] == "System error: down"
