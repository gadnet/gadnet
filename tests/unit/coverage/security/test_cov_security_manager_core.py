from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_security_helpers import FakeDb

from api.core import database as database_module
from api.infrastructure.middleware.rate_limiting import RateLimitStatus
from api.security import manager as manager_module
from api.security.manager import SecurityManager


@pytest.fixture
def fake_db(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(database_module, "_db_instance", db)
    return db


@pytest.fixture
def sm(monkeypatch, tmp_path):
    instance = SecurityManager()
    monkeypatch.setattr(
        manager_module, "_data_subpath", lambda sub: str(tmp_path / sub)
    )
    return instance


@pytest.fixture
def audit(monkeypatch):
    from api.infrastructure.logging import audit_logger as audit_module

    mock = AsyncMock(return_value=None)
    monkeypatch.setattr(audit_module.audit_logger, "log_security_event", mock)
    return mock


def test_token_delegation_passes_arguments_through(sm):
    tm = MagicMock()
    tm.create_token.return_value = "tok"
    tm.verify_token.return_value = {"sub": "a"}
    tm.refresh_token.return_value = {"access_token": "n"}
    sm.token_manager = tm

    assert sm.create_jwt_token({"sub": "a"}, timedelta(minutes=1)) == "tok"
    tm.create_token.assert_called_once_with({"sub": "a"}, timedelta(minutes=1))
    assert sm.verify_jwt_token("t", "fp") == {"sub": "a"}
    tm.verify_token.assert_called_once_with("t", "fp")
    assert sm.refresh_jwt_token("r") == {"access_token": "n"}
    tm.refresh_token.assert_called_once_with("r")


async def test_async_token_delegation(sm):
    tm = MagicMock()
    tm.validate_token = AsyncMock(return_value={"sub": "b"})
    tm.create_tokens = AsyncMock(return_value={"access_token": "x"})
    sm.token_manager = tm
    assert await sm.validate_jwt_token("t", "refresh") == {"sub": "b"}
    tm.validate_token.assert_awaited_once_with("t", "refresh")
    assert await sm.create_tokens("user", None, {"k": 1}) == {"access_token": "x"}
    tm.create_tokens.assert_awaited_once_with("user", None, extra_claims={"k": 1})


async def test_authenticate_user_delegates(sm):
    ua = MagicMock()
    ua.authenticate_user = AsyncMock(return_value="userobj")
    sm.user_authenticator = ua
    assert await sm.authenticate_user("alice", "pw") == "userobj"
    ua.authenticate_user.assert_awaited_once_with("alice", "pw")


def test_lazy_properties_resolve_real_singletons(sm):
    from api.auth.webauthn import webauthn_manager
    from api.certificates import certificate_manager

    assert sm.certificate_manager is certificate_manager
    assert sm.webauthn_manager is webauthn_manager


async def test_password_hash_round_trip_sync_and_async(sm):
    hashed = sm.hash_password("Correct-Horse-9")
    assert sm.verify_password("Correct-Horse-9", hashed) is True
    assert sm.verify_password("wrong", hashed) is False
    hashed_async = await sm.hash_password_async("Another-Pass-7")
    assert await sm.verify_password_async("Another-Pass-7", hashed_async) is True
    assert await sm.verify_password_async("nope", hashed_async) is False


async def test_verify_certificate_enhanced_invalid(sm, monkeypatch):
    monkeypatch.setattr(sm, "verify_certificate", AsyncMock(return_value=False))
    result = await sm.verify_certificate_enhanced("pem", "alice")
    assert result.valid is False
    assert result.failure_reason == "invalid_certificate"


async def test_verify_certificate_enhanced_device_binding_failed(sm, monkeypatch):
    monkeypatch.setattr(sm, "verify_certificate", AsyncMock(return_value=True))
    binding = AsyncMock(return_value=False)
    monkeypatch.setattr(sm, "validate_device_binding", binding)
    result = await sm.verify_certificate_enhanced("pem", "alice", "10.0.0.2", "fp")
    assert result.failure_reason == "device_binding_failed"
    binding.assert_awaited_once_with("alice", "fp", "10.0.0.2")


async def test_verify_certificate_enhanced_valid_reports_serial(sm, monkeypatch):
    monkeypatch.setattr(sm, "verify_certificate", AsyncMock(return_value=True))
    monkeypatch.setattr(sm, "validate_device_binding", AsyncMock(return_value=True))
    cm = SimpleNamespace(
        get_certificate_info_from_pem=lambda pem: {"serial_number": "ABC"}
    )
    sm._certificate_manager = cm
    result = await sm.verify_certificate_enhanced("pem", "alice", None, "fp")
    assert result.valid is True
    assert result.certificate_serial == "ABC"

    sm._certificate_manager = SimpleNamespace(
        get_certificate_info_from_pem=lambda p: None
    )
    result = await sm.verify_certificate_enhanced("pem", "alice")
    assert result.certificate_serial == "unknown"


async def test_generate_webauthn_challenge_paths(sm):
    wm = MagicMock()
    wm.generate_registration_options = AsyncMock(return_value={"challenge": "reg"})
    wm.generate_authentication_options = AsyncMock(return_value={"challenge": "auth"})
    sm._webauthn_manager = wm

    assert await sm.generate_webauthn_challenge("alice", "registration") == "reg"
    user = wm.generate_registration_options.await_args.args[0]
    assert user.username == "alice"
    assert await sm.generate_webauthn_challenge("alice") == "auth"
    wm.generate_authentication_options.assert_awaited_once_with("alice")


async def test_generate_webauthn_challenge_falls_back_on_error(sm):
    wm = MagicMock()
    wm.generate_authentication_options = AsyncMock(side_effect=RuntimeError("x"))
    sm._webauthn_manager = wm
    challenge = await sm.generate_webauthn_challenge("alice")
    assert len(challenge) == 43
    assert "=" not in challenge


async def test_verify_webauthn_response_success_and_failure(sm):
    payload = {"id": "cred", "rawId": "cred", "response": {"a": 1}}
    wm = MagicMock()
    wm.verify_authentication = AsyncMock(
        return_value=(True, SimpleNamespace(username="alice"))
    )
    sm._webauthn_manager = wm
    ok, data = await sm.verify_webauthn_response("alice", payload, "step_up")
    assert ok is True
    assert data["user_id"] == "alice"
    assert data["challenge_type"] == "step_up"

    wm.verify_authentication = AsyncMock(return_value=(False, None))
    assert await sm.verify_webauthn_response("alice", payload) == (False, None)


async def test_verify_webauthn_response_invalid_payload(sm):
    assert await sm.verify_webauthn_response("alice", {"bogus": 1}) == (False, None)


async def test_nonce_mark_and_check(sm, fake_db):
    assert await sm._is_nonce_used("n1") is False
    await sm._mark_nonce_used("n1", expire_seconds=42)
    assert await sm._is_nonce_used("n1") is True
    assert fake_db.expires["nonce_used:n1"] == 42


async def test_nonce_check_fails_safe_on_db_error(sm, monkeypatch):
    db = FakeDb(fail={"get", "set"})
    monkeypatch.setattr(database_module, "_db_instance", db)
    assert await sm._is_nonce_used("n2") is True
    await sm._mark_nonce_used("n2")
    assert "nonce_used:n2" not in db.store


def _limiter(status, details):
    return SimpleNamespace(check_rate_limit=AsyncMock(return_value=(status, details)))


async def test_check_rate_limit_allowed_and_limited(sm):
    sm.rate_limiter = _limiter(
        RateLimitStatus.ALLOWED,
        {"current_count": 3, "limit": 30, "remaining": 27, "reset_at": time.time()},
    )
    limited, info = await sm.check_rate_limit("ip:1")
    assert limited is False
    assert info["current_count"] == 3
    assert info["remaining"] == 27
    assert info["emergency_access_available"] is False
    sm.rate_limiter.check_rate_limit.assert_awaited_once_with(
        identifier="ip:1", max_requests=30, window_seconds=60
    )

    sm.rate_limiter = _limiter(RateLimitStatus.BLOCKED, {"blocked": True})
    limited, info = await sm.check_rate_limit("ip:1")
    assert limited is True
    assert info["blocked"] is True


async def test_check_rate_limit_admin_heavy_use_reports_emergency(sm, monkeypatch):
    status_mock = AsyncMock(return_value={"remaining_uses": 2})
    monkeypatch.setattr(
        manager_module.emergency_access, "get_emergency_access_status", status_mock
    )
    monkeypatch.setattr(
        sm, "_check_emergency_session_from_context", AsyncMock(return_value=None)
    )
    sm.rate_limiter = _limiter(
        RateLimitStatus.LIMITED, {"current_count": 29, "limit": 30}
    )
    limited, info = await sm.check_rate_limit("ip:9", 30, admin_id="root")
    assert limited is True
    assert info["emergency_access_available"] is True
    status_mock.assert_awaited_once_with("root")


async def test_check_rate_limit_emergency_session_triples_limit(sm, monkeypatch, audit):
    session = SimpleNamespace(session_id="emergency_root")
    monkeypatch.setattr(
        sm, "_check_emergency_session_from_context", AsyncMock(return_value=session)
    )
    monkeypatch.setattr(
        manager_module.emergency_access,
        "get_emergency_access_status",
        AsyncMock(return_value={"remaining_uses": 0}),
    )
    sm.rate_limiter = _limiter(
        RateLimitStatus.LIMITED, {"current_count": 100, "limit": 90}
    )
    limited, info = await sm.check_rate_limit("ip:9", 30, admin_id="root")
    assert limited is True
    sm.rate_limiter.check_rate_limit.assert_awaited_once_with(
        identifier="ip:9", max_requests=90, window_seconds=60
    )
    assert audit.await_args.kwargs["event_type"] == "emergency_rate_limit_used"
    assert info["emergency_access_available"] is False


async def test_check_rate_limit_admin_not_limited_uses_redis_result(sm, monkeypatch):
    monkeypatch.setattr(
        sm, "_check_emergency_session_from_context", AsyncMock(return_value=None)
    )
    sm.rate_limiter = _limiter(
        RateLimitStatus.ALLOWED, {"current_count": 1, "limit": 30, "remaining": 29}
    )
    limited, info = await sm.check_rate_limit("ip:2", 30, admin_id="root")
    assert limited is False
    assert "fallback_mode" not in info
    assert info["remaining"] == 29


async def test_check_rate_limit_falls_back_to_memory_and_backup(sm, tmp_path):
    sm.rate_limiter = SimpleNamespace(
        check_rate_limit=AsyncMock(side_effect=RuntimeError("redis down"))
    )
    first = await sm.check_rate_limit("ip:3", 1)
    assert first[0] is False
    assert first[1]["fallback_mode"] is True
    assert first[1]["remaining"] == 0
    second = await sm.check_rate_limit("ip:3", 1)
    assert second[0] is True
    backup = tmp_path / "security_backup" / "security_state.json"
    state = json.loads(backup.read_text())
    assert "ip:3" in state["rate_limits"]


async def test_fallback_limiter_limits_after_n_requests(sm):
    sm.rate_limiter = SimpleNamespace(
        check_rate_limit=AsyncMock(side_effect=RuntimeError("redis down"))
    )
    results = [await sm.check_rate_limit("ip:7", 2) for _ in range(3)]
    assert [r[0] for r in results] == [False, False, True]


async def test_load_security_state_restores_recent_entries(sm, tmp_path):
    backup_dir = tmp_path / "security_backup"
    backup_dir.mkdir()
    now = datetime.now(UTC)
    (backup_dir / "security_state.json").write_text(
        json.dumps(
            {
                "rate_limits": {
                    "fresh": [now.isoformat()],
                    "stale": [(now - timedelta(hours=3)).isoformat()],
                    "broken": ["not-a-date"],
                },
                "failed_attempts": {"x": 4},
                "blocked_ips": ["203.0.113.5"],
            }
        )
    )
    await sm._load_security_state_from_backup()
    assert list(sm._rate_limits) == ["fresh"]
    assert sm._failed_attempts == {"x": 4}
    assert "203.0.113.5" in sm._blocked_ips


async def test_load_security_state_ignores_corrupt_file(sm, tmp_path):
    backup_dir = tmp_path / "security_backup"
    backup_dir.mkdir()
    (backup_dir / "security_state.json").write_text("{not json")
    await sm._load_security_state_from_backup()
    assert sm._rate_limits == {}


async def test_fallback_continues_when_backup_save_fails(sm, monkeypatch):
    monkeypatch.setattr(
        sm, "_save_security_state_to_backup", AsyncMock(side_effect=OSError("ro"))
    )
    limited, info = await sm._fallback_rate_limit_check("ip:4", 5)
    assert limited is False
    assert info["current_count"] == 0


async def test_save_security_state_reraises_write_errors(sm, monkeypatch):
    import aiofiles

    def boom(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(aiofiles, "open", boom)
    with pytest.raises(OSError):
        await sm._save_security_state_to_backup()


async def test_enhanced_rate_limit_dev_bypass(sm, monkeypatch):
    monkeypatch.setattr(manager_module, "IS_DEVELOPMENT", True)
    limited, info = await sm.check_enhanced_rate_limit("ip", limit_type="auth")
    assert limited is False
    assert info["dev_mode_bypass"] is True
    assert info["limit_type"] == "auth"


async def test_enhanced_rate_limit_composite_identifier(sm, monkeypatch):
    monkeypatch.setattr(manager_module, "IS_DEVELOPMENT", False)
    check = AsyncMock(return_value=(True, {"remaining": 0}))
    monkeypatch.setattr(sm, "check_rate_limit", check)
    limited, info = await sm.check_enhanced_rate_limit(
        "ip:5", device_fingerprint="fp", user_id="u", limit_type="auth"
    )
    assert limited is True
    check.assert_awaited_once_with("ip:5:device:fp:user:u:type:auth", 10)
    assert info["blocked_layers"] == 1
    assert info["violations"][0]["identifier"] == "ip:5:device:fp:user:u:type:auth"

    check.return_value = (False, {"remaining": 5})
    limited, info = await sm.check_enhanced_rate_limit(
        "ip:5", limit_type="unknown", limit_per_minute=7
    )
    assert check.await_args.args == ("ip:5:type:unknown", 7)
    assert info["violations"] == []


async def test_enhanced_rate_limit_fails_closed(sm, monkeypatch):
    monkeypatch.setattr(manager_module, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(
        sm, "check_rate_limit", AsyncMock(side_effect=RuntimeError("boom"))
    )
    limited, info = await sm.check_enhanced_rate_limit("ip:6")
    assert limited is True
    assert info["security_block"] is True
    assert info["error"] == "rate_limiting_system_error"


@pytest.fixture
def max_attempts(monkeypatch):
    cfg = SimpleNamespace(
        security=SimpleNamespace(MAX_FAILED_ATTEMPTS=3, LOCKOUT_DURATION_MINUTES=15)
    )
    monkeypatch.setattr(manager_module, "get_config", lambda: cfg)
    import api.core.config as config_module

    monkeypatch.setattr(config_module, "get_config", lambda: cfg)
    return cfg


async def test_record_failed_attempt_ignores_missing_refresh(sm, fake_db):
    await sm.record_failed_attempt("ip", "refresh_token_missing")
    assert fake_db.store == {}


async def test_record_failed_attempt_progressive_lockout(
    sm, fake_db, max_attempts, audit, monkeypatch
):
    from api.infrastructure.notifications import dispatch

    notify = AsyncMock()
    monkeypatch.setattr(dispatch, "notify_threat", notify)

    for _ in range(2):
        await sm.record_failed_attempt("alice", "password")
    assert fake_db.store["failed_attempts:alice"] == 2
    assert "lockout:alice" not in fake_db.store

    expected_minutes = [15, 60, 1440]
    for n, minutes in enumerate(expected_minutes, start=1):
        await sm.record_failed_attempt("alice", "password")
        lock = fake_db.store["lockout:alice"]
        assert lock["lockout_count"] == n
        assert fake_db.expires["lockout:alice"] == minutes * 60
    assert notify.await_count == 3
    assert notify.await_args.kwargs["alert_id"] == "account_lockout"
    assert audit.await_args.kwargs["event_type"] == "failed_password_attempt"


async def test_record_failed_attempt_dict_format_and_notify_failure(
    sm, fake_db, max_attempts, audit, monkeypatch
):
    from api.infrastructure.notifications import dispatch

    monkeypatch.setattr(
        dispatch, "notify_threat", AsyncMock(side_effect=RuntimeError("push down"))
    )
    fake_db.store["failed_attempts:bob"] = {"count": 5}
    await sm.record_failed_attempt("bob", "pin")
    assert fake_db.store["failed_attempts:bob"] == 6
    assert fake_db.store["lockout:bob"]["reason"] == "too_many_failed_pin_attempts"

    fake_db.store["failed_attempts:carol"] = "garbage"
    await sm.record_failed_attempt("carol", "pin")
    assert fake_db.store["failed_attempts:carol"] == 1


async def test_record_failed_attempt_falls_back_to_memory(sm, monkeypatch, audit):
    monkeypatch.setattr(database_module, "_db_instance", FakeDb(fail={"get"}))
    await sm.record_failed_attempt("dave", "password")
    await sm.record_failed_attempt("dave", "password")
    assert sm._failed_attempts["dave"] == 2
    assert audit.await_args.kwargs["details"]["fallback_mode"] is True


async def test_reset_failed_attempts_clears_both_stores(sm, fake_db):
    fake_db.store["failed_attempts:eve"] = 4
    sm._failed_attempts["eve"] = 4
    await sm.reset_failed_attempts("eve")
    assert "failed_attempts:eve" not in fake_db.store
    assert "eve" not in sm._failed_attempts


async def test_reset_failed_attempts_tolerates_db_error(sm, monkeypatch):
    monkeypatch.setattr(database_module, "_db_instance", FakeDb(fail={"delete"}))
    sm._failed_attempts["eve"] = 1
    await sm.reset_failed_attempts("eve")
    assert "eve" not in sm._failed_attempts


async def test_is_account_locked_variants(sm, fake_db, max_attempts, monkeypatch):
    fake_db.store["failed_attempts:a"] = 3
    fake_db.store["failed_attempts:b"] = {"count": 1}
    fake_db.store["failed_attempts:c"] = "x"
    locked, info = await sm.is_account_locked("a")
    assert locked is True
    assert info == {
        "is_locked": True,
        "attempt_count": 3,
        "max_attempts": 3,
        "lockout_duration": 15,
    }
    assert (await sm.is_account_locked("b"))[1]["attempt_count"] == 1
    assert (await sm.is_account_locked("c"))[1]["attempt_count"] == 0

    monkeypatch.setattr(database_module, "_db_instance", FakeDb(fail={"get"}))
    sm._failed_attempts["a"] = 5
    locked, info = await sm.is_account_locked("a")
    assert locked is True
    assert info["attempt_count"] == 5


async def test_memory_blacklist_expiry(sm, monkeypatch):
    sm._memory_token_blacklist["old"] = time.time() - 10
    assert await sm.add_to_memory_blacklist("t1", 60) is True
    assert "old" not in sm._memory_token_blacklist
    assert await sm.is_token_in_memory_blacklist("t1") is True
    assert await sm.is_token_in_memory_blacklist("unknown") is False

    sm._memory_token_blacklist["t2"] = time.time() - 1
    assert await sm.is_token_in_memory_blacklist("t2") is False
    assert "t2" not in sm._memory_token_blacklist


async def test_memory_blacklist_error_paths(sm, monkeypatch):
    class Broken(dict):
        def items(self):
            raise RuntimeError("x")

        def __contains__(self, item):
            raise RuntimeError("x")

    sm._memory_token_blacklist = Broken()
    assert await sm.add_to_memory_blacklist("t", 1) is False
    assert await sm.is_token_in_memory_blacklist("t") is True


async def test_log_security_event_extracts_identity(sm, audit):
    await sm.log_security_event(
        severity="HIGH",
        event_type="probe",
        details={"username": "u", "client_ip": "10.0.0.1"},
    )
    audit.assert_awaited_once_with(
        event_type="probe",
        username="u",
        ip_address="10.0.0.1",
        details={"username": "u", "client_ip": "10.0.0.1"},
        severity="HIGH",
    )


async def test_log_security_event_swallows_errors(sm, monkeypatch):
    from api.infrastructure.logging import audit_logger as audit_module

    mock = AsyncMock(side_effect=RuntimeError("sink down"))
    monkeypatch.setattr(audit_module.audit_logger, "log_security_event", mock)
    result = await sm.log_security_event(
        severity="LOW", event_type="x", details={"ip_address": "1.2.3.4"}
    )
    assert result is None
    assert mock.await_args.kwargs["ip_address"] == "1.2.3.4"


def test_get_security_manager_is_cached(monkeypatch):
    import api.security as security_pkg

    monkeypatch.setattr(security_pkg, "_security_manager_instance", None)
    first = security_pkg.get_security_manager()
    assert isinstance(first, SecurityManager)
    assert security_pkg.get_security_manager() is first
