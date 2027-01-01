from __future__ import annotations

import hashlib
import json
import sys
import types
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
from _cov_security_helpers import FakeDb

from api.security.emergency_access import (
    EmergencyAccessType,
    EmergencyAdminAccess,
    EmergencySession,
)

LOCK_KEY = "admin_lockout:alice"
CODES_KEY = "emergency_codes:alice"


def _today() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d")


@pytest.fixture
def access() -> tuple[EmergencyAdminAccess, FakeDb]:
    ea = EmergencyAdminAccess()
    db = FakeDb()
    ea._db = db
    return ea, db


def test_db_property_lazy_loads_core_database(monkeypatch):
    sentinel = object()
    fake_mod = types.ModuleType("api.core.database")
    fake_mod.db = sentinel
    monkeypatch.setitem(sys.modules, "api.core.database", fake_mod)
    ea = EmergencyAdminAccess()
    assert ea.db is sentinel
    assert ea._db is sentinel


def test_session_round_trip_through_dict():
    now = datetime.now(UTC)
    session = EmergencySession(
        session_id="s1",
        admin_id="alice",
        access_type=EmergencyAccessType.RECOVERY_CODE,
        created_at=now,
        expires_at=now + timedelta(minutes=15),
        ip_address="10.0.0.2",
        user_agent="ua",
        restricted_permissions=["emergency_only"],
        audit_trail=["x"],
    )
    data = session.to_dict()
    assert data["access_type"] == "recovery_code"
    assert data["created_at"] == now.isoformat()
    back = EmergencySession.from_dict(json.loads(json.dumps(data)))
    assert back == session


async def test_lockout_absent(access):
    ea, _ = access
    assert await ea.is_admin_locked_out("alice") == (False, None)


async def test_lockout_active_returns_reason(access):
    ea, db = access
    future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    db.store[LOCK_KEY] = json.dumps({"reason": "brute force", "expires_at": future})
    assert await ea.is_admin_locked_out("alice") == (True, "brute force")


async def test_lockout_dict_without_reason_or_expiry(access):
    ea, db = access
    db.store[LOCK_KEY] = {"x": 1}
    assert await ea.is_admin_locked_out("alice") == (True, "Unknown lockout reason")


async def test_lockout_expired_is_cleared(access):
    ea, db = access
    past = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    db.store[LOCK_KEY] = json.dumps({"reason": "r", "expires_at": past})
    assert await ea.is_admin_locked_out("alice") == (False, None)
    assert LOCK_KEY not in db.store


async def test_lockout_invalid_json_is_cleared(access):
    ea, db = access
    db.store[LOCK_KEY] = "{not json"
    assert await ea.is_admin_locked_out("alice") == (False, None)
    assert LOCK_KEY not in db.store


async def test_lockout_db_error_fails_open():
    ea = EmergencyAdminAccess()
    ea._db = FakeDb(fail={"get"})
    assert await ea.is_admin_locked_out("alice") == (False, None)


async def test_usage_counter_increments(access):
    ea, db = access
    assert await ea.get_daily_emergency_usage("alice") == 0
    await ea.increment_emergency_usage("alice", EmergencyAccessType.CONSOLE_ACCESS)
    await ea.increment_emergency_usage("alice", EmergencyAccessType.CONSOLE_ACCESS)
    key = f"emergency_usage:alice:{_today()}"
    assert db.store[key] == 2
    assert db.expires[key] == 86400
    assert await ea.get_daily_emergency_usage("alice") == 2


async def test_usage_get_error_returns_zero():
    ea = EmergencyAdminAccess()
    ea._db = FakeDb(fail={"get"})
    assert await ea.get_daily_emergency_usage("alice") == 0


async def test_usage_increment_error_is_swallowed():
    ea = EmergencyAdminAccess()
    db = FakeDb(fail={"set"})
    ea._db = db
    await ea.increment_emergency_usage("alice", EmergencyAccessType.TIME_WINDOW)
    assert db.store == {}
    assert ("set", (f"emergency_usage:alice:{_today()}",)) in db.calls


def _patch_cert_manager(monkeypatch, certs, valid):

    mgr = types.SimpleNamespace(
        get_admin_certificates=AsyncMock(return_value=certs),
        validate_certificate_by_fingerprint=AsyncMock(return_value=valid),
    )
    monkeypatch.setattr("api.certificates.manager.certificate_manager", mgr)
    return mgr


async def test_certificate_access_not_assigned(access, monkeypatch):
    ea, _ = access
    mgr = _patch_cert_manager(monkeypatch, ["aa"], True)
    assert await ea.validate_certificate_access("alice", "bb") is False
    mgr.get_admin_certificates.assert_awaited_once_with("alice")
    mgr.validate_certificate_by_fingerprint.assert_not_awaited()


async def test_certificate_access_invalid_cert(access, monkeypatch):
    ea, _ = access
    mgr = _patch_cert_manager(monkeypatch, ["aa"], False)
    assert await ea.validate_certificate_access("alice", "aa") is False
    mgr.validate_certificate_by_fingerprint.assert_awaited_once_with("aa")


async def test_certificate_access_valid(access, monkeypatch):
    ea, _ = access
    _patch_cert_manager(monkeypatch, ["aa"], True)
    assert await ea.validate_certificate_access("alice", "aa") is True


async def test_certificate_access_error_is_false(access, monkeypatch):
    ea, _ = access
    mgr = _patch_cert_manager(monkeypatch, ["aa"], True)
    mgr.get_admin_certificates.side_effect = RuntimeError("boom")
    assert await ea.validate_certificate_access("alice", "aa") is False


async def test_generate_and_consume_recovery_code(access):
    ea, db = access
    codes = await ea.generate_recovery_codes("alice", count=3)
    assert len(codes) == 3 and len(set(codes)) == 3
    stored = json.loads(db.store[CODES_KEY])
    assert stored["admin_id"] == "alice"
    assert [c["hash"] for c in stored["codes"]] == [
        hashlib.sha256(c.encode()).hexdigest() for c in codes
    ]

    assert await ea.validate_recovery_code("alice", codes[1]) is True
    after = json.loads(db.store[CODES_KEY])
    assert after["codes"][1]["used"] is True
    assert "used_at" in after["codes"][1]
    assert await ea.validate_recovery_code("alice", codes[1]) is False
    assert await ea.validate_recovery_code("alice", "wrong") is False


async def test_recovery_code_none_stored(access):
    ea, _ = access
    assert await ea.validate_recovery_code("alice", "x") is False


async def test_recovery_code_invalid_json_clears(access):
    ea, db = access
    db.store[CODES_KEY] = "not-json"
    assert await ea.validate_recovery_code("alice", "x") is False
    assert CODES_KEY not in db.store


async def test_recovery_code_expired(access):
    ea, db = access
    code = "abc"
    db.store[CODES_KEY] = {
        "codes": [
            {
                "hash": hashlib.sha256(code.encode()).hexdigest(),
                "expires_at": (datetime.now(UTC) - timedelta(days=1)).isoformat(),
                "used": False,
            }
        ]
    }
    assert await ea.validate_recovery_code("alice", code) is False
    assert db.store[CODES_KEY]["codes"][0]["used"] is False


async def test_recovery_code_db_error_is_false():
    ea = EmergencyAdminAccess()
    ea._db = FakeDb(fail={"get"})
    assert await ea.validate_recovery_code("alice", "x") is False


async def test_generate_recovery_codes_db_error_returns_empty():
    ea = EmergencyAdminAccess()
    ea._db = FakeDb(fail={"set"})
    assert await ea.generate_recovery_codes("alice", count=2) == []


async def test_time_window_marking(access):
    ea, db = access
    assert await ea.check_time_window_availability("alice") is True
    await ea.mark_time_window_used("alice")
    key = f"time_window_used:alice:{_today()}"
    assert db.store[key] == "used"
    assert await ea.check_time_window_availability("alice") is False


async def test_time_window_errors_fail_open():
    ea = EmergencyAdminAccess()
    db = FakeDb(fail={"get", "set"})
    ea._db = db
    assert await ea.check_time_window_availability("alice") is True
    await ea.mark_time_window_used("alice")
    assert db.store == {}


async def test_create_session_stores_and_counts(access):
    ea, db = access
    session = await ea.create_emergency_session(
        "alice",
        EmergencyAccessType.TIME_WINDOW,
        "10.0.0.2",
        "ua",
        certificate_fingerprint="ff",
    )
    assert session is not None
    assert session.admin_id == "alice"
    assert "emergency_only" in session.restricted_permissions
    key = f"emergency_session:{session.session_id}"
    stored = json.loads(db.store[key])
    assert stored["certificate_fingerprint"] == "ff"
    assert db.expires[key] == 15 * 60
    assert db.store[f"emergency_usage:alice:{_today()}"] == 1
    assert db.store[f"time_window_used:alice:{_today()}"] == "used"

    assert (
        await ea.create_emergency_session(
            "alice", EmergencyAccessType.TIME_WINDOW, "10.0.0.2", "ua"
        )
        is None
    )


async def test_create_session_refused_when_locked(access):
    ea, db = access
    db.store[LOCK_KEY] = json.dumps({"reason": "locked"})
    assert (
        await ea.create_emergency_session(
            "alice", EmergencyAccessType.CONSOLE_ACCESS, "ip", "ua"
        )
        is None
    )
    assert not any(k.startswith("emergency_session:") for k in db.store)


async def test_create_session_refused_over_daily_limit(access):
    ea, db = access
    db.store[f"emergency_usage:alice:{_today()}"] = ea.MAX_DAILY_EMERGENCY_USES
    assert (
        await ea.create_emergency_session(
            "alice", EmergencyAccessType.CONSOLE_ACCESS, "ip", "ua"
        )
        is None
    )


async def test_create_session_db_error_returns_none(access, monkeypatch):
    ea, db = access
    db.fail.add("set")
    assert (
        await ea.create_emergency_session(
            "alice", EmergencyAccessType.CONSOLE_ACCESS, "ip", "ua"
        )
        is None
    )


async def test_validate_session_paths(access):
    ea, db = access
    assert await ea.validate_emergency_session("nope") is None

    session = await ea.create_emergency_session(
        "alice", EmergencyAccessType.CONSOLE_ACCESS, "ip", "ua"
    )
    got = await ea.validate_emergency_session(session.session_id)
    assert got is not None and got.session_id == session.session_id

    db.store["emergency_session:bad"] = "{{"
    assert await ea.validate_emergency_session("bad") is None
    assert "emergency_session:bad" not in db.store

    expired = session.to_dict()
    expired["expires_at"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    db.store["emergency_session:old"] = json.dumps(expired)
    assert await ea.validate_emergency_session("old") is None
    assert "emergency_session:old" not in db.store

    db.store["emergency_session:broken"] = json.dumps({"session_id": "x"})
    assert await ea.validate_emergency_session("broken") is None


async def test_extend_session_max_two(access):
    ea, db = access
    session = await ea.create_emergency_session(
        "alice", EmergencyAccessType.CONSOLE_ACCESS, "ip", "ua"
    )
    sid = session.session_id
    assert await ea.extend_emergency_session(sid, 5) is True
    stored = EmergencySession.from_dict(
        json.loads(db.store[f"emergency_session:{sid}"])
    )
    assert stored.expires_at == session.expires_at + timedelta(minutes=5)
    assert await ea.extend_emergency_session(sid, 5) is True
    assert await ea.extend_emergency_session(sid, 5) is False
    assert await ea.extend_emergency_session("missing") is False


async def test_extend_session_db_error(access):
    ea, db = access
    session = await ea.create_emergency_session(
        "alice", EmergencyAccessType.CONSOLE_ACCESS, "ip", "ua"
    )
    db.fail.add("set")
    assert await ea.extend_emergency_session(session.session_id) is False


async def test_terminate_session(access):
    ea, db = access
    db.store["emergency_session:s"] = "x"
    assert await ea.terminate_emergency_session("s") is True
    assert "emergency_session:s" not in db.store
    db.fail.add("delete")
    assert await ea.terminate_emergency_session("s") is False


def _patch_session_manager(monkeypatch, sessions=None, exc=None):
    import api.auth.session as session_mod

    mgr = types.SimpleNamespace(
        get_user_sessions=AsyncMock(return_value=sessions or [], side_effect=exc)
    )
    monkeypatch.setattr(session_mod, "session_manager", mgr, raising=False)
    return mgr


async def test_status_counts_emergency_sessions(access, monkeypatch):
    ea, db = access
    db.store[f"emergency_usage:alice:{_today()}"] = 2
    now = datetime.now(UTC)
    sessions = [
        types.SimpleNamespace(
            session_id="abcdefghijk",
            created_at=now,
            expires_at=now,
            extra_claims={"emergency_access": True, "emergency_type": "console"},
        ),
        types.SimpleNamespace(
            session_id="zzzzzzzzzz", created_at=now, expires_at=now, extra_claims=None
        ),
    ]
    mgr = _patch_session_manager(monkeypatch, sessions=sessions)
    status = await ea.get_emergency_access_status("alice")
    mgr.get_user_sessions.assert_awaited_once_with("alice")
    assert status["daily_usage"] == 2
    assert status["remaining_uses"] == 3
    assert status["active_sessions"] == 1
    assert status["is_locked"] is False
    assert status["time_window_available"] is True


async def test_status_session_enumeration_error(access, monkeypatch):
    ea, _ = access
    _patch_session_manager(monkeypatch, exc=RuntimeError("redis down"))
    status = await ea.get_emergency_access_status("alice")
    assert status["active_sessions"] == 0
    assert status["remaining_uses"] == ea.MAX_DAILY_EMERGENCY_USES


async def test_status_outer_error(access, monkeypatch):
    ea, _ = access
    monkeypatch.setattr(
        ea, "get_daily_emergency_usage", AsyncMock(side_effect=RuntimeError("x"))
    )
    status = await ea.get_emergency_access_status("alice")
    assert status["error"] == "x"
    assert status["admin_id"] == "alice"
