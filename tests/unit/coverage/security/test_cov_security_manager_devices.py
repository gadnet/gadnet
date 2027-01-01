from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_security_helpers import FakeDb

from api.core import database as database_module
from api.security import manager as manager_module
from api.security.emergency_access import (
    EmergencyAccessType,
    EmergencyAdminAccess,
    EmergencySession,
)
from api.security.manager import SecurityManager

FP = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0"


@pytest.fixture
def fake_db(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(database_module, "_db_instance", db)
    return db


@pytest.fixture
def sm():
    return SecurityManager()


@pytest.fixture
def audit(monkeypatch):
    from api.infrastructure.logging import audit_logger as audit_module

    mock = AsyncMock(return_value=None)
    monkeypatch.setattr(audit_module.audit_logger, "log_security_event", mock)
    return mock


async def test_device_binding_rejects_short_and_malformed(sm, fake_db):
    assert await sm.validate_device_binding("u", "short") is False
    assert await sm.validate_device_binding("u", "!" * 40) is False


async def test_device_binding_unknown_device_goes_pending(sm, fake_db):
    assert await sm.validate_device_binding("u", FP, "10.0.0.5") is False
    pending = fake_db.store["pending_devices:u"][FP]
    assert pending["status"] == "pending_approval"
    assert pending["ip_address"] == "10.0.0.5"
    assert fake_db.expires["pending_devices:u"] == 86400 * 7


async def test_device_binding_known_device_updates_record(sm, fake_db):
    fake_db.store["device_bindings:u"] = {
        FP: {"ip_addresses": ["10.0.0.5"], "access_count": 2}
    }
    assert await sm.validate_device_binding("u", FP, "10.0.0.9") is True
    record = fake_db.store["device_bindings:u"][FP]
    assert record["access_count"] == 3
    assert record["ip_addresses"] == ["10.0.0.5", "10.0.0.9"]
    assert "last_seen" in record


async def test_device_binding_inconsistent_device_rejected(sm, fake_db):
    fake_db.store["device_bindings:u"] = {FP: {"disabled": True}}
    assert await sm.validate_device_binding("u", FP) is False


async def test_device_binding_blocked_admin_device(sm, fake_db, audit):
    fake_db.store["user:root"] = {"is_admin": True, "is_active": True}
    fake_db.store[f"blocked_devices:root:{FP}"] = {
        "reason": "stolen",
        "blocked_by": "other",
    }
    assert await sm.validate_device_binding("root", FP, "10.0.0.1") is False
    details = audit.await_args.kwargs["details"]
    assert audit.await_args.kwargs["event_type"] == "blocked_device_access_attempt"
    assert details["block_reason"] == "stolen"


async def test_device_binding_admin_unblocked_device_continues(sm, fake_db):
    fake_db.store["user:root"] = {"is_admin": True, "is_active": True}
    fake_db.store["device_bindings:root"] = {FP: {}}
    assert await sm.validate_device_binding("root", FP) is True


async def test_device_binding_db_error_denies(sm, monkeypatch):
    monkeypatch.setattr(
        database_module, "_db_instance", FakeDb(fail={"get", "get_user_safe"})
    )
    assert await sm.validate_device_binding("u", FP) is False


async def test_device_consistency_rules(sm, monkeypatch):
    now = datetime.now(UTC)
    expired = {"expires_at": (now - timedelta(days=1)).isoformat()}
    assert await sm._validate_device_consistency(expired, FP, None) is False

    far_ip = {"ip_addresses": ["10.0.0.1"]}
    assert await sm._validate_device_consistency(far_ip, FP, "192.0.2.4") is False

    rapid = {
        "last_seen": now.isoformat(),
        "rapid_access_count": 11,
    }
    assert await sm._validate_device_consistency(rapid, FP, None) is False

    counted = {"last_seen": now.isoformat(), "rapid_access_count": 1}
    assert await sm._validate_device_consistency(counted, FP, None) is True
    assert counted["rapid_access_count"] == 2

    slow = {
        "last_seen": (now - timedelta(minutes=5)).isoformat(),
        "rapid_access_count": 7,
        "expires_at": (now + timedelta(days=1)).isoformat(),
    }
    assert await sm._validate_device_consistency(slow, FP, None) is True
    assert slow["rapid_access_count"] == 0

    assert (
        await sm._validate_device_consistency({"last_seen": "bad"}, FP, None) is False
    )


async def test_suspicious_ip_change(sm):
    assert await sm._check_suspicious_ip_change([], "10.0.0.1") is False
    assert await sm._check_suspicious_ip_change(["10.0.0.1"], "fe80::1") is True
    assert await sm._check_suspicious_ip_change(["10.0.0.1"], "10.0.0.77") is False
    assert await sm._check_suspicious_ip_change(["::1", "10.0.0.1"], "10.9.9.9") is True
    assert await sm._check_suspicious_ip_change([None], "10.0.0.1") is False


async def test_store_pending_device_swallows_db_error(sm, monkeypatch):
    db = FakeDb(fail={"set"})
    monkeypatch.setattr(database_module, "_db_instance", db)
    await sm._store_pending_device("u", FP, None)
    assert db.store == {}


async def test_blocked_device_expiry_cleans_index(sm, fake_db):
    key = f"blocked_devices:root:{FP}"
    fake_db.store[key] = {
        "expires_at": (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    }
    fake_db.store["blocked_devices_index:root"] = [FP, "other"]
    assert await sm.is_device_blocked_for_admin("root", FP) == (False, None)
    assert key not in fake_db.store
    assert fake_db.store["blocked_devices_index:root"] == ["other"]

    fake_db.store[key] = {
        "expires_at": (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    }
    fake_db.store["blocked_devices_index:root"] = [FP]
    await sm.is_device_blocked_for_admin("root", FP)
    assert "blocked_devices_index:root" not in fake_db.store


async def test_blocked_device_active_and_error(sm, fake_db, monkeypatch):
    key = f"blocked_devices:root:{FP}"
    future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    fake_db.store[key] = {"expires_at": future, "reason": "r"}
    blocked, info = await sm.is_device_blocked_for_admin("root", FP)
    assert blocked is True
    assert info["reason"] == "r"

    monkeypatch.setattr(database_module, "_db_instance", FakeDb(fail={"get"}))
    assert await sm.is_device_blocked_for_admin("root", FP) == (False, None)
    await sm._remove_from_blocked_index("root", FP)


async def test_verify_admin_status(sm, fake_db, monkeypatch):
    fake_db.store["user:a"] = {"is_admin": True, "is_active": False}
    fake_db.store["user:b"] = {"is_admin": True, "is_active": True}
    fake_db.store["user:c"] = "not a dict"
    assert await sm._verify_admin_status("a") is False
    assert await sm._verify_admin_status("b") is True
    assert await sm._verify_admin_status("c") is False
    monkeypatch.setattr(database_module, "_db_instance", FakeDb(fail={"get_user_safe"}))
    assert await sm._verify_admin_status("b") is False


def _session(minutes=10):
    now = datetime.now(UTC)
    return EmergencySession(
        session_id="sid-1",
        admin_id="root",
        access_type=EmergencyAccessType.RECOVERY_CODE,
        created_at=now,
        expires_at=now + timedelta(minutes=minutes),
        ip_address="10.0.0.2",
        user_agent="ua",
        restricted_permissions=["emergency_only"],
    )


@pytest.fixture
def ea(monkeypatch):
    fake = SimpleNamespace(
        validate_certificate_access=AsyncMock(return_value=True),
        validate_recovery_code=AsyncMock(return_value=True),
        create_emergency_session=AsyncMock(return_value=_session()),
        validate_emergency_session=AsyncMock(return_value=_session()),
        get_emergency_access_status=AsyncMock(return_value={"remaining_uses": 5}),
    )
    monkeypatch.setattr(manager_module, "emergency_access", fake)
    return fake


async def test_create_emergency_session_refuses_credentialless_types(sm, ea):
    for access_type in ("time_window", "console"):
        result = await sm.create_emergency_admin_session(
            "root", access_type, "10.0.0.2", "ua", recovery_code="x"
        )
        assert result is None
    assert await sm.create_emergency_admin_session("root", "bogus", "ip", "ua") is None
    assert (
        await sm.create_emergency_admin_session("root", "certificate", "ip", "ua")
        is None
    )
    assert (
        await sm.create_emergency_admin_session("root", "recovery_code", "ip", "ua")
        is None
    )
    ea.create_emergency_session.assert_not_awaited()


async def test_create_emergency_session_with_certificate(sm, ea):
    result = await sm.create_emergency_admin_session(
        "root", "certificate", "10.0.0.2", "ua", "fp", recovery_code="ignored"
    )
    assert result["session_id"] == "sid-1"
    assert result["access_type"] == "recovery_code"
    ea.validate_recovery_code.assert_not_awaited()
    kwargs = ea.create_emergency_session.await_args.kwargs
    assert kwargs["certificate_fingerprint"] == "fp"
    assert kwargs["recovery_code_used"] is None

    ea.validate_certificate_access.return_value = False
    assert (
        await sm.create_emergency_admin_session("root", "certificate", "i", "u", "fp")
        is None
    )


async def test_create_emergency_session_with_recovery_code(sm, ea):
    result = await sm.create_emergency_admin_session(
        "root", "recovery_code", "10.0.0.2", "ua", "fp-ignored", "code"
    )
    assert result["restricted_permissions"] == ["emergency_only"]
    ea.validate_certificate_access.assert_not_awaited()

    ea.validate_recovery_code.return_value = False
    assert (
        await sm.create_emergency_admin_session(
            "root", "recovery_code", "i", "u", recovery_code="code"
        )
        is None
    )

    ea.validate_recovery_code.return_value = True
    ea.create_emergency_session.return_value = None
    assert (
        await sm.create_emergency_admin_session(
            "root", "recovery_code", "i", "u", recovery_code="code"
        )
        is None
    )


async def test_validate_and_status_wrappers(sm, ea):
    info = await sm.validate_emergency_admin_session("sid-1")
    assert info["admin_id"] == "root"
    assert 0 < info["time_remaining"] <= 600

    ea.validate_emergency_session.return_value = None
    assert await sm.validate_emergency_admin_session("sid-1") is None
    ea.validate_emergency_session.side_effect = RuntimeError("db")
    assert await sm.validate_emergency_admin_session("sid-1") is None

    assert await sm.get_admin_emergency_status("root") == {"remaining_uses": 5}
    ea.get_emergency_access_status.side_effect = RuntimeError("down")
    status = await sm.get_admin_emergency_status("root")
    assert status == {"admin_id": "root", "error": "down", "emergency_available": False}


async def test_check_emergency_session_from_context(sm, monkeypatch):
    monkeypatch.setattr(
        EmergencyAdminAccess,
        "get_emergency_access_status",
        AsyncMock(return_value={"daily_usage": 1}),
    )
    session = await sm._check_emergency_session_from_context("root")
    assert session.session_id == "emergency_root"
    assert session.access_type is EmergencyAccessType.ADMIN_LOCKOUT

    monkeypatch.setattr(
        EmergencyAdminAccess,
        "get_emergency_access_status",
        AsyncMock(return_value={"daily_usage": 0}),
    )
    assert await sm._check_emergency_session_from_context("root") is None

    monkeypatch.setattr(
        EmergencyAdminAccess,
        "get_emergency_access_status",
        AsyncMock(side_effect=RuntimeError("x")),
    )
    assert await sm._check_emergency_session_from_context("root") is None


async def test_audit_emergency_rate_limit_usage(sm, monkeypatch):
    log = AsyncMock(side_effect=RuntimeError("x"))
    monkeypatch.setattr(sm, "log_security_event", log)
    await sm._audit_emergency_rate_limit_usage("root", "sid")
    assert log.await_args.kwargs["details"]["emergency_session_id"] == "sid"
