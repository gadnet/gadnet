from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice import device_session
from api.admin.voice.command_intent import quick_plan_request

_MAC = "02:00:00:00:00:09"


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({"is_active": True}, "active"),
        ({"is_active": False}, "inactive"),
        ({"expires_at": datetime.now(UTC) - timedelta(hours=1)}, "expired"),
        ({"expires_at": datetime.now(UTC) + timedelta(hours=1)}, "active"),
        ({"expires_at": "2026-01-01T10:00:00"}, None),
        ({"device_mac": "02:00:00:00:00:12"}, None),
        ({"is_active": "yes"}, None),
        (None, "absent"),
    ],
)
async def test_device_portal_session_reads_only_confirmed_record(
    monkeypatch, fields, expected
):
    record = (
        None
        if fields is None
        else {
            "device_mac": _MAC,
            "username": "private-user",
            "windows_username": "private-account",
            "session_id": "private-session",
            "ip_address": "192.0.2.9",
            "zone": "trusted",
            "policy_id": "private-policy",
            "expires_at": None,
            "is_active": True,
            **fields,
        }
    )
    read = AsyncMock(return_value=[record])
    monkeypatch.setattr(device_session.config, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(device_session.config, "IS_WINDOWS", False)
    monkeypatch.setattr(
        device_session, "get_db", lambda: SimpleNamespace(mget_primary=read)
    )

    answer = await device_session.describe_device_session("Laptop", _MAC, "pl")

    assert answer["success"] == (expected is not None)
    details = answer.get("data", {})
    assert details.get("state") == expected
    assert set(details) <= {"basis", "state", "expires_at"}
    if expected in {"active", "expired"} and isinstance(record["expires_at"], datetime):
        assert details["expires_at"] == record["expires_at"].isoformat()
    assert "private" not in str(answer)
    read.assert_awaited_once_with([f"active_user_session:{_MAC}"])


async def test_device_portal_storage_failure_is_not_an_absent_session(monkeypatch):
    read = AsyncMock(side_effect=RuntimeError("private error"))
    monkeypatch.setattr(
        device_session,
        "get_db",
        lambda: SimpleNamespace(mget_primary=read, mget_confirmed_records=read),
    )
    answer = await device_session.describe_device_session("Laptop", _MAC, "en")
    assert answer == {
        "success": False,
        "message": "Laptop. Portal session status is unavailable.",
    }


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy MICHAL-LAPTOP ma aktywną sesję portalu?",
        "Kiedy wygasa sesja portalu dla MICHAL-LAPTOP?",
        "When does the portal session for MICHAL-LAPTOP expire?",
        "Does device MICHAL-LAPTOP have an active portal session?",
    ],
)
def test_named_portal_session_intent(prompt):
    result = quick_plan_request(prompt, "admin")
    assert (result.operation, result.target, result.device_view) == (
        "get_device",
        "MICHAL-LAPTOP",
        "session",
    )


@pytest.mark.parametrize(
    ("prompt", "view"),
    [
        ("Kiedy wygasa jego sesja?", "session"),
        ("When does its client certificate expire?", "certificate"),
        ("Kiedy wygasa jego dzierżawa DHCP?", "dhcp_lease"),
        ("A jego rezerwacja DHCP?", "static_ip"),
        ("What about its DHCP reservation?", "static_ip"),
    ],
)
def test_device_record_followup_intent(prompt, view):
    from api.admin.voice.assistant_models import LAST_DEVICE

    result = quick_plan_request(prompt, "admin")
    assert (result.operation, result.target, result.device_view) == (
        "get_device",
        LAST_DEVICE,
        view,
    )
