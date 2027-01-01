from __future__ import annotations

from typing import Any

import pytest

from api.admin.routes import _common
from api.admin.routes._timeline_query import build_entry
from api.infrastructure.logging import audit_logger as audit_logger_mod
from api.infrastructure.logging.audit_entities import entity_refs

MAC = "aa:bb:cc:dd:ee:01"


class _User:
    username = "admin"


@pytest.fixture
def audit_calls(monkeypatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    async def fake_log(**kwargs):
        calls.append(kwargs)
        return "id"

    monkeypatch.setattr(audit_logger_mod.audit_logger, "log_security_event", fake_log)
    return calls


@pytest.mark.asyncio
async def test_crud_takes_the_mac_and_owner_from_the_answer(audit_calls):
    @_common.crud_endpoint("device", "assign_owner")
    async def route(device_id: str, current_user=None):
        return {"device_mac": MAC, "owner": "anna", "previous_owner": "bob"}

    await route(device_id="0b5e-uuid", current_user=_User())
    details = audit_calls[0]["details"]
    assert details["device_mac"] == MAC
    assert details["owner"] == "anna"
    assert details["previous_owner"] == "bob"
    assert "new_name" not in details
    refs = entity_refs(
        {"username": "admin", "event_type": "device_assign_owner", "details": details}
    )
    assert {("device", MAC), ("user", "anna"), ("user", "bob")} <= refs


@pytest.mark.asyncio
async def test_crud_rename_records_the_new_name_and_mac_kwarg(audit_calls):
    @_common.crud_endpoint("device", "rename")
    async def route(mac: str, current_user=None):
        return {"success": True, "data": {"name": "Anna's phone"}}

    await route(mac=MAC, current_user=_User())
    details = audit_calls[0]["details"]
    assert details["device_mac"] == MAC
    assert details["new_name"] == "Anna's phone"


@pytest.mark.asyncio
async def test_crud_dry_run_writes_no_audit_event(audit_calls):
    @_common.crud_endpoint("zone", "delete")
    async def route(zone_id: str, dry_run: bool = False, current_user=None):
        return {"success": True}

    await route(zone_id="guest", dry_run=True, current_user=_User())
    assert audit_calls == []
    await route(zone_id="guest", dry_run=False, current_user=_User())
    assert [c["event_type"] for c in audit_calls] == ["zone_delete"]


@pytest.mark.asyncio
async def test_crud_zone_create_names_the_new_zone(audit_calls):
    @_common.crud_endpoint("zone", "create")
    async def route(current_user=None):
        return {"success": True, "zone": {"zone_id": "kids", "zone_name": "Kids"}}

    await route(current_user=_User())
    assert audit_calls[0]["details"]["zone_id"] == "kids"


def test_process_actors_are_not_people_and_target_zone_is_a_zone():
    refs = entity_refs(
        {
            "username": "ips_enforcer",
            "event_type": "ips_device_released",
            "details": {"device_mac": MAC, "target_zone": "trusted"},
        }
    )
    assert refs == {("device", MAC), ("zone", "trusted")}


def test_password_change_is_not_a_sign_in():
    entry = build_entry(
        "auth_attempt:1",
        1.0,
        {
            "record_kind": "auth_attempt",
            "event_type": "auth_success",
            "outcome": "success",
            "username": "anna",
            "auth_method": "password_change",
        },
    )
    assert entry["event_type"] == "password_changed"
    assert entry["category"] == "change"
    assert "method" not in entry["facts"]


def test_facts_from_other_keys_and_the_acting_admin():
    spoof = build_entry(
        "k",
        1.0,
        {"event_type": "ip_spoof", "details": {"kind": "mac_mismatch", "mac": MAC}},
    )
    assert spoof["facts"]["spoof_kind"] == "mac_mismatch"

    rejected = build_entry(
        "k",
        1.0,
        {
            "event_type": "certificate_authentication_failed",
            "details": {"failure_reason": "revoked"},
        },
    )
    assert rejected["facts"]["reason"] == "revoked"

    by_admin = build_entry(
        "k",
        1.0,
        {
            "event_type": "browser_unpaired",
            "username": "anna",
            "details": {"by": "admin"},
        },
    )
    by_self = build_entry(
        "k",
        1.0,
        {
            "event_type": "browser_unpaired",
            "username": "anna",
            "details": {"by": "member"},
        },
    )
    assert by_admin["actor"] == "admin"
    assert by_admin["category"] == "sign_in"
    assert by_self["actor"] == "anna"

    flag = build_entry(
        "k",
        1.0,
        {
            "event_type": "browser_only:device_flag_changed",
            "details": {
                "device_mac": MAC,
                "browser_only": True,
                "previous_browser_only": False,
            },
        },
    )
    assert flag["facts"]["browser_only"] == "True"
    assert "previous_ip" not in flag["facts"]
