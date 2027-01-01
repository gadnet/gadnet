from __future__ import annotations

import json
import os
import types
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import HTTPException

from api.core import admin_state, clock_floor, constants, privacy_config
from api.core import config as cfgmod
from api.core import exceptions as exc_mod
from api.core import startup_state as ss
from api.core.db_utils import bytes_json, cert_macs
from api.core.db_utils import constants as dbc
from api.core.db_utils.persist_throttle import PersistThrottle
from api.core.responses import (
    APIErrorResponse,
    APIResponse,
    ErrorCodes,
    PaginatedResponse,
    error_response,
    forbidden_response,
    internal_error_response,
    not_found_response,
    rate_limit_response,
    service_unavailable_response,
    success_response,
    unauthorized_response,
    validation_error_response,
)


@pytest.fixture
def sysconf(monkeypatch):
    data: dict[str, str] = {}
    monkeypatch.setattr(cfgmod, "SYSTEM_CONFIG", data)
    return data


def _body(resp):
    return json.loads(resp.body)


def test_api_response_success_constructor():
    ok = APIResponse.ok(data={"a": 1}, message="done")
    assert (ok.success, ok.data, ok.message) == (True, {"a": 1}, "done")


def test_api_response_success_defaults_true():
    assert APIResponse(data=1).success is True


def test_response_models():
    assert APIResponse(success=True, data=1).model_dump()["success"] is True
    bad = APIResponse.failure("nope", data=[1])
    assert (bad.success, bad.message, bad.data) == (False, "nope", [1])
    err = APIErrorResponse(error="e", error_code="X", retry_after=3)
    assert err.success is False and err.retry_after == 3
    page = PaginatedResponse.create(items=[1, 2], total=5, offset=1, limit=2)
    assert (page.count, page.has_more) == (2, True)
    last = PaginatedResponse.create(items=[1], total=1)
    assert last.has_more is False and last.limit == 100


def test_response_helpers():
    resp = success_response({"x": 1}, "ok", status_code=201)
    assert resp.status_code == 201
    assert _body(resp) == {"success": True, "data": {"x": 1}, "message": "ok"}
    assert _body(success_response()) == {"success": True}
    resp = error_response("e", "C", 409, details={"f": 1}, retry_after=7)
    assert resp.status_code == 409 and resp.headers["retry-after"] == "7"
    assert _body(resp) == {
        "success": False,
        "error": "e",
        "error_code": "C",
        "details": {"f": 1},
        "retry_after": 7,
    }
    assert "retry-after" not in error_response("e", "C").headers
    resp = not_found_response("Device", "aa")
    assert resp.status_code == 404
    assert _body(resp)["error"] == "Device 'aa' not found"
    assert _body(not_found_response("Zone"))["error"] == "Zone not found"
    assert unauthorized_response().status_code == 401
    assert _body(forbidden_response())["error_code"] == (
        ErrorCodes.AUTH_INSUFFICIENT_PERMISSIONS
    )
    resp = rate_limit_response(retry_after=9)
    assert resp.status_code == 429 and resp.headers["retry-after"] == "9"
    assert service_unavailable_response().status_code == 503
    resp = validation_error_response("bad", {"f": "x"})
    assert resp.status_code == 422 and _body(resp)["details"] == {"f": "x"}
    assert _body(internal_error_response())["error_code"] == (
        ErrorCodes.SERVER_INTERNAL_ERROR
    )


def test_zero_trust_exception_reference():
    err = exc_mod.StorageError("disk", details={"k": 1}, error_code="GAD-9")
    assert err.error_reference.startswith("GAD-9-")
    assert len(err.error_id) == 8
    assert err.error_reference in str(err)
    quiet = exc_mod.SecurityError("s", log_details=False)
    assert quiet.error_code == "GAD-0000" and quiet.details == {}


def test_http_error_wrappers():
    auth = exc_mod.HTTPAuthenticationError()
    assert auth.status_code == 401
    assert auth.headers == {"WWW-Authenticate": "Bearer"}
    assert auth.detail["error_reference"].startswith("AUTH-001-")
    custom = exc_mod.HTTPAuthenticationError(
        "no", headers={"X": "1"}, error_reference="REF"
    )
    assert custom.detail == {"message": "no", "error_reference": "REF"}
    assert custom.headers == {"X": "1"}


def test_create_http_exception_hides_details(monkeypatch):
    err = exc_mod.ValidationError(
        "bad input", details={"field": "x"}, log_details=False
    )
    monkeypatch.setenv("ZT_DEBUG", "false")
    http = exc_mod.create_http_exception(err, status_code=422, headers={"A": "b"})
    assert isinstance(http, HTTPException) and http.status_code == 422
    assert http.detail["details"] == {}
    assert http.detail["error_reference"] == err.error_reference
    monkeypatch.setenv("ZT_DEBUG", "true")
    http = exc_mod.create_http_exception(err)
    assert http.detail["details"] == {"field": "x"} and http.status_code == 500


def test_persist_throttle(monkeypatch):
    from api.core.db_utils import persist_throttle as pt

    clock = [100.0]
    monkeypatch.setattr(pt, "monotonic", lambda: clock[0])
    th = PersistThrottle()
    assert th.should_persist("k", 0) is True
    assert th.should_persist("k", 10) is True
    assert th.should_persist("k", 10) is False
    clock[0] = 111.0
    assert th.should_persist("k", 10) is True
    th.reset("k")
    assert th.should_persist("k", 10) is True
    th.reset()
    assert th._last == {}


def test_persist_throttle_prunes(monkeypatch):
    from api.core.db_utils import persist_throttle as pt

    clock = [0.0]
    monkeypatch.setattr(pt, "monotonic", lambda: clock[0])
    monkeypatch.setattr(pt, "_MAX_TRACKED_KEYS", 4)
    th = PersistThrottle()
    for i in range(4):
        clock[0] = float(i)
        th.should_persist(f"k{i}", 100)
    clock[0] = 10.0
    assert th.should_persist("new", 100) is True
    assert set(th._last) == {"k2", "k3", "new"}
    clock[0] = 11.0
    assert th.should_persist("extra", 100) is True
    clock[0] = 500.0
    assert th.should_persist("newer", 100) is True
    assert set(th._last) == {"newer"}


def test_startup_state_manager_transitions():
    mgr = ss.StartupStateManager()
    assert mgr.get_phase() == ss.StartupPhase.NOT_STARTED
    assert mgr.is_env_ready() is False and mgr.is_running() is False
    with pytest.raises(RuntimeError, match="Environment not ready"):
        mgr.assert_env_ready()
    with pytest.raises(RuntimeError, match="Config not ready"):
        mgr.assert_config_ready()
    with pytest.raises(RuntimeError, match="Invalid startup phase transition"):
        mgr.set_phase(ss.StartupPhase.CONFIG_READY)
    for phase in list(ss.StartupPhase)[1:]:
        mgr.set_phase(phase)
    mgr.set_phase(ss.StartupPhase.RUNNING)
    mgr.set_phase(ss.StartupPhase.ENV_LOADING)
    assert mgr.is_running() and mgr.is_config_ready() and mgr.is_env_ready()
    mgr.assert_env_ready()
    mgr.assert_config_ready()


def test_startup_state_module_helpers(monkeypatch):
    fresh = ss.StartupStateManager()
    monkeypatch.setattr(ss, "_startup_state_manager", fresh)
    assert ss.get_phase() == ss.StartupPhase.NOT_STARTED
    ss.set_phase(ss.StartupPhase.ENV_LOADING)
    ss.set_phase(ss.StartupPhase.ENV_LOADED)
    assert ss.is_env_ready() is True
    assert ss.is_config_ready() is False
    assert ss.is_running() is False
    ss.assert_env_ready()
    with pytest.raises(RuntimeError):
        ss.assert_config_ready()
    monkeypatch.setattr(ss, "_startup_state_manager", None)
    created = ss.get_startup_state_manager()
    assert isinstance(created, ss.StartupStateManager)
    assert ss.get_startup_state_manager() is created


def test_clock_floor_and_trust(tmp_path):
    anchor = tmp_path / "build"
    anchor.write_text("x")
    built = datetime(2026, 6, 1, tzinfo=UTC)
    os.utime(anchor, (built.timestamp(), built.timestamp()))
    assert clock_floor.clock_floor(anchor) == built
    assert clock_floor.clock_floor(tmp_path / "missing") == (
        clock_floor.CLOCK_SANITY_FLOOR
    )
    early = datetime(2026, 1, 1, tzinfo=UTC)
    assert clock_floor.trustworthy_now(early, anchor) is None
    late = datetime(2026, 7, 1, tzinfo=UTC)
    assert clock_floor.trustworthy_now(late, anchor) == late


def test_cert_skew_allowance(sysconf):
    assert clock_floor.cert_skew_allowance() == timedelta(hours=24)
    sysconf["CERT_CLOCK_SKEW_HOURS"] = "6"
    assert clock_floor.cert_skew_allowance() == timedelta(hours=6)
    sysconf["CERT_CLOCK_SKEW_HOURS"] = "-3"
    assert clock_floor.cert_skew_allowance() == timedelta(hours=24)
    sysconf["CERT_CLOCK_SKEW_HOURS"] = "abc"
    assert clock_floor.cert_skew_allowance() == timedelta(hours=24)


def test_certificate_validity_window(tmp_path, sysconf):
    anchor = tmp_path / "build"
    anchor.write_text("x")
    built = datetime(2026, 6, 1, tzinfo=UTC)
    os.utime(anchor, (built.timestamp(), built.timestamp()))
    behind = datetime(2026, 2, 1, tzinfo=UTC)
    nb, na = clock_floor.certificate_validity_window(
        100, now=behind, anchor_path=anchor
    )
    assert nb == behind - timedelta(hours=24)
    assert na == built + timedelta(days=100)
    ahead = datetime(2026, 8, 1, tzinfo=UTC)
    nb, na = clock_floor.certificate_validity_window(10, now=ahead, anchor_path=anchor)
    assert na == ahead + timedelta(days=10)
    nb, na = clock_floor.certificate_validity_window(1, anchor_path=anchor)
    assert na - nb >= timedelta(days=1)


class _FlagDb:
    def __init__(self, value=None, exc=None):
        self.value = value
        self.exc = exc

    async def get(self, key):
        assert key == admin_state.ADMIN_CONFIGURED_KEY
        if self.exc:
            raise self.exc
        return self.value


@pytest.fixture
def markers(tmp_path, sysconf, monkeypatch):
    paths = {
        "SETUP_COMPLETE_MARKER": tmp_path / "setup-complete",
        "STAGE2_MARKER_PATH": tmp_path / "stage2-active",
        "STAGE2_IN_PROGRESS_MARKER_PATH": tmp_path / "stage2-in-progress",
    }
    sysconf.update({k: str(v) for k, v in paths.items()})
    monkeypatch.setattr(admin_state, "_ADMIN_AT_PROCESS_START", None)
    return paths


@pytest.mark.parametrize(
    "value,expected",
    [
        (None, False),
        ("", False),
        ({}, False),
        ({"configured": False}, False),
        ({"configured": True}, True),
        ({"other": 1}, True),
        (1, True),
    ],
)
async def test_is_admin_configured_values(monkeypatch, value, expected):
    monkeypatch.setattr(admin_state, "db", _FlagDb(value))
    assert await admin_state.is_admin_configured() is expected


async def test_is_admin_configured_fails_closed(monkeypatch):
    monkeypatch.setattr(admin_state, "db", _FlagDb(exc=ConnectionError("down")))
    assert await admin_state.is_admin_configured() is True
    with pytest.raises(HTTPException) as info:
        await admin_state.refuse_after_admin_configured()
    assert info.value.status_code == 410
    monkeypatch.setattr(admin_state, "db", _FlagDb(None))
    assert await admin_state.refuse_after_admin_configured() is None


async def test_probe_admin_flag(monkeypatch, markers):
    monkeypatch.setattr(admin_state, "db", _FlagDb(exc=RuntimeError("x")))
    assert await admin_state.probe_admin_flag() is None
    monkeypatch.setattr(admin_state, "db", _FlagDb({"configured": False}))
    assert await admin_state.probe_admin_flag() is False
    monkeypatch.setattr(admin_state, "db", _FlagDb("1"))
    assert await admin_state.probe_admin_flag() is True
    monkeypatch.setattr(admin_state, "db", _FlagDb(None))
    assert await admin_state.probe_admin_flag() is False
    markers["SETUP_COMPLETE_MARKER"].write_text("")
    assert await admin_state.probe_admin_flag() is None


def test_process_start_record_and_markers(markers):
    admin_state.record_admin_at_process_start(False)
    assert admin_state.admin_at_process_start() is False
    markers["SETUP_COMPLETE_MARKER"].write_text("")
    assert admin_state.household_surface_active() is False
    admin_state.forget_admin_at_process_start()
    assert admin_state.admin_at_process_start() is None
    assert admin_state.household_surface_active() is True
    with pytest.raises(HTTPException) as info:
        admin_state.refuse_when_household_active()
    assert info.value.detail["error_code"] == "GAD-SETUP-0001-410GONE"
    admin_state.record_admin_at_process_start(True)
    admin_state.forget_admin_at_process_start()
    assert admin_state.admin_at_process_start() is True
    markers["SETUP_COMPLETE_MARKER"].unlink()
    assert admin_state.household_surface_active() is False
    assert admin_state.refuse_when_household_active() is None
    assert admin_state.is_stage2_active() is False
    markers["STAGE2_MARKER_PATH"].write_text("")
    assert admin_state.is_stage2_active() is True
    assert admin_state.is_stage2_in_progress() is False
    markers["STAGE2_IN_PROGRESS_MARKER_PATH"].write_text("")
    assert admin_state.is_stage2_in_progress() is True


def test_build_privacy_context(sysconf, monkeypatch):
    monkeypatch.setattr(privacy_config, "_WARNED_KEYS", set())
    from api.infrastructure.notifications import notification_system as ns

    class Chan:
        def __init__(self, enabled):
            self.enabled = enabled

        def is_enabled(self):
            if self.enabled is None:
                raise RuntimeError("broken")
            return self.enabled

    monkeypatch.setattr(
        ns,
        "notification_manager",
        types.SimpleNamespace(
            channels={"email": Chan(True), "sms": Chan(False), "x": Chan(None)}
        ),
    )
    ctx = privacy_config.build_privacy_context()
    assert ctx["controller_name"] == "" and ctx["dpa_name"] == "UODO"
    assert ctx["recipients"] == ["email"]
    assert ctx["notifications_pii_outbound"] is False
    assert {"controller_email", "controller_name"} == privacy_config._WARNED_KEYS
    sysconf.update(
        {
            "GDPR_CONTROLLER_NAME": " ACME ",
            "GDPR_CONTROLLER_EMAIL": "dpo@acme.test",
            "ZT_NOTIFICATIONS_PII_OUT": "yes",
        }
    )
    monkeypatch.setattr(ns, "notification_manager", None)
    ctx = privacy_config.build_privacy_context()
    assert ctx["controller_name"] == "ACME"
    assert ctx["notifications_pii_outbound"] is True
    assert ctx["recipients"] == []


def test_collect_recipients_import_failure(monkeypatch):
    import builtins

    real_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
        if "notification_system" in name:
            raise ImportError("missing")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    assert privacy_config._collect_recipients() == []


def test_mac_cert_binding_keys():
    assert dbc.mac_cert_binding_key("AA:BB:CC:DD:EE:FF") == (
        "mac_cert_binding:aa:bb:cc:dd:ee:ff"
    )
    assert dbc.mac_cert_binding_key("") == "mac_cert_binding:"
    assert dbc.mac_cert_binding_cid_key("01AB") == "mac_cert_binding:cid:01ab"
    assert dbc.mac_cert_binding_cid_key("") == "mac_cert_binding:cid:"
    assert dbc.mac_from_cert_binding_key(b"mac_cert_binding:AA:BB:CC:DD:EE:FF") == (
        "aa:bb:cc:dd:ee:ff"
    )
    assert dbc.mac_from_cert_binding_key("mac_cert_binding:cid:01:02") is None
    assert dbc.mac_from_cert_binding_key("other:aa:bb:cc:dd:ee:ff") is None


class _BindingDb:
    def __init__(self, rows):
        self.rows = rows

    async def keys(self, pattern, user_context=None):
        assert pattern == "mac_cert_binding:*" and user_context is None
        return list(self.rows)

    async def get(self, key):
        return self.rows[key]


async def test_newest_and_all_macs_per_cert():
    db = _BindingDb(
        {
            "mac_cert_binding:aa:aa:aa:aa:aa:01": {
                "certificate_serial": "S1",
                "created_at": "2026-01-01",
            },
            "mac_cert_binding:aa:aa:aa:aa:aa:02": {
                "certificate_serial": "S1",
                "created_at": "2026-03-01",
            },
            "mac_cert_binding:cid:0102": {
                "certificate_serial": "S1",
                "created_at": "2027-01-01",
            },
            "mac_cert_binding:aa:aa:aa:aa:aa:03": "not-a-dict",
            "mac_cert_binding:aa:aa:aa:aa:aa:04": {"created_at": "x"},
        }
    )
    newest = await cert_macs.newest_mac_per_cert(db)
    assert newest == {"S1": ("aa:aa:aa:aa:aa:02", "2026-03-01")}
    grouped = await cert_macs.macs_per_cert(db)
    assert grouped == {
        "S1": [
            ("aa:aa:aa:aa:aa:02", "2026-03-01"),
            ("aa:aa:aa:aa:aa:01", "2026-01-01"),
        ]
    }


def test_bytes_json_roundtrip():
    payload = {"blob": b"\x00\xff", "when": datetime(2026, 1, 1, tzinfo=UTC)}
    text = json.dumps(payload, default=bytes_json.bytes_default)
    back = json.loads(text, object_hook=bytes_json.bytes_object_hook)
    assert back["blob"] == b"\x00\xff" and back["when"].startswith("2026-01-01")
    assert bytes_json.sync_values_equal({"a": b"x"}, {"a": b"x"}) is True
    assert bytes_json.sync_values_equal({"a": 1}, {"a": 2}) is False

    class Weird:
        def __repr__(self):
            return "<weird>"

    weird = {Weird(): 1}
    assert bytes_json.canonical_json(weird) == repr(weird)


def test_application_constants_units():
    assert (
        constants.UI_LOADING_TIMEOUT_MS
        == constants.EXTERNAL_HTTP_TIMEOUT_SECONDS * 1000
    )
    assert constants.SUBPROCESS_PACE_SECONDS < constants.SHORT_POLL_INTERVAL_SECONDS
    assert (
        constants.SHORT_POLL_INTERVAL_SECONDS < constants.DEFAULT_RETRY_BACKOFF_SECONDS
    )
    assert constants.WEBHOOK_TIMEOUT_SECONDS < constants.OAUTH_CLOCK_SKEW_GRACE_SECONDS


@pytest.mark.asyncio
async def test_live_certificate_mac_lookup_does_not_merge_stale_file_bindings():
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from api.core.db_utils.cert_macs import newest_mac_per_cert

    async def keys(pattern, user_context=None, **options):
        return (
            []
            if options.get("primary_only")
            else ["mac_cert_binding:aa:bb:cc:dd:ee:01"]
        )

    db = SimpleNamespace(
        keys=keys,
        get=AsyncMock(return_value={"certificate_serial": "old", "created_at": "2026"}),
    )
    assert "old" in await newest_mac_per_cert(db)
    db.get.reset_mock()
    assert await newest_mac_per_cert(db, primary_only=True) == {}
    db.get.assert_not_awaited()
