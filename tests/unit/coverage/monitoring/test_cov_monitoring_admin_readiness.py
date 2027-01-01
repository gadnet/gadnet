from __future__ import annotations

import pytest
from _cov_monitoring_helpers import FakeKV

from api.core import admin_state
from api.core import database as core_database
from api.monitoring import admin_readiness as ar
from api.monitoring import health_check as hc
from api.registration.certificate import core_routes
from api.startup import lifespan


@pytest.fixture
def env(monkeypatch):
    kv = FakeKV()
    monkeypatch.setattr(core_database, "db", kv)
    st = {
        "admin": True,
        "at_start": True,
        "restart": False,
        "snapshot": {
            "status": "healthy",
            "degraded_subsystems": [],
            "services": {},
        },
        "verdict": None,
        "serial": None,
        "phases": {},
        "kv": kv,
    }

    async def _admin():
        return st["admin"]

    async def _restart():
        if isinstance(st["restart"], BaseException):
            raise st["restart"]
        return st["restart"]

    async def _snapshot(**kw):
        assert kw == {"include_network": False}
        if isinstance(st["snapshot"], BaseException):
            raise st["snapshot"]
        return st["snapshot"]

    async def _serial(username):
        st["serial_for"] = username
        if isinstance(st["serial"], BaseException):
            raise st["serial"]
        return st["serial"]

    monkeypatch.setattr(admin_state, "is_admin_configured", _admin)
    monkeypatch.setattr(admin_state, "admin_at_process_start", lambda: st["at_start"])
    monkeypatch.setattr(hc, "_read_restart_in_progress", _restart)
    monkeypatch.setattr(hc, "collect_health_snapshot", _snapshot)
    monkeypatch.setattr(hc, "read_last_restart_verdict", lambda: st["verdict"])
    monkeypatch.setattr(
        core_routes, "_certificate_serial_missing_keystore_proof", _serial
    )
    monkeypatch.setattr(lifespan, "STARTUP_PHASES", st["phases"])
    return st


def _codes(r):
    return {i.code: i for i in r.issues}


async def test_ready_when_everything_is_fine(env):
    r = await ar.collect_admin_readiness()
    assert r.ready and r.issues == [] and r.health_status == "healthy"
    assert r.process_pid > 0


async def test_restart_in_progress_blocks_and_hides_stage_transition(env):
    env["restart"] = True
    env["at_start"] = False
    r = await ar.collect_admin_readiness()
    assert not r.ready and r.restart_in_progress
    assert set(_codes(r)) == {"restart_in_progress"}


async def test_restart_read_error_is_not_in_progress(env):
    env["restart"] = RuntimeError("x")
    r = await ar.collect_admin_readiness()
    assert r.ready and not r.restart_in_progress


async def test_stage_transition_pending_heals_by_finalize(env):
    env["at_start"] = False
    env["kv"].data["system:admin_configured"] = {"username": "alice"}
    r = await ar.collect_admin_readiness()
    issue = _codes(r)["stage_transition_pending"]
    assert issue.blocking and issue.heal == "finalize" and issue.detail is None
    assert env["serial_for"] == "alice"


async def test_stage_transition_sends_cert_admin_back_to_wizard(env):
    env["at_start"] = False
    env["kv"].data["system:admin_configured"] = {"username": "alice"}
    env["serial"] = "0A1B"
    issue = _codes(await ar.collect_admin_readiness())["stage_transition_pending"]
    assert issue.heal == "wizard" and issue.detail == "certificate_not_installed"


async def test_stage_transition_keystore_lookup_failure_falls_back(env):
    env["at_start"] = False
    env["kv"].data["system:admin_configured"] = {"username": "alice"}
    env["serial"] = RuntimeError("redis")
    issue = _codes(await ar.collect_admin_readiness())["stage_transition_pending"]
    assert issue.heal == "finalize"


async def test_admin_username_shapes(env):
    assert await ar._admin_username() is None
    env["kv"].data["system:admin_configured"] = "true"
    assert await ar._admin_username() is None
    env["kv"].data["system:admin_configured"] = {"username": ""}
    assert await ar._admin_username() is None
    env["kv"].fail = True
    assert await ar._admin_username() is None


async def test_finalize_incomplete_flag(env):
    env["kv"].data["setup:finalize_incomplete"] = "1"
    issue = _codes(await ar.collect_admin_readiness())["finalize_incomplete"]
    assert issue.blocking and issue.heal == "finalize"


async def test_finalize_flag_read_error_is_ignored(env):
    env["kv"].fail = True
    r = await ar.collect_admin_readiness()
    assert "finalize_incomplete" not in _codes(r)


async def test_init_errors_and_unhealthy_backend(env):
    env["snapshot"] = {
        "status": "unhealthy",
        "degraded_subsystems": ["database=unhealthy"],
        "services": {
            "zone_manager": {"init_error": "z" * 400},
            "firewall": {"init_error": "chain"},
        },
    }
    codes = _codes(await ar.collect_admin_readiness())
    assert codes["zone_manager_init_failed"].heal == "restart"
    assert len(codes["zone_manager_init_failed"].detail) == 300
    assert codes["firewall_init_failed"].detail == "chain"
    assert codes["backend_unhealthy"].detail == "database=unhealthy"


async def test_degraded_backend_is_not_blocking(env):
    env["snapshot"] = {"status": "degraded", "degraded_subsystems": []}
    r = await ar.collect_admin_readiness()
    assert r.ready
    issue = _codes(r)["backend_degraded"]
    assert not issue.blocking and issue.detail is None


async def test_topology_recovery_does_not_block_admin_dashboard(env):
    env["snapshot"] = {
        "status": "degraded",
        "degraded_subsystems": ["zone_manager=degraded"],
        "services": {
            "zone_manager": {"status": "degraded", "topology_recovery_required": True}
        },
    }
    r = await ar.collect_admin_readiness()
    assert r.ready
    issue = _codes(r)["backend_degraded"]
    assert not issue.blocking
    assert issue.detail == "zone_manager=degraded"


async def test_snapshot_failure_reports_unknown(env):
    env["snapshot"] = RuntimeError("x")
    r = await ar.collect_admin_readiness()
    assert r.health_status == "unknown" and r.ready


async def test_failed_startup_phases(env):
    env["phases"].update(
        {
            "3.5": {"status": "failed", "error": "auth init"},
            "7": {"status": "failed"},
            "1": {"status": "ok"},
        }
    )
    r = await ar.collect_admin_readiness()
    codes = _codes(r)
    assert codes["startup_phase_failed:3.5"].blocking
    assert codes["startup_phase_failed:3.5"].heal == "restart"
    assert not codes["startup_phase_failed:7"].blocking
    assert codes["startup_phase_failed:7"].detail is None
    assert "startup_phase_failed:1" not in codes
    assert not r.ready


async def test_startup_phases_unreadable(env, monkeypatch):
    class _Boom:
        def items(self):
            raise RuntimeError("x")

    monkeypatch.setattr(lifespan, "STARTUP_PHASES", _Boom())
    assert (await ar.collect_admin_readiness()).ready


async def test_last_restart_with_issues(env):
    env["verdict"] = {"with_issues": True, "failed_checks": ["dns", "health"]}
    r = await ar.collect_admin_readiness()
    issue = _codes(r)["last_restart_with_issues"]
    assert not issue.blocking and issue.detail == "dns, health"
    assert r.last_restart == env["verdict"]
    env["verdict"] = {"with_issues": True, "failed_checks": []}
    issue = _codes(await ar.collect_admin_readiness())["last_restart_with_issues"]
    assert issue.detail is None
