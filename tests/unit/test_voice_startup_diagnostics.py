from unittest.mock import AsyncMock

import pytest

from api.admin.routes.system_status import startup_status
from api.admin.voice.status_reads import read_status
from api.monitoring import admin_readiness
from api.monitoring.admin_readiness import AdminReadiness, ReadinessIssue
from api.startup import lifespan


async def test_startup_projects_the_same_phases_as_the_panel_api(monkeypatch):
    phases = {
        "3.5": {"status": "ok", "duration_ms": 8},
        "3.6": {"status": "failed", "error": "private path and exception"},
        "3.6b": {"status": "skipped"},
        "untrusted note": {"status": "failed"},
        "3.7": {"status": "invalid status"},
        "3.8": {"status": "failed", "duration_ms": 33},
    }
    monkeypatch.setattr(lifespan, "STARTUP_PHASES", phases)
    monkeypatch.setattr(
        lifespan,
        "STARTUP_META",
        {"completed_at": "2026-12-03T11:00:00+01:00", "yield_at_ms": 1200},
    )
    panel = await startup_status()
    answer = await read_status("get_startup_status", "pl")
    assert answer.success and panel["phases"] == phases
    assert answer.details == {
        "completed_at": "2026-12-03T10:00:00+00:00",
        "duration_ms": 1200,
        "phases": {"3.5": "ok", "3.6": "failed", "3.6b": "skipped", "3.8": "failed"},
    }
    assert "reguły filtrowania DNS" in answer.message
    assert "rozwiązywanie nazw DNS przy starcie" in answer.message
    assert "1,2 s" in answer.message
    assert "private" not in answer.model_dump_json()
    assert "untrusted" not in answer.model_dump_json()


@pytest.mark.parametrize("phases", [{}, {"3.7": {"status": "ok"}}])
async def test_startup_separates_partial_record_and_missing_evidence(
    monkeypatch, phases
):
    monkeypatch.setattr(lifespan, "STARTUP_PHASES", phases)
    monkeypatch.setattr(lifespan, "STARTUP_META", {"completed_at": "no reliable data"})
    answer = await read_status("get_startup_status", "en")
    assert answer.success is bool(phases)
    if phases:
        assert answer.details["completed_at"] is None
        assert "no recorded startup completion time" in answer.message
    else:
        assert "unavailable" in answer.message


@pytest.mark.parametrize(
    "ready, health_status, codes, expected",
    [
        (True, "unknown", (), "service health reading is unavailable"),
        (True, "degraded", ("backend_degraded",), "some services are degraded"),
        (False, "healthy", ("restart_in_progress",), "GADNET is restarting"),
        (False, "unhealthy", ("startup_phase_failed:3.5",), "admin API services"),
        (False, "healthy", ("stage_transition_pending",), "administrator certificate"),
        (False, "healthy", ("private unrecognized value",), "unclassified issue"),
    ],
)
async def test_readiness_uses_live_gate_without_showing_raw_details(
    monkeypatch, ready, health_status, codes, expected
):
    issues = [
        ReadinessIssue(
            code=code,
            blocking=not ready,
            heal="wizard",
            detail=(
                "certificate_not_installed"
                if code == "stage_transition_pending"
                else "private technical details"
            ),
        )
        for code in codes
    ]
    read = AsyncMock(
        return_value=AdminReadiness(
            ready=ready,
            health_status=health_status,
            process_pid=1,
            issues=issues,
            restart_in_progress="restart_in_progress" in codes,
            last_restart={"failed_checks": ["private check"]},
        )
    )
    monkeypatch.setattr(admin_readiness, "collect_admin_readiness", read)
    answer = await read_status("get_admin_readiness", "en")
    assert answer.success and answer.details["ready"] is ready
    assert answer.details["health_status"] == health_status
    assert expected in answer.message
    dump = answer.model_dump_json()
    assert "private" not in dump
    assert "wizard" not in dump and "process_pid" not in dump
    read.assert_awaited_once()


async def test_readiness_handles_an_unavailable_gate(monkeypatch):
    read = AsyncMock(side_effect=RuntimeError("private exception"))
    monkeypatch.setattr(admin_readiness, "collect_admin_readiness", read)
    answer = await read_status("get_admin_readiness", "pl")
    assert not answer.success and "niedostępna" in answer.message
    assert "private" not in answer.model_dump_json()
