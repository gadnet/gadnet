from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.registration.certificate.core_routes as _core_routes
from api.registration.certificate.core_routes import router

_RESTART_SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "router"
    / "scripts"
    / "service"
    / "gadnet-restart.sh"
)


@pytest.fixture(autouse=True)
def stub_restart_lock():
    fake_db = MagicMock()
    fake_db.get = AsyncMock(return_value=None)
    with patch.object(_core_routes, "db", fake_db):
        yield fake_db


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_service_restarting_page_renders_200():
    resp = _client().get("/service-restarting")
    assert resp.status_code == 200, (
        f"expected 200, got {resp.status_code} — the route likely dropped "
        f"'config' from the template context again (UndefinedError)."
    )
    assert "Service Restarting</title>" in resp.text
    assert "GADNET" in resp.text


def test_waiting_page_embeds_old_pid_and_wait_budget():
    text = _client().get("/service-restarting").text
    assert "const oldPid =" in text
    assert "const maxWaitSeconds =" in text


def test_waiting_page_gate_requires_new_instance_and_full_ready():
    text = _client().get("/service-restarting").text
    assert (
        "if (instanceProven && lockReleased && pidStable && redirectReady) {" in text
    ), (
        "the handover gate must require all four conditions — redirect_ready "
        "alone is satisfiable by the old process still draining on :8443."
    )
    assert "restartStatus.redirect_ready" in text
    assert "fullyReady = !!restartStatus.success" not in text, (
        "redirect must gate on redirect_ready, not success — requiring "
        "health=='healthy' pins the redirect open while a degraded monitor "
        "lingers, even though admin.gadnet is already usable."
    )
    assert "confirmGraceAttempts" not in text, (
        "the ~10s sustained-200 grace redirect is back — the old draining "
        "server can satisfy it before the new instance is up."
    )
    assert "restartStatus.restart_completed" not in text, (
        "redirect must not trust restart_completed alone — a stale success "
        "block in the append-only restart.log matches before this restart ends."
    )


def test_ready_page_navigates_to_admin_and_leaves_manual_fallback():
    text = _client().get("/service-restarting").text
    gate = "if (instanceProven && lockReleased && pidStable && redirectReady) {"
    assert f"{gate}\n                redirectToAdmin();" in text
    handover = text.split("function redirectToAdmin() {", 1)[1].split("\n    }", 1)[0]
    assert "window.location.href = targetUrl;" in handover
    assert "setTimeout(showAdminAccessOptions, NAVIGATION_GRACE_MS);" in handover
    assert "fetch(" not in handover
    assert "manifest.json" not in text.split("<script", 1)[1]


def test_waiting_page_copy_applies_to_passkeys_and_certificates():
    text = _client().get("/service-restarting").text
    assert "Admin Configuration Complete" in text
    assert "Your admin certificate is now" not in text


def test_waiting_page_debounces_sawdown_and_keeps_pid_gate():
    text = _client().get("/service-restarting").text
    assert "let downStreak = 0;" in text
    assert "downStreak++;" in text
    assert "if (downStreak >= 2)" in text
    assert "const pidConfirmed = !!(oldPid && newPid && newPid !== oldPid);" in text


def test_sawdown_alone_never_proves_the_new_instance():
    text = _client().get("/service-restarting").text
    assert "const instanceProven = pidConfirmed || !restartWasInFlightAtRender;" in text
    assert "sawDown" not in text.split("const instanceProven")[1].split("\n")[0]
    assert (
        "const worthProbing = pidConfirmed || sawDown || !restartWasInFlightAtRender;"
        in text
    )
    gate = "if (instanceProven && lockReleased && pidStable && redirectReady) {"
    assert gate in text
    assert "sawDown" not in gate


def test_handover_requires_released_restart_lock():
    text = _client().get("/service-restarting").text
    assert "if (typeof restartStatus.restart_in_progress === 'boolean') {" in text
    assert "restartInProgress = restartStatus.restart_in_progress;" in text
    assert "lockReleased = !restartInProgress;" in text
    assert "const restartWasInFlightAtRender =" in text
    assert "let restartInProgress = restartWasInFlightAtRender;" in text


def test_handover_requires_stable_pid():
    text = _client().get("/service-restarting").text
    assert "let stablePidStreak = 0;" in text
    assert "stablePidStreak++;" in text
    assert "stablePidStreak = 1;" in text
    assert "const pidStable = stablePidStreak >= requiredPidStreak;" in text
    assert "stablePidStreak = 0;" in text


def test_reloaded_page_needs_no_pid_change_or_stability_wait():
    text = _client().get("/service-restarting").text
    assert "const requiredPidStreak = restartWasInFlightAtRender ? 3 : 1;" in text
    assert "const instanceProven = pidConfirmed || !restartWasInFlightAtRender;" in text


def test_waiting_page_carries_restart_in_progress_flag():
    text = _client().get("/service-restarting").text
    assert "const restartWasInFlightAtRender = false;" in text


def test_waiting_page_reflects_lock_when_held(stub_restart_lock):
    stub_restart_lock.get.return_value = "12345"
    text = _client().get("/service-restarting").text
    assert "const restartWasInFlightAtRender = true;" in text


def test_waiting_page_gate_drops_internet_ready():
    text = _client().get("/service-restarting").text
    assert "redirectReady = !!restartStatus.redirect_ready;" in text
    assert "internetPending = redirectReady && !internetReady;" in text
    gate = "if (instanceProven && lockReleased && pidStable && redirectReady) {"
    assert gate in text
    assert "internet" not in gate.lower(), (
        "the client must not re-gate the redirect on internet_ready — mirror the "
        "server's redirect_ready which excludes it."
    )


def test_waiting_page_already_up_fast_path():
    text = _client().get("/service-restarting").text
    assert "const instanceProven = pidConfirmed || !restartWasInFlightAtRender;" in text
    assert "redirectToAdmin();" in text


def test_restart_script_rotates_log_and_clears_stale_zones_ready():
    script = _RESTART_SCRIPT.read_text(encoding="utf-8")
    assert 'mv -f "$LOG" "$LOG.prev"' in script
    assert "DEL setup:zones_ready" in script
    assert script.index("DEL setup:zones_ready") < script.index(
        "PHASE 6E: Verifying setup:zones_ready"
    )
    assert "\r" not in script, "gadnet-restart.sh must stay LF-only"


_SEP = "=" * 46
_LOG_OK = (
    f"preamble\n{_SEP}\n"
    "RESTART COMPLETED SUCCESSFULLY\nSERVICES_READY: All checks passed\n"
    f"{_SEP}\n"
)


async def _probe_with_health(health_status: str):
    import api.monitoring.health_check as hc

    with (
        patch.object(hc, "_read_restart_log_tail", return_value=_LOG_OK),
        patch.object(hc, "_check_dns_resolution", AsyncMock(return_value=True)),
        patch.object(hc, "_check_redis_ping", AsyncMock(return_value=True)),
        patch.object(hc, "_check_certificate_files", return_value=True),
        patch.object(hc, "_read_restart_in_progress", AsyncMock(return_value=False)),
        patch.object(
            hc,
            "_get_health_status_detail",
            AsyncMock(
                return_value=(
                    health_status,
                    [] if health_status == "healthy" else ["network_monitor"],
                )
            ),
        ),
    ):
        return await hc.get_restart_status()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "health_status, want_redirect, want_success",
    [
        ("degraded", True, False),
        ("healthy", True, True),
        ("unhealthy", False, False),
    ],
)
async def test_redirect_ready_tolerates_degraded_but_blocks_unhealthy(
    health_status, want_redirect, want_success
):
    resp = await _probe_with_health(health_status)
    assert (
        resp.redirect_ready is want_redirect
    ), f"health={health_status}: redirect_ready should be {want_redirect}"
    assert (
        resp.success is want_success
    ), f"health={health_status}: success should be {want_success}"


@pytest.mark.asyncio
@pytest.mark.parametrize("egress_up", [True, False])
async def test_internet_ready_gates_success_not_redirect(egress_up):
    import api.monitoring.health_check as hc

    with (
        patch.object(hc, "_read_restart_log_tail", return_value=_LOG_OK),
        patch.object(hc, "_check_dns_resolution", AsyncMock(return_value=True)),
        patch.object(hc, "_check_redis_ping", AsyncMock(return_value=True)),
        patch.object(hc, "_check_certificate_files", return_value=True),
        patch.object(
            hc, "_get_health_status_detail", AsyncMock(return_value=("healthy", []))
        ),
        patch.object(hc, "_read_restart_in_progress", AsyncMock(return_value=False)),
        patch.object(hc, "_check_internet_egress", AsyncMock(return_value=egress_up)),
    ):
        resp = await hc.get_restart_status()

    assert resp.internet_ready is egress_up
    assert resp.redirect_ready is True
    assert resp.success is egress_up


@pytest.mark.asyncio
@pytest.mark.parametrize("lock_held", [True, False])
async def test_handover_ready_requires_released_restart_lock(lock_held):
    import api.monitoring.health_check as hc

    with (
        patch.object(hc, "_read_restart_log_tail", return_value=_LOG_OK),
        patch.object(hc, "_check_dns_resolution", AsyncMock(return_value=True)),
        patch.object(hc, "_check_redis_ping", AsyncMock(return_value=True)),
        patch.object(hc, "_check_certificate_files", return_value=True),
        patch.object(
            hc, "_get_health_status_detail", AsyncMock(return_value=("healthy", []))
        ),
        patch.object(hc, "_check_internet_egress", AsyncMock(return_value=True)),
        patch.object(
            hc, "_read_restart_in_progress", AsyncMock(return_value=lock_held)
        ),
    ):
        resp = await hc.get_restart_status()

    assert resp.restart_in_progress is lock_held
    assert resp.redirect_ready is True
    assert resp.handover_ready is (not lock_held)
    if lock_held:
        assert "Restart still in progress" in resp.message


@pytest.mark.asyncio
async def test_restart_status_echoes_startup_pid():
    import api.monitoring.health_check as hc

    resp = await _probe_with_health("healthy")
    assert resp.startup_pid == hc.STARTUP_PID
    assert resp.startup_pid > 0


@pytest.mark.asyncio
async def test_restart_lock_read_failure_fails_safe_to_in_progress():
    import api.monitoring.health_check as hc

    broken_db = MagicMock()
    broken_db.get = AsyncMock(side_effect=RuntimeError("redis down"))
    with patch("api.core.database.db", broken_db):
        assert await hc._read_restart_in_progress() is True
