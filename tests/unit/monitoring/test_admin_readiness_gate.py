from __future__ import annotations

import json
import threading
from unittest.mock import AsyncMock, patch

import pytest
from starlette.requests import Request

from api.core import admin_state
from api.monitoring import admin_readiness, health_check

_HEALTHY = {
    "status": "healthy",
    "degraded_subsystems": [],
    "services": {
        "firewall": {"status": "healthy"},
        "zone_manager": {"status": "healthy"},
    },
}


def _db_get(values: dict):
    async def _get(key, *args, **kwargs):
        return values.get(key)

    return _get


@pytest.fixture
def world():
    values: dict = {
        "system:admin_configured": {"configured": True, "username": "owner"}
    }
    snapshot = {"value": dict(_HEALTHY)}
    previous = admin_state.admin_at_process_start()
    admin_state.record_admin_at_process_start(False)

    async def _snapshot(**_kwargs):
        return snapshot["value"]

    with (
        patch("api.core.database.db.get", side_effect=_db_get(values)),
        patch.object(admin_state, "is_admin_configured", AsyncMock(return_value=True)),
        patch.object(health_check, "collect_health_snapshot", side_effect=_snapshot),
        patch.object(health_check, "read_last_restart_verdict", return_value=None),
        patch(
            "api.registration.certificate.core_routes."
            "_certificate_serial_missing_keystore_proof",
            AsyncMock(return_value=None),
        ),
        patch("api.startup.lifespan.STARTUP_PHASES", {}),
    ):
        yield {"values": values, "snapshot": snapshot}
    admin_state._ADMIN_AT_PROCESS_START = previous


def _codes(readiness):
    return {i.code: i for i in readiness.issues}


async def test_restart_verdict_read_runs_off_event_loop(world):
    event_thread = threading.get_ident()
    threads = []

    def verdict():
        threads.append(threading.get_ident())

    with patch.object(health_check, "read_last_restart_verdict", side_effect=verdict):
        await admin_readiness.collect_admin_readiness()
    assert threads and all(t != event_thread for t in threads)


@pytest.mark.asyncio
async def test_stage1_process_with_admin_is_blocking_and_heals_by_finalize(world):
    r = await admin_readiness.collect_admin_readiness()
    assert r.ready is False
    issue = _codes(r)["stage_transition_pending"]
    assert issue.blocking and issue.heal == "finalize"


@pytest.mark.asyncio
async def test_process_started_with_admin_is_ready(world):
    admin_state.record_admin_at_process_start(True)
    r = await admin_readiness.collect_admin_readiness()
    assert r.ready is True
    assert r.issues == []


@pytest.mark.asyncio
async def test_unrecorded_start_state_never_blocks(world):
    admin_state._ADMIN_AT_PROCESS_START = None
    r = await admin_readiness.collect_admin_readiness()
    assert "stage_transition_pending" not in _codes(r)


@pytest.mark.asyncio
async def test_certificate_not_in_keystore_sends_to_wizard_not_restart(world):
    with patch(
        "api.registration.certificate.core_routes."
        "_certificate_serial_missing_keystore_proof",
        AsyncMock(return_value="ab12"),
    ):
        r = await admin_readiness.collect_admin_readiness()
    issue = _codes(r)["stage_transition_pending"]
    assert issue.heal == "wizard"
    assert issue.detail == "certificate_not_installed"


@pytest.mark.asyncio
async def test_restart_in_flight_blocks_without_asking_for_another(world):
    world["values"]["restart:in_progress"] = "4242"
    r = await admin_readiness.collect_admin_readiness()
    codes = _codes(r)
    assert codes["restart_in_progress"].heal == "none"
    assert "stage_transition_pending" not in codes


@pytest.mark.asyncio
async def test_zone_init_error_blocks_and_degraded_does_not(world):
    admin_state.record_admin_at_process_start(True)
    world["snapshot"]["value"] = {
        "status": "degraded",
        "degraded_subsystems": ["network_monitor=stopped"],
        "services": {"zone_manager": {"status": "degraded", "init_error": "boom"}},
    }
    codes = _codes(await admin_readiness.collect_admin_readiness())
    assert codes["zone_manager_init_failed"].blocking
    assert codes["zone_manager_init_failed"].heal == "restart"
    assert codes["backend_degraded"].blocking is False


@pytest.mark.asyncio
async def test_degraded_alone_still_opens_the_dashboard(world):
    admin_state.record_admin_at_process_start(True)
    world["snapshot"]["value"] = {
        "status": "degraded",
        "degraded_subsystems": ["backups=stopped"],
        "services": {},
    }
    assert (await admin_readiness.collect_admin_readiness()).ready is True


async def test_multiple_health_and_startup_failures_keep_their_order(world):
    admin_state.record_admin_at_process_start(True)
    world["snapshot"]["value"] = {
        "status": "unhealthy",
        "degraded_subsystems": ["database=unhealthy"],
        "services": {
            "zone_manager": {"init_error": "zones unavailable"},
            "firewall": {"init_error": "firewall unavailable"},
        },
    }
    phases = {
        "3.5": {"status": "failed", "error": "critical startup"},
        "7": {"status": "failed", "error": "optional startup"},
        "8": {"status": "ok"},
    }
    with patch("api.startup.lifespan.STARTUP_PHASES", phases):
        result = await admin_readiness.collect_admin_readiness()
    assert result.ready is False
    assert [issue.code for issue in result.issues] == [
        "zone_manager_init_failed",
        "firewall_init_failed",
        "backend_unhealthy",
        "startup_phase_failed:3.5",
        "startup_phase_failed:7",
    ]
    assert [issue.blocking for issue in result.issues] == [
        True,
        True,
        True,
        True,
        False,
    ]
    assert result.issues[-1].heal == "none"
    assert result.issues[-2].heal == "restart"


async def test_bad_later_probe_record_keeps_earlier_blocker(world):
    admin_state.record_admin_at_process_start(True)
    world["snapshot"]["value"] = {
        "status": "unhealthy",
        "degraded_subsystems": ["firewall=unhealthy"],
        "services": {
            "zone_manager": {"init_error": "zones unavailable"},
            "firewall": [],
        },
    }
    result = await admin_readiness.collect_admin_readiness()
    assert result.ready is False
    assert result.health_status == "unknown"
    assert result.degraded_subsystems == ["firewall=unhealthy"]
    assert _codes(result)["zone_manager_init_failed"].blocking


def test_restart_verdict_names_failed_checks(tmp_path):
    log = tmp_path / "restart.log"
    sep = "=" * 46
    log.write_text(
        f"{sep}\n[t] start\n{sep}\n[t] WARNING: RESTART COMPLETED WITH ISSUES\n"
        "[t]   gadnet_start_rc=0 health_passed=1 dns_ready=1 redis_ready=1 "
        "certs_ready=1 health_fully_ready=0 zones_ready=0 permit_cleared=1\n"
        f"{sep}\n"
    )
    verdict = health_check.read_last_restart_verdict(str(log))
    assert verdict["with_issues"] is True
    assert verdict["failed_checks"] == ["health_fully_ready", "zones_ready"]


def _request(query: bytes = b"") -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/admin/",
            "query_string": query,
            "headers": [(b"host", b"setup.gadnet")],
            "scheme": "https",
            "server": ("setup.gadnet", 443),
        }
    )


@pytest.mark.asyncio
async def test_gate_renders_the_real_interstitial_with_503(world):
    from api.admin import pwa

    resp = await pwa._admin_not_ready_response(_request())
    assert resp is not None
    assert resp.status_code == 503
    assert resp.headers["cache-control"] == "no-store"
    html = resp.body.decode()
    assert "admin-not-ready.js" in html
    assert ">stage_transition_pending<" not in html
    start = html.index('id="readiness-data"')
    payload = html[html.index(">", start) + 1 : html.index("</script>", start)]
    assert json.loads(payload)["ready"] is False
    start = html.index('id="readiness-i18n"')
    payload = html[html.index(">", start) + 1 : html.index("</script>", start)]
    assert "stage_transition_pending" in json.loads(payload)["titles"]


@pytest.mark.asyncio
async def test_gate_force_param_skips(world):
    from api.admin import pwa

    assert await pwa._admin_not_ready_response(_request(b"force=1")) is None


@pytest.mark.asyncio
async def test_gate_fails_open_when_the_probe_raises():
    from api.admin import pwa

    with patch.object(
        admin_readiness,
        "collect_admin_readiness",
        AsyncMock(side_effect=RuntimeError("redis gone")),
    ):
        assert await pwa._admin_not_ready_response(_request()) is None


@pytest.mark.asyncio
async def test_autoheal_claims_are_capped(world):
    from api.admin.routes import system_status

    counter = {"n": 0}

    async def _incr(key, amount=1):
        counter["n"] += amount
        return counter["n"]

    with (
        patch("api.core.database.db.incr", side_effect=_incr),
        patch("api.core.database.db.expire", AsyncMock(return_value=True)),
    ):
        first = await system_status.claim_autoheal()
        second = await system_status.claim_autoheal()
        third = await system_status.claim_autoheal()
    assert first.allowed and first.heal == "finalize"
    assert second.allowed
    assert third.status_code == 429
    assert json.loads(third.body)["allowed"] is False


@pytest.mark.asyncio
async def test_autoheal_refused_while_ready(world):
    from api.admin.routes import system_status

    admin_state.record_admin_at_process_start(True)
    with patch("api.core.database.db.incr", AsyncMock()) as incr:
        claim = await system_status.claim_autoheal()
    assert claim.allowed is False and claim.heal == "none"
    incr.assert_not_called()


@pytest.mark.asyncio
async def test_heartbeat_alone_means_restarting(world):
    world["values"]["restart:heartbeat"] = "19701"
    r = await admin_readiness.collect_admin_readiness()
    codes = _codes(r)
    assert r.restart_in_progress is True
    assert codes["restart_in_progress"].heal == "none"
    assert "stage_transition_pending" not in codes


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "lock, heartbeat",
    [(None, None), ("4242", None), (None, "19701"), ("4242", "19701")],
)
async def test_gate_and_restart_status_agree(world, lock, heartbeat):
    world["values"]["restart:in_progress"] = lock
    world["values"]["restart:heartbeat"] = heartbeat
    probe = await health_check._read_restart_in_progress()
    gate = await admin_readiness.collect_admin_readiness()
    assert gate.restart_in_progress is probe
    assert probe is bool(lock or heartbeat)


def test_reassert_forgets_a_recorded_false(world):
    admin_state.record_admin_at_process_start(False)
    admin_state.forget_admin_at_process_start()
    assert admin_state.admin_at_process_start() is None
