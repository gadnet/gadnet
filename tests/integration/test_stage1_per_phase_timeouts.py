from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SYSTEM_CONF = REPO_ROOT / "config" / "system.conf"
STAGE1_SH = REPO_ROOT / "router" / "system" / "first-boot" / "first-boot-stage1.sh"


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


def test_system_conf_declares_per_phase_timeout_array() -> None:
    text = _read(SYSTEM_CONF)
    assert (
        "export STAGE1_PHASE_TIMEOUTS=" in text
    ), "system.conf must declare STAGE1_PHASE_TIMEOUTS (15 comma-separated values)"
    assert (
        "export STAGE1_PHASE_TIMEOUT_SECONDS_DEFAULT=" in text
    ), "system.conf must declare STAGE1_PHASE_TIMEOUT_SECONDS_DEFAULT as fallback"


def test_per_phase_timeout_array_has_15_values() -> None:
    text = _read(SYSTEM_CONF)
    m = re.search(r'export STAGE1_PHASE_TIMEOUTS="([^"]+)"', text)
    assert m is not None, "STAGE1_PHASE_TIMEOUTS assignment not found"
    values = m.group(1).split(",")
    assert (
        len(values) == 15
    ), f"STAGE1_PHASE_TIMEOUTS must have exactly 15 values (one per phase); got {len(values)}"
    for i, v in enumerate(values, 1):
        assert (
            v.isdigit() and int(v) > 0
        ), f"Phase {i} budget must be a positive integer; got {v!r}"


def test_stage1_defines_run_phase_helper() -> None:
    text = _read(STAGE1_SH)
    assert (
        "_run_phase()" in text
    ), "first-boot-stage1.sh must define _run_phase helper (parent-shell watchdog)"
    assert (
        "_phase_timeout()" in text
    ), "first-boot-stage1.sh must define _phase_timeout helper"
    assert "gadnet-phase-watchdog" in text, (
        "_run_phase must spawn its watchdog with argv0=gadnet-phase-watchdog "
        "so it does NOT false-positive on pgrep -f first-boot-stage1.sh"
    )


def test_stage1_wraps_phases_1_through_9_except_10() -> None:
    text = _read(STAGE1_SH)
    for n in (1, 2, 3, 4, 5, 6, 7, 9, 11, 13, 14, 15):
        assert (
            f"_run_phase {n} " in text
        ), f"Phase {n} must be wrapped via _run_phase (audit S1-MED-01)"
    assert (
        "_run_phase 12 create_openrc_service" in text
    ), "Phase 12 first sub-step (create_openrc_service) must arm the watchdog"


def test_stage1_phase10_intentionally_escapes_wrapper() -> None:
    text = _read(STAGE1_SH)
    assert "Phase 10: intentionally does NOT use _run_phase" in text, (
        "Phase 10 must carry the explanatory comment naming the reason "
        "(GADNET_REDIS_TEMP_FILE export + UART mirror)"
    )
    assert (
        "GADNET_REDIS_TEMP_FILE" in text
    ), "Phase 10 comment must cite GADNET_REDIS_TEMP_FILE as the reason"
    assert (
        "_run_phase 10 setup_redis" not in text
    ), "Phase 10 must NOT use _run_phase — see in-script comment for why"


def test_stage1_phase8_noop_wrapped_with_true() -> None:
    text = _read(STAGE1_SH)
    assert (
        "_run_phase 8 true" in text
    ), "Phase 8 no-op must wrap `true` via _run_phase for loop uniformity"
