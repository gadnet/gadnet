from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CONSOLE_SH = (
    REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "core" / "console.sh"
)


def _read() -> str:
    return CONSOLE_SH.read_text(encoding="utf-8", errors="replace")


def test_phase_start_emits_timing_breadcrumb() -> None:
    text = _read()
    assert (
        'log "INFO" "PHASE_TIMING phase=${phase} stage=${stage} event=start start_ts=${PHASE_START_TIME} elapsed_since_stage_start=${elapsed_since_stage_start}"'
        in text
    ), "phase_start must log a structured PHASE_TIMING breadcrumb"


def test_phase_complete_emits_timing_breadcrumb() -> None:
    text = _read()
    assert (
        'log "INFO" "PHASE_TIMING phase=${phase} stage=${stage} event=complete elapsed_in_phase=${elapsed_in_phase} elapsed_since_stage_start=${elapsed_since_stage_start} end_ts=${end_time}"'
        in text
    ), "phase_complete must log a structured PHASE_TIMING breadcrumb"


def test_stage_start_epoch_set_once_per_stage() -> None:
    text = _read()
    assert (
        ': "${STAGE_START_EPOCH:=$PHASE_START_TIME}"' in text
    ), "STAGE_START_EPOCH must initialise once via := default-assign"


def test_phase_complete_calculates_both_intervals() -> None:
    text = _read()
    assert "elapsed_in_phase=$((end_mono - PHASE_START_MONO))" in text
    assert "elapsed_since_stage_start=$((end_mono - STAGE_START_MONO))" in text
    assert "end_mono=$(_monotonic_seconds)" in text


def test_phase_start_calculates_elapsed_since_stage_start() -> None:
    text = _read()
    assert (
        "local elapsed_since_stage_start=$((PHASE_START_MONO - STAGE_START_MONO))"
        in text
    )
    assert ': "${STAGE_START_MONO:=$PHASE_START_MONO}"' in text
