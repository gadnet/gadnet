from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
STAGE1_SH = REPO_ROOT / "router" / "system" / "first-boot" / "first-boot-stage1.sh"
STAGE_TRACKING_SH = (
    REPO_ROOT
    / "router"
    / "system"
    / "first-boot"
    / "lib"
    / "core"
    / "stage-tracking.sh"
)


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


def test_stage1_in_progress_flag_points_to_run_gadnet() -> None:
    text = _read(STAGE1_SH)
    assert 'STAGE1_IN_PROGRESS_FLAG="/run/gadnet/.stage1-in-progress"' in text, (
        "STAGE1_IN_PROGRESS_FLAG must point to /run/gadnet/ (tmpfs everywhere) "
        "so SIGKILL / hard-cycle leaves no debris (Round 6 audit S1-HIGH-02)"
    )


def test_stage1_legacy_etc_gadnet_flag_path_is_gone() -> None:
    text = _read(STAGE1_SH)
    assert (
        'STAGE1_IN_PROGRESS_FLAG="/etc/gadnet/.stage1-in-progress"' not in text
    ), "Round 6 removed the legacy /etc/gadnet/ assignment"


def test_stage1_failed_flag_declared() -> None:
    text = _read(STAGE1_SH)
    assert (
        'STAGE1_FAILED_FLAG="/etc/gadnet/.stage1-failed"' in text
    ), "Round 6 declares STAGE1_FAILED_FLAG=/etc/gadnet/.stage1-failed"


def test_exit_trap_clears_failed_flag_on_completion() -> None:
    text = _read(STAGE1_SH)
    assert (
        '[ -f "$STAGE1_COMPLETED_FLAG" ] && rm -f "$STAGE1_FAILED_FLAG"' in text
    ), "EXIT trap must clear STAGE1_FAILED_FLAG only when STAGE1_COMPLETED_FLAG exists"


def test_stage_tracking_uses_run_gadnet_for_stage1_fallback() -> None:
    text = _read(STAGE_TRACKING_SH)
    assert '"${STAGE1_IN_PROGRESS_FLAG:-/run/gadnet/.stage1-in-progress}"' in text, (
        "stage-tracking.sh Stage 1 in-progress fallback must point to "
        "/run/gadnet/ (Round 6 cascade fix)"
    )
    assert (
        '"${STAGE1_IN_PROGRESS_FLAG:-/etc/gadnet/.stage1-in-progress}"' not in text
    ), "Round 6 cascaded the /run/gadnet/ fallback into stage-tracking.sh"
