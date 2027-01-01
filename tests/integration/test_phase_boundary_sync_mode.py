from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
FIRST_BOOT = REPO_ROOT / "router" / "system" / "first-boot"
CONSOLE_SH = FIRST_BOOT / "lib" / "core" / "console.sh"
STAGE1_SH = FIRST_BOOT / "first-boot-stage1.sh"


def _phase_complete_body() -> str:
    text = CONSOLE_SH.read_text(encoding="utf-8")
    start = text.index("phase_complete() {")
    end = text.index("phase_start() {", start)
    return text[start:end]


def test_phase_complete_is_fast_only_behind_a_live_worker_guard() -> None:
    body = _phase_complete_body()
    fast = 'sync_logs_immediate "phase_${phase}_complete" "fast"'
    full = 'sync_logs_immediate "phase_${phase}_complete" "full"'
    assert fast in body and full in body
    guard = re.search(
        r'\[ -n "\$\{BACKGROUND_SYNC_PID:-\}" \] && kill -0 "\$BACKGROUND_SYNC_PID"',
        body,
    )
    assert guard, "fast mode must be gated on a live background worker"
    assert guard.start() < body.index(fast) < body.index(full), (
        "expected: guard, then the fast call in the if-branch, then the full "
        "call in the else-branch"
    )


def test_pre_phase_breadcrumbs_no_longer_force_full() -> None:
    text = STAGE1_SH.read_text(encoding="utf-8")
    for ctx in ("pre_phase4", "pre_phase9_network"):
        assert f'sync_logs_immediate "{ctx}" "full"' not in text
        assert f'sync_logs_immediate "{ctx}"' in text


def test_phase10_boundaries_keep_full_sync() -> None:
    text = STAGE1_SH.read_text(encoding="utf-8")
    for ctx in ("phase9_to_10_boundary", "pre_phase10_redis"):
        assert f'sync_logs_immediate "{ctx}" "full"' in text
