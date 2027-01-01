from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
RESTART_SH = (
    REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "stages" / "restart.sh"
)
REDIS_SH = REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "apps" / "redis.sh"


def _lines() -> list[str]:
    return RESTART_SH.read_text(encoding="utf-8", errors="replace").splitlines()


def _first(lines: list[str], needle: str, start: int = 0) -> int | None:
    for i in range(start, len(lines)):
        if needle in lines[i] and not lines[i].lstrip().startswith("#"):
            return i
    return None


def test_pause_precedes_the_final_commit_and_resume_follows_it() -> None:
    lines = _lines()
    pause = _first(lines, "[LBU] paused bg-sync")
    assert pause is not None, "restart.sh must pause bg-sync before the commit"
    commit = _first(lines, "lbu commit -d", pause)
    assert commit is not None, "the final `lbu commit -d` must follow the pause"
    resume = _first(lines, "start_background_log_sync 30", commit)
    assert resume is not None, "bg-sync must resume at 30s after the commit"


def test_pause_stops_only_a_live_worker() -> None:
    lines = _lines()
    pause = _first(lines, "[LBU] paused bg-sync")
    assert pause is not None
    guard = "\n".join(lines[max(0, pause - 3) : pause + 3])
    assert 'kill -0 "$BACKGROUND_SYNC_PID"' in guard
    assert "stop_background_log_sync" in guard


def test_redis_sh_no_longer_commits() -> None:
    text = REDIS_SH.read_text(encoding="utf-8", errors="replace")
    code = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    assert not any("lbu commit -d" in ln or "lbu-commit-wrapper" in ln for ln in code)
