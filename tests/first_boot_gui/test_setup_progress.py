import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIRST_BOOT = ROOT / "router/system/first-boot"
sys.path.insert(0, str(FIRST_BOOT))
import setup_progress as progress


def phase_line(stage, phase, desc, status, total=15):
    return (
        f"[2026-10-08 20:00:00 UTC] [INFO] [STAGE {stage}] "
        f"Phase {phase}/{total}: {desc} - {status}"
    )


def test_every_phase_of_both_stages_has_a_name():
    for stage, script in progress.STAGE_SCRIPTS.items():
        names = progress.phase_names(script)
        assert sorted(names) == list(range(1, 16)), (stage, names)
        assert all(names.values())


def test_phase_names_of_a_missing_script_are_empty(tmp_path):
    assert progress.phase_names(tmp_path / "missing.sh") == {}


def test_follower_starts_at_offset_and_keeps_partial_lines(tmp_path):
    log = tmp_path / "fbs1.log"
    log.write_bytes(b"old run\n")
    follower = progress.LogFollower(log, log.stat().st_size)
    assert follower.read() == []
    with log.open("ab") as handle:
        handle.write(b"first\nsec")
    assert follower.read() == ["first"]
    with log.open("ab") as handle:
        handle.write(b"ond\n")
    assert follower.read() == ["second"]


def test_follower_restarts_after_truncation(tmp_path):
    log = tmp_path / "fbs2.log"
    log.write_bytes(b"a long previous attempt\n")
    follower = progress.LogFollower(log, log.stat().st_size)
    log.write_bytes(b"new\n")
    assert follower.read() == ["new"]


def test_follower_without_a_log_returns_nothing(tmp_path):
    assert progress.LogFollower(tmp_path / "absent.log").read() == []


def test_lines_lose_ansi_codes_and_are_capped():
    assert progress.clean_line(b"\x1b[1;32mok\x1b[0m\r") == "ok"
    long = progress.clean_line(b"x" * 5000)
    assert len(long) == progress.MAX_LINE_CHARS + 3


def test_state_tracks_current_and_completed_phases():
    state = progress.ProgressState(1)
    state.feed(phase_line(1, 1, "Checking system requirements", "starting"))
    state.feed(phase_line(1, 1, "Requirements met", "completed"))
    state.feed(phase_line(1, 2, "Expanding root partition", "starting"))
    state.feed("plain command output")
    assert state.phase_status(1, 1) == "completed"
    assert state.phase_status(1, 2) == "current"
    assert state.phase_status(1, 3) == "pending"
    assert state.phase_status(2, 1) == "pending"
    assert state.percent() == 6
    assert not state.finished


def test_stage_two_treats_stage_one_as_done():
    state = progress.ProgressState(2)
    assert all(state.phase_status(1, n) == "completed" for n in range(1, 16))
    assert state.percent() == 0


def test_last_phase_completed_finishes_the_stage():
    state = progress.ProgressState(2)
    for phase in range(1, 16):
        state.feed(phase_line(2, phase, "x", "completed"))
    assert state.finished
    assert state.percent() == 100


def test_failure_marks_the_current_phase():
    state = progress.ProgressState(2)
    state.feed(phase_line(2, 8, "Creating network bridges", "starting"))
    state.feed("[2026-10-08 20:01:00 UTC] [ERROR] Stage 2 failed, cleaning up...")
    assert state.phase_status(2, 8) == "failed"
    assert "Stage 2 failed" in state.failure


def test_watchdog_kill_is_a_failure():
    state = progress.ProgressState(1)
    state.feed(phase_line(1, 9, "Configuring network", "starting"))
    state.feed("[x] PHASE 9 WATCHDOG FIRED after 600s - killing Stage 1 pid=42")
    assert state.phase_status(1, 9) == "failed"


def test_other_stage_lines_do_not_move_the_current_phase():
    state = progress.ProgressState(2)
    state.feed(phase_line(1, 14, "late Stage 1 line", "starting"))
    assert state.current == 0


def test_stage_scripts_start_the_view_before_redirecting_output():
    for stage in (1, 2):
        text = (FIRST_BOOT / f"first-boot-stage{stage}.sh").read_text(encoding="utf-8")
        start = text.index(f'progress-gui-start.sh" {stage} "$FIRST_BOOT_LOG"')
        assert start < text.index('exec >> "$FIRST_BOOT_LOG" 2>&1')


def test_view_never_resets_the_console_guard():
    for name in ("progress-gui-start.sh", "progress-gui-session.sh", "progress_gui.py"):
        text = (FIRST_BOOT / name).read_text(encoding="utf-8")
        assert "touch /run/gadnet/config-gui.active" not in text
        assert 'config-gui.active")' not in text


def test_console_guard_brings_tty1_forward():
    text = (ROOT / "image/build-lib/alpine-packages.sh").read_text(encoding="utf-8")
    guard = text[text.index("GADNET_CONSOLE_GUARD_EOF") :]
    assert guard.index("_cg_banner\n") < guard.index("chvt 1")


def test_session_returns_the_screen_to_tty1():
    text = (FIRST_BOOT / "progress-gui-session.sh").read_text(encoding="utf-8")
    assert "chvt 1" in text
    assert b"\r" not in (FIRST_BOOT / "progress-gui-session.sh").read_bytes()
