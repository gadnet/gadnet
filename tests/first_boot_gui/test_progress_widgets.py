import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "router/system/first-boot"))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6")
import progress_gui
from PyQt6.QtWidgets import QApplication
from setup_progress import LogFollower


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "fbs.log"
    path.write_text("previous attempt\n", encoding="utf-8")
    return path


def make(app, log, stage=1, language="en"):
    window = progress_gui.ProgressWindow(
        stage, LogFollower(log, log.stat().st_size), language
    )
    window.timer.stop()
    window.resize(1024, 720)
    window.show()
    app.processEvents()
    return window


def write(log, *lines):
    with log.open("a", encoding="utf-8") as handle:
        handle.write("".join(line + "\n" for line in lines))


def test_left_column_lists_both_stages_with_script_names(app, log):
    window = make(app, log)
    assert len(window.phase_labels) == 30
    first = window.phase_labels[(1, 1)].text()
    assert "Checking system requirements" in first
    assert first.startswith(progress_gui.MARKERS["pending"])
    window.close()


def test_progress_and_log_follow_the_stage(app, log):
    window = make(app, log)
    write(
        log,
        "[t] [INFO] [STAGE 1] Phase 1/15: Checking system requirements - starting",
        "[t] [WARN] disk is small",
        "[t] [INFO] [STAGE 1] Phase 1/15: Requirements met - completed",
        "[t] [INFO] [STAGE 1] Phase 2/15: Expanding root partition - starting",
    )
    window.poll()
    assert window.phase_labels[(1, 1)].property("phase") == "completed"
    assert window.phase_labels[(1, 2)].property("phase") == "current"
    assert "Checking system requirements" in window.phase_labels[(1, 1)].text()
    assert "phase 2 of 15" in window.title.text()
    assert window.bar.value() == 6
    log_text = window.log_view.toPlainText()
    assert "disk is small" in log_text
    assert "previous attempt" not in log_text
    window.close()


def test_failure_is_shown_and_hands_off_later(app, log, monkeypatch):
    window = make(app, log, stage=2)
    exits = []
    monkeypatch.setattr(window, "leave", exits.append)
    write(
        log,
        "[t] [INFO] [STAGE 2] Phase 8/15: Creating network bridges - starting",
        "[t] [ERROR] Stage 2 failed, cleaning up...",
    )
    window.poll()
    assert window.failure.isVisibleTo(window)
    assert window.phase_labels[(2, 8)].property("phase") == "failed"
    assert window.handoff_at is not None
    assert exits == []
    window.handoff_at = 0
    window.poll()
    assert exits == [0]
    window.close()


def test_stage_two_completion_hands_the_screen_to_the_qr(app, log, monkeypatch):
    window = make(app, log, stage=2)
    exits = []
    monkeypatch.setattr(window, "leave", exits.append)
    write(log, "[t] [INFO] [STAGE 2] Phase 15/15: Setup finalized - completed")
    window.poll()
    assert window.bar.value() == 6
    assert window.handoff_at is not None
    window.handoff_at = 0
    window.poll()
    assert exits == [0]
    window.close()


def test_stage_one_completion_stays_until_the_reboot(app, log, monkeypatch):
    window = make(app, log, stage=1)
    monkeypatch.setattr(progress_gui, "SETTLED_MARKER", log.parent / "absent")
    for phase in range(1, 16):
        write(log, f"[t] [INFO] [STAGE 1] Phase {phase}/15: x - completed")
    window.poll()
    assert window.bar.value() == 100
    assert window.handoff_at is None
    window.close()


def test_polish_labels(app, log):
    window = make(app, log, language="pl")
    assert "Sprawdzanie wymagań systemu" in window.phase_labels[(1, 1)].text()
    assert window.console_button.text() == "Pokaż konsolę tekstową"
    window.close()
