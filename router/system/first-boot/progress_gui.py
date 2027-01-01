"""Local Qt view of Stage 1 / Stage 2: phases on the left, progress and the
stage log on the right. Read-only; it never drives the stage scripts.

It gives the screen back to tty1 (exit 0) when Stage 2 finishes, because the
Setup AP QR code and PIN are painted there by boot-display.py; 30 s after a
failure, so the failure panel and the login are reachable without a keyboard;
when the boot settles; or on request (button, Esc, F1).
"""

from __future__ import annotations

import argparse
import html
import json
import signal
import sys
import time
from pathlib import Path

from config_gui import LOCALE_DIR, LOGO_PATH, STYLE, label
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QPixmap
from PyQt6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)
from setup_progress import STAGE_SCRIPTS, LogFollower, ProgressState, phase_names

POLL_MS = 500
FINISHED_HANDOFF_S = 3
FAILURE_HANDOFF_S = 30
SETTLED_MARKER = Path("/run/gadnet/default-settled")
STAGE_TITLES = {1: "Stage 1: base system", 2: "Stage 2: network and services"}
MARKERS = {"completed": "✓", "current": "▶", "failed": "✕", "pending": "○"}
PROGRESS_STYLE = """
QWidget#phases { background: #171717; }
QLabel[phase="completed"] { color: #70d5db; }
QLabel[phase="current"] { color: #ffffff; font-weight: 600; background: #153037; border-radius: 5px; }
QLabel[phase="failed"] { color: #fca5a5; font-weight: 600; }
QLabel[phase="pending"] { color: #78818d; }
QLabel[stagehead="true"] { color: #b0bbc9; font-size: 12px; font-weight: 600; padding-top: 10px; }
QProgressBar { background: #172131; border: 1px solid #303b4b; border-radius: 6px; height: 22px; text-align: center; }
QProgressBar::chunk { background: #0c7e84; border-radius: 5px; }
QPlainTextEdit { background: #0b1220; border: 1px solid #303b4b; border-radius: 6px; color: #d6dde6; font: 12px 'DejaVu Sans Mono'; }
QLabel#failure { color: #fca5a5; background: #3a1418; border-radius: 6px; padding: 10px; }
"""
LEVEL_COLOURS = (("[ERROR]", "#fca5a5"), ("[WARN]", "#fcd34d"), ("WATCHDOG", "#fca5a5"))


class ProgressWindow(QWidget):
    def __init__(self, stage: int, follower: LogFollower, language: str = "en") -> None:
        super().__init__()
        self.state = ProgressState(stage)
        self.follower = follower
        self.names = {n: phase_names(path) for n, path in STAGE_SCRIPTS.items()}
        self.translations: dict[str, str] = {}
        if language == "pl":
            try:
                self.translations = json.loads(
                    (LOCALE_DIR / "pl/setup-gui.json").read_text(encoding="utf-8")
                )
            except (OSError, ValueError):
                pass
        self.started = time.monotonic()
        self.handoff_at: float | None = None
        self.phase_labels: dict[tuple[int, int], QLabel] = {}
        self.build()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.timer.start(POLL_MS)
        self.poll()

    def t(self, source: str) -> str:
        return self.translations.get(source, source)

    def build(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        header = QWidget(objectName="header")
        row = QHBoxLayout(header)
        row.setContentsMargins(26, 18, 26, 18)
        logo = QLabel()
        logo.setPixmap(
            QPixmap(str(LOGO_PATH)).scaled(
                88,
                50,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
        )
        logo.setAccessibleName("GADNET")
        row.addWidget(logo)
        row.addWidget(
            label(self.t("First initialization") + "\n" + self.t("Router setup"))
        )
        row.addStretch()
        self.console_button = QPushButton(self.t("Show text console"))
        self.console_button.setMinimumHeight(44)
        self.console_button.clicked.connect(lambda: self.leave(0))
        row.addWidget(self.console_button)
        outer.addWidget(header)

        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        outer.addLayout(body, 1)

        phases = QWidget(objectName="phases")
        column = QVBoxLayout(phases)
        column.setContentsMargins(18, 8, 18, 18)
        column.setSpacing(2)
        for stage in (1, 2):
            head = label(self.t(STAGE_TITLES[stage]).upper())
            head.setProperty("stagehead", True)
            column.addWidget(head)
            for phase in range(1, self.state.totals[stage] + 1):
                item = QLabel()
                item.setTextFormat(Qt.TextFormat.PlainText)
                item.setWordWrap(True)
                item.setContentsMargins(8, 5, 8, 5)
                column.addWidget(item)
                self.phase_labels[(stage, phase)] = item
        column.addStretch()
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(phases)
        scroll.setFixedWidth(380)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.phase_scroll = scroll
        body.addWidget(scroll)

        right = QVBoxLayout()
        right.setContentsMargins(26, 18, 26, 18)
        right.setSpacing(10)
        self.title = label("")
        self.title.setProperty("heading", True)
        right.addWidget(self.title)
        self.detail = label("", True)
        right.addWidget(self.detail)
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setAccessibleName(self.t("Progress"))
        right.addWidget(self.bar)
        self.failure = label("")
        self.failure.setObjectName("failure")
        self.failure.hide()
        right.addWidget(self.failure)
        right.addWidget(label(self.t("Console messages"), True))
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(2000)
        self.log_view.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.log_view.setAccessibleName(self.t("Console messages"))
        right.addWidget(self.log_view, 1)
        body.addLayout(right, 1)

        self.setStyleSheet(STYLE + PROGRESS_STYLE)

    def poll(self) -> None:
        lines = self.follower.read()
        for line in lines:
            self.state.feed(line)
        if lines:
            self.append(lines)
        self.refresh()
        now = time.monotonic()
        if self.handoff_at is None:
            if self.state.failure:
                self.handoff_at = now + FAILURE_HANDOFF_S
            elif self.state.finished and self.state.stage == 2:
                self.handoff_at = now + FINISHED_HANDOFF_S
            elif SETTLED_MARKER.exists():
                self.handoff_at = now
        if self.handoff_at is not None and now >= self.handoff_at:
            self.leave(0)

    def append(self, lines: list[str]) -> None:
        bar = self.log_view.verticalScrollBar()
        at_bottom = bar.value() >= bar.maximum() - 4
        for line in lines:
            colour = next((c for key, c in LEVEL_COLOURS if key in line), "")
            text = html.escape(line) or "&nbsp;"
            self.log_view.appendHtml(
                f'<span style="color:{colour}">{text}</span>' if colour else text
            )
        if at_bottom:
            bar.setValue(bar.maximum())

    def phase_text(self, stage: int, phase: int) -> str:
        name = self.names[stage].get(phase) or self.state.descriptions.get(
            (stage, phase), ""
        )
        name = self.t(name) if name else self.t("Phase") + f" {phase}"
        return f"{MARKERS[self.state.phase_status(stage, phase)]}  {phase:>2}. {name}"

    def refresh(self) -> None:
        state = self.state
        for (stage, phase), item in self.phase_labels.items():
            status = state.phase_status(stage, phase)
            item.setText(self.phase_text(stage, phase))
            if item.property("phase") != status:
                item.setProperty("phase", status)
                item.style().unpolish(item)
                item.style().polish(item)
                if status in ("current", "failed"):
                    self.phase_scroll.ensureWidgetVisible(item, 0, 60)
        total = state.totals[state.stage]
        stage_title = self.t(STAGE_TITLES[state.stage])
        if state.failure:
            self.title.setText(stage_title + " - " + self.t("failed"))
            self.failure.setText(
                state.failure
                + "\n"
                + self.t("The text console will open in 30 seconds.")
            )
            self.failure.show()
        elif state.finished:
            self.title.setText(stage_title + " - " + self.t("complete"))
            self.detail.setText(
                self.t("The router restarts and continues with Stage 2.")
                if state.stage == 1
                else self.t("The Wi-Fi code and PIN appear on the text console.")
            )
        elif state.current:
            self.title.setText(
                stage_title
                + " - "
                + self.t("phase {n} of {total}").format(n=state.current, total=total)
            )
            self.detail.setText(
                self.t(state.descriptions.get((state.stage, state.current), ""))
            )
        else:
            self.title.setText(stage_title)
            self.detail.setText(self.t("Starting..."))
        self.bar.setValue(state.percent())
        elapsed = int(time.monotonic() - self.started)
        self.bar.setFormat(f"%p%  ·  {elapsed // 60}:{elapsed % 60:02d}")

    def leave(self, code: int) -> None:
        self.timer.stop()
        QApplication.instance().exit(code)

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Escape, Qt.Key.Key_F1):
            self.leave(0)
            event.accept()
        else:
            super().keyPressEvent(event)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", type=int, choices=(1, 2), required=True)
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--lang", default="en")
    parser.add_argument("--windowed", action="store_true")
    args = parser.parse_args()
    app = QApplication(sys.argv[:1])
    app.setApplicationName("GADNET Setup progress")
    window = ProgressWindow(args.stage, LogFollower(args.log, args.offset), args.lang)
    window.resize(1024, 720)
    window.show() if args.windowed else window.showFullScreen()
    timer = QTimer()
    timer.timeout.connect(lambda: None)
    timer.start(250)
    signal.signal(signal.SIGTERM, lambda *_: app.exit(1))
    signal.signal(signal.SIGINT, lambda *_: app.exit(1))
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
