from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
STAGE_SCRIPTS = {1: HERE / "first-boot-stage1.sh", 2: HERE / "first-boot-stage2.sh"}

PHASE_START_RE = re.compile(r'^\s*phase_start (\d+) "([^"$]+)"', re.MULTILINE)
PHASE_LINE_RE = re.compile(r"\[STAGE (\d)\] Phase (\d+)/(\d+): (.*) - (\w+)\s*$")
FAILURE_RE = re.compile(r"Stage [12] failed|WATCHDOG FIRED")
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
MAX_LINE_CHARS = 400


def phase_names(script: Path) -> dict[int, str]:
    try:
        text = script.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    names: dict[int, str] = {}
    for number, name in PHASE_START_RE.findall(text):
        names.setdefault(int(number), name)
    return names


class LogFollower:

    def __init__(self, path: Path, offset: int = 0) -> None:
        self.path = path
        self.offset = max(0, offset)
        self._partial = b""

    def read(self, limit: int = 1 << 20) -> list[str]:
        try:
            size = self.path.stat().st_size
        except OSError:
            return []
        if size < self.offset:
            self.offset, self._partial = 0, b""
        if size == self.offset:
            return []
        try:
            with self.path.open("rb") as handle:
                handle.seek(self.offset)
                chunk = handle.read(limit)
        except OSError:
            return []
        self.offset += len(chunk)
        data = self._partial + chunk
        *lines, self._partial = data.split(b"\n")
        return [clean_line(line) for line in lines]


def clean_line(raw: bytes) -> str:
    text = ANSI_RE.sub("", raw.decode("utf-8", errors="replace")).rstrip("\r")
    return text if len(text) <= MAX_LINE_CHARS else text[:MAX_LINE_CHARS] + "..."


@dataclass
class ProgressState:

    stage: int
    totals: dict[int, int] = field(default_factory=lambda: {1: 15, 2: 15})
    status: dict[tuple[int, int], str] = field(default_factory=dict)
    descriptions: dict[tuple[int, int], str] = field(default_factory=dict)
    current: int = 0
    failure: str = ""

    def __post_init__(self) -> None:
        for earlier in range(1, self.stage):
            for phase in range(1, self.totals[earlier] + 1):
                self.status[(earlier, phase)] = "completed"

    def feed(self, line: str) -> None:
        match = PHASE_LINE_RE.search(line)
        if match:
            stage, phase, total = (int(match.group(i)) for i in (1, 2, 3))
            if stage in self.totals and total > 0:
                self.totals[stage] = total
                self.status[(stage, phase)] = match.group(5)
                self.descriptions[(stage, phase)] = match.group(4)
                if stage == self.stage:
                    self.current = max(self.current, phase)
            return
        if not self.failure and FAILURE_RE.search(line):
            self.failure = line.strip()

    def phase_status(self, stage: int, phase: int) -> str:
        status = self.status.get((stage, phase), "")
        if status == "completed":
            return "completed"
        if stage == self.stage and phase == self.current:
            return "failed" if self.failure else "current"
        return "pending"

    def percent(self) -> int:
        total = self.totals[self.stage]
        done = sum(
            1
            for phase in range(1, total + 1)
            if self.status.get((self.stage, phase)) == "completed"
        )
        return int(done * 100 / total) if total else 0

    @property
    def finished(self) -> bool:
        total = self.totals[self.stage]
        return self.status.get((self.stage, total)) == "completed"
