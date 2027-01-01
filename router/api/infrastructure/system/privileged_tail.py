from __future__ import annotations

import os
import queue
import subprocess
import threading
from collections.abc import Sequence

from ..logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

_DOAS = "doas"
_TAIL = "/usr/bin/tail"
_QUEUE_MAX = 65536


def syslog_follow_command(path: str) -> list[str]:
    base = [_TAIL, "-n", "0", "-F", path]
    if os.path.exists(path) and not os.access(path, os.R_OK):
        return [_DOAS, *base]
    return base


class PrivilegedTail:

    def __init__(self, path: str, command: Sequence[str] | None = None) -> None:
        self.path = path
        self._command = (
            list(command) if command else [_DOAS, _TAIL, "-n", "0", "-F", path]
        )
        self._lines: queue.Queue[str] = queue.Queue(maxsize=_QUEUE_MAX)
        self._proc: subprocess.Popen[bytes] | None = None
        self._thread: threading.Thread | None = None
        self._failed = False

    @property
    def command(self) -> list[str]:
        return list(self._command)

    @property
    def alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def start(self) -> bool:
        if self._failed:
            return False
        if self.alive:
            return True
        try:
            self._proc = subprocess.Popen(  # noqa: S603
                self._command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
            )
        except OSError as exc:
            self._failed = True
            _logger.warning(
                f"Cannot follow {self.path} through {' '.join(self._command)}: {exc}"
            )
            return False
        self._thread = threading.Thread(
            target=self._pump, name="gadnet_privileged_tail", daemon=True
        )
        self._thread.start()
        _logger.info(f"Following {self.path} through {' '.join(self._command)}")
        return True

    def _pump(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        for raw in proc.stdout:
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            try:
                self._lines.put_nowait(line)
            except queue.Full:
                try:
                    self._lines.get_nowait()
                except queue.Empty:
                    pass
                try:
                    self._lines.put_nowait(line)
                except queue.Full:
                    pass
        rc = proc.wait()
        err = b""
        if proc.stderr is not None:
            try:
                err = proc.stderr.read() or b""
            except OSError:
                err = b""
        if rc != 0:
            self._failed = True
            _logger.warning(
                f"{' '.join(self._command)} exited {rc}: "
                f"{err.decode('utf-8', errors='replace').strip()[:200]}"
            )

    def read_new_lines(self) -> list[str]:
        if not self.alive and not self.start():
            return []
        out: list[str] = []
        while True:
            try:
                out.append(self._lines.get_nowait())
            except queue.Empty:
                break
        return out

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
