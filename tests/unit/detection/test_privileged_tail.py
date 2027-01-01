from __future__ import annotations

import io
import re
from pathlib import Path
from unittest.mock import patch

from api.detection import portscan_tail
from api.infrastructure.system import privileged_tail
from api.infrastructure.system.privileged_tail import (
    PrivilegedTail,
    syslog_follow_command,
)

REPO = Path(__file__).resolve().parents[3]


class _FakeProc:
    def __init__(self, lines: list[bytes], rc: int = 0):
        self.stdout = io.BytesIO(b"".join(lines))
        self.stderr = io.BytesIO(b"")
        self._rc = rc
        self._polled = False

    def poll(self):
        return None if not self._polled else self._rc

    def wait(self):
        self._polled = True
        return self._rc

    def terminate(self):
        self._polled = True


def test_follow_command_uses_doas_only_when_the_file_is_unreadable(tmp_path):
    log = tmp_path / "messages"
    log.write_text("x\n")
    with patch.object(privileged_tail.os, "access", return_value=True):
        assert syslog_follow_command(str(log)) == [
            "/usr/bin/tail",
            "-n",
            "0",
            "-F",
            str(log),
        ]
    with patch.object(privileged_tail.os, "access", return_value=False):
        assert syslog_follow_command(str(log)) == [
            "doas",
            "/usr/bin/tail",
            "-n",
            "0",
            "-F",
            str(log),
        ]


def test_the_doas_permit_matches_the_argv_the_readers_use():
    conf = (REPO / "scripts" / "deployment" / "doas.conf").read_text(encoding="utf-8")
    assert re.search(
        r"^permit nopass gadnet as root cmd /usr/bin/tail args -n 0 -F /var/log/messages$",
        conf,
        re.MULTILINE,
    ), "doas.conf must permit exactly `tail -n 0 -F /var/log/messages` for gadnet"
    conf_kernel = (REPO / "config" / "system.conf").read_text(encoding="utf-8")
    assert 'export KERNEL_LOG_PATH="/var/log/messages"' in conf_kernel
    tail = PrivilegedTail("/var/log/messages")
    assert tail.command == [
        "doas",
        "/usr/bin/tail",
        "-n",
        "0",
        "-F",
        "/var/log/messages",
    ]


def test_privileged_tail_drains_the_subprocess_lines():
    proc = _FakeProc(
        [
            b"Sep 30 22:36:23 gadnet kern.warn kernel: GADNET_PSCAN:IN=br-lan\n",
            b"second\r\n",
        ]
    )
    with patch.object(privileged_tail.subprocess, "Popen", return_value=proc):
        tail = PrivilegedTail("/var/log/messages")
        assert tail.start() is True
        tail._thread.join(timeout=2)
        lines = tail.read_new_lines()
    assert lines == [
        "Sep 30 22:36:23 gadnet kern.warn kernel: GADNET_PSCAN:IN=br-lan",
        "second",
    ]


def test_privileged_tail_stays_dead_after_doas_refuses():
    proc = _FakeProc([], rc=1)
    proc.stderr = io.BytesIO(b"doas: Operation not permitted\n")
    with patch.object(privileged_tail.subprocess, "Popen", return_value=proc) as popen:
        tail = PrivilegedTail("/var/log/messages")
        assert tail.start() is True
        tail._thread.join(timeout=2)
        assert tail.read_new_lines() == []
        assert tail.read_new_lines() == []
    assert popen.call_count == 1, "a refused permit must not respawn in a loop"


def test_kernel_log_tailer_switches_to_doas_on_permission_error(tmp_path):
    log = tmp_path / "messages"
    log.write_text("old line\n")
    tailer = portscan_tail.KernelLogTailer(str(log))
    assert tailer.read_new_lines() == []
    log.write_text("old line\nnew line\n")

    proc = _FakeProc([b"from doas\n"])
    real_open = open

    def _denied(path, *args, **kwargs):
        if str(path) == str(log):
            raise PermissionError(13, "Permission denied", str(log))
        return real_open(path, *args, **kwargs)

    with (
        patch("builtins.open", side_effect=_denied),
        patch.object(privileged_tail.subprocess, "Popen", return_value=proc),
    ):
        assert tailer.read_new_lines() == []
        assert tailer._privileged is not None
        tailer._privileged._thread.join(timeout=2)
        assert tailer.read_new_lines() == ["from doas"]
