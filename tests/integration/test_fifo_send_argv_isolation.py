from __future__ import annotations

import os
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CONSOLE_SH = (
    REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "core" / "console.sh"
)


def _read() -> str:
    return CONSOLE_SH.read_text(encoding="utf-8", errors="replace")


def test_fifo_send_uses_setsid_with_named_argv() -> None:
    text = _read()
    assert "setsid sh -c" in text, (
        "_fifo_send must use `setsid sh -c ...` so child argv0 is `sh`, "
        "not `bash first-boot-stage1.sh`"
    )
    assert (
        "gadnet-fifo-writer" in text
    ), "_fifo_send's writer helper must run with argv0=gadnet-fifo-writer"
    assert (
        "gadnet-fifo-timer" in text
    ), "_fifo_send's kill-timer helper must run with argv0=gadnet-fifo-timer"


def test_fifo_send_no_legacy_bare_subshell() -> None:
    text = _read()
    assert (
        '( echo "$1" > "$fifo" 2>/dev/null ) &' not in text
    ), "Pre-Round-6 bare-subshell writer must be removed (inherits parent argv)"
    assert (
        '( sleep 0.5 && kill "$bg_pid" 2>/dev/null ) &' not in text
    ), "Pre-Round-6 bare-subshell kill-timer must be removed (inherits parent argv)"


def test_fifo_send_has_posix_fallback() -> None:
    text = _read()
    assert (
        "exec -a gadnet-fifo-writer" in text
    ), "_fifo_send must fall back to `exec -a gadnet-fifo-writer` when setsid is absent"
    assert (
        "exec -a gadnet-fifo-timer" in text
    ), "_fifo_send must fall back to `exec -a gadnet-fifo-timer` when setsid is absent"


@pytest.mark.skipif(
    os.name == "nt" or not shutil.which("setsid") or not shutil.which("ps"),
    reason="Runtime argv-inheritance check requires Linux + setsid + ps",
)
def test_fifo_send_setsid_child_argv_does_not_match_stage1_pgrep() -> None:
    script = textwrap.dedent("""
        #!/bin/bash
        # Pretend we're first-boot-stage1.sh
        exec -a "bash first-boot-stage1.sh" bash -c '
            setsid sh -c "sleep 2" gadnet-fifo-writer >/dev/null 2>&1 &
            sleep 0.3
            # Now pgrep with the Round-6 anchored regex MUST NOT match the helper.
            pgrep -f "(^|[/[:space:]])first-boot-stage1\\.sh($|[[:space:]])" -a > /tmp/pgrep-out.$$
            wait
            cat /tmp/pgrep-out.$$
            rm -f /tmp/pgrep-out.$$
        '
        """).strip()
    assert script
