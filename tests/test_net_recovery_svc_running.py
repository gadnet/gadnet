from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = _REPO_ROOT / "router" / "system" / "init.d" / "gadnet-net-recovery"


def _sh() -> str | None:
    if sys.platform == "win32":
        for base in filter(
            None, (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMW6432"))
        ):
            candidate = Path(base) / "Git" / "usr" / "bin" / "sh.exe"
            if candidate.is_file():
                return str(candidate)
        return None
    return shutil.which("sh")


_SH = _sh()
pytestmark = pytest.mark.skipif(
    _SH is None, reason="POSIX sh required to execute the init script's functions"
)


def _run(
    tmp_path: Path,
    *,
    marker: bool,
    status_stdout: str,
    status_exit: int,
) -> tuple[int, str]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    argv_log = tmp_path / "rc-service-argv.txt"

    stub = bindir / "rc-service"
    stub.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> "{argv_log}"\n'
        f'printf "%s\\n" "{status_stdout}"\n'
        f"exit {status_exit}\n",
        encoding="utf-8",
        newline="\n",
    )
    stub.chmod(0o755)

    started_dir = tmp_path / "started"
    started_dir.mkdir()
    if marker:
        (started_dir / "gadnet").write_text("", encoding="utf-8")

    driver = tmp_path / "driver.sh"
    driver.write_text(
        "ebegin() { :; }\neend() { return 0; }\n"
        f'. "{_SCRIPT}"\n'
        "_nr_svc_running gadnet\n",
        encoding="utf-8",
        newline="\n",
    )

    env = dict(os.environ)
    env["PATH"] = f"{bindir}{os.pathsep}{env['PATH']}"
    env["NET_RECOVERY_OPENRC_STARTED_DIR"] = str(started_dir)

    proc = subprocess.run(
        [_SH, str(driver)],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    argv = argv_log.read_text(encoding="utf-8") if argv_log.exists() else ""
    return proc.returncode, argv


def test_default_openrc_started_is_running(tmp_path: Path) -> None:
    rc, argv = _run(
        tmp_path, marker=True, status_stdout=" * status: started", status_exit=0
    )
    assert rc == 0
    assert "gadnet status" in argv


def test_default_openrc_crashed_is_not_running(tmp_path: Path) -> None:
    rc, argv = _run(
        tmp_path, marker=True, status_stdout=" * status: crashed", status_exit=32
    )
    assert rc != 0
    assert "gadnet status" in argv


def test_gadnet_custom_status_wording_is_running(tmp_path: Path) -> None:
    rc, _ = _run(
        tmp_path,
        marker=True,
        status_stdout=" * GADNET service is running (PID: 4779)",
        status_exit=0,
    )
    assert rc == 0, "a healthy gadnet was judged not running from its output"


def test_custom_status_failure_is_not_running(tmp_path: Path) -> None:
    rc, _ = _run(
        tmp_path,
        marker=True,
        status_stdout=" * br-lan bridge does not exist",
        status_exit=1,
    )
    assert rc != 0


def test_missing_marker_short_circuits(tmp_path: Path) -> None:
    rc, argv = _run(
        tmp_path, marker=False, status_stdout=" * status: started", status_exit=0
    )
    assert rc != 0
    assert argv == "", "rc-service must not be consulted without a started marker"


def test_recovery_chain_stops_before_zapping() -> None:
    src = _SCRIPT.read_text(encoding="utf-8")
    stop_at = src.index('rc-service "$_svc" stop')
    zap_at = src.index('rc-service "$_svc" zap')
    assert stop_at < zap_at


@pytest.mark.parametrize("settles", [True, False])
def test_recovery_waits_for_startup_but_is_bounded(tmp_path, settles):
    starting = tmp_path / "starting"
    starting.mkdir()
    marker = starting / "gadnet"
    marker.touch()
    driver = tmp_path / "wait.sh"
    driver.write_text(
        f'. "{_SCRIPT.as_posix()}"\n'
        f'NET_RECOVERY_OPENRC_STARTING_DIR="{starting.as_posix()}"\n'
        'NET_RECOVERY_CHAIN="gadnet"\n'
        "NET_RECOVERY_GADNET_START_TIMEOUT=10\n"
        '_nr_log() { echo "$*"; }\n'
        "calls=0\n"
        "sleep() { calls=$((calls + 1)); "
        + (f'rm -f "{marker.as_posix()}"; ' if settles else "")
        + '}\n_nr_wait_starting\necho "sleeps=$calls"\n',
        encoding="utf-8",
        newline="\n",
    )
    result = subprocess.run(
        [_SH, str(driver)], capture_output=True, text=True, timeout=20
    )
    assert result.returncode == 0, result.stderr
    assert f"sleeps={1 if settles else 2}" in result.stdout
    assert ("startup still busy" in result.stdout) is not settles
