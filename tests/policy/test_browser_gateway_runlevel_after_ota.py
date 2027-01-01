from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
RESTART = REPO / "router" / "scripts" / "service" / "gadnet-restart.sh"

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs sh")


def _phase_4c() -> str:
    text = RESTART.read_text(encoding="utf-8")
    start = text.index("# PHASE 4c:")
    end = text.index("# PHASE 5:", start)
    return text[start:end]


def _run(tmp_path: Path, *, in_initd: bool, in_runlevel: bool) -> str:
    etc = tmp_path / "initd"
    opt = tmp_path / "opt" / "scripts" / "deployment" / "init.d"
    bin_ = tmp_path / "bin"
    for d in (etc, opt, bin_):
        d.mkdir(parents=True, exist_ok=True)
    (opt / "gadnet-browser-gateway").write_text("#!/bin/sh\n", encoding="utf-8")
    if in_initd:
        target = etc / "gadnet-browser-gateway"
        target.write_text("#!/bin/sh\n", encoding="utf-8")
        target.chmod(0o755)
    calls = tmp_path / "calls.log"
    shown = " gadnet-browser-gateway | default\n" if in_runlevel else ""
    rc_update = bin_ / "rc-update"
    rc_update.write_text(
        "#!/bin/sh\n"
        f'echo "rc-update $*" >> "{calls.as_posix()}"\n'
        f"[ \"$1\" = show ] && printf '%s' \"{shown}\" && printf ' gadnet | default\\n'\n"
        "exit 0\n",
        encoding="utf-8",
    )
    rc_service = bin_ / "rc-service"
    rc_service.write_text(
        f'#!/bin/sh\necho "rc-service $*" >> "{calls.as_posix()}"\nexit 0\n',
        encoding="utf-8",
    )
    for f in (rc_update, rc_service):
        f.chmod(0o755)
    block = (
        _phase_4c()
        .replace("/etc/init.d/", etc.as_posix() + "/")
        .replace("/opt/gadnet/", (tmp_path / "opt").as_posix() + "/")
        .replace("/sbin/rc-update", rc_update.as_posix())
        .replace("/sbin/rc-service", rc_service.as_posix())
    )
    script = (
        f'LOG="{(tmp_path / "restart.log").as_posix()}"\nlog_msg() {{ :; }}\n{block}'
    )
    subprocess.run(["sh", "-c", script], check=True, timeout=30)
    return calls.read_text(encoding="utf-8") if calls.exists() else ""


def test_an_ota_placed_script_without_runlevel_is_enabled(tmp_path):
    calls = _run(tmp_path, in_initd=True, in_runlevel=False)
    assert "rc-update add gadnet-browser-gateway default" in calls
    assert "rc-service gadnet-browser-gateway start" in calls


def test_an_enabled_gateway_is_not_added_twice(tmp_path):
    calls = _run(tmp_path, in_initd=True, in_runlevel=True)
    assert "rc-update add" not in calls
    assert "rc-service gadnet-browser-gateway start" in calls


def test_a_missing_script_is_installed_and_enabled(tmp_path):
    calls = _run(tmp_path, in_initd=False, in_runlevel=False)
    assert "rc-update add gadnet-browser-gateway default" in calls
