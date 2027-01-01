from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "router" / "system" / "init.d" / "gadnet-shutdown-commit"
INSTALLER = REPO / "image" / "build-lib" / "gadnet-install.sh"
SYNC = REPO / "scripts" / "deployment" / "sync-initd-from-gadnet-tree.sh"
SYSTEM_CONF = REPO / "config" / "system.conf"


def test_installed_in_default_runlevel() -> None:
    text = INSTALLER.read_text(encoding="utf-8")
    assert re.search(
        r'install_initd_service\s+\S*gadnet-shutdown-commit"\s+'
        r'"gadnet-shutdown-commit"\s+"default"',
        text,
    )


def test_reaches_updated_devices() -> None:
    text = SYNC.read_text(encoding="utf-8")
    scripts = re.search(r'^SCRIPTS="([^"]*)"', text, re.MULTILINE)
    assert scripts and "gadnet-shutdown-commit" in scripts.group(1).split()
    assert "rc-update add gadnet-shutdown-commit default" in text


def test_stops_after_redis_and_depend_is_static() -> None:
    body = SCRIPT.read_text(encoding="utf-8")
    depend = re.search(r"depend\(\) \{(.*?)\n\}", body, re.DOTALL)
    assert depend is not None
    assert "before redis" in depend.group(1)
    assert "$" not in depend.group(1)
    assert "keyword -shutdown" not in body
    assert "\r" not in body


def test_knobs_are_in_system_conf() -> None:
    text = SYSTEM_CONF.read_text(encoding="utf-8")
    for key in (
        "LBU_SHUTDOWN_COMMIT_ENABLED",
        "LBU_SHUTDOWN_COMMIT_TIMEOUT_SEC",
        "LBU_SHUTDOWN_COMMIT_SKIP_SEC",
    ):
        assert re.search(rf"^export {key}=", text, re.MULTILINE), key


_STUBS = """
yesno() { case "$1" in [Yy][Ee][Ss]|[Tt][Rr][Uu][Ee]|[Oo][Nn]|1) return 0;; esac; return 1; }
ebegin() { :; }
eend() { :; }
einfo() { echo "info: $*"; }
ewarn() { echo "warn: $*"; }
"""


@pytest.fixture
def env(tmp_path: Path):
    if os.name == "nt" or shutil.which("sh") is None or shutil.which("timeout") is None:
        pytest.skip("needs a POSIX sh with timeout")
    (tmp_path / "lbu.conf").write_text("", encoding="utf-8")
    (tmp_path / "first-boot-completed").write_text("", encoding="utf-8")
    (tmp_path / "system.conf").write_text("", encoding="utf-8")
    (tmp_path / "updates").mkdir()
    media = tmp_path / "media" / "mmcblk0p1"
    media.mkdir(parents=True)
    host = subprocess.run(["hostname"], capture_output=True, text=True).stdout.strip()
    apkovl = media / f"{host}.apkovl.tar.gz"
    apkovl.write_bytes(b"x")
    old = time.time() - 3600
    os.utime(apkovl, (old, old))
    marker = tmp_path / "committed"
    wrapper = tmp_path / "wrapper.sh"
    wrapper.write_text(f'#!/bin/sh\necho "$@" > "{marker}"\n', encoding="utf-8")
    wrapper.chmod(0o755)
    return tmp_path, apkovl, marker


def _stop(tmp: Path, going_down: str = "YES") -> str:
    script = (
        _STUBS
        + f'. "{SCRIPT.as_posix()}"\n'
        + f'WRAPPER="{tmp}/wrapper.sh"\n'
        + f'SYSTEM_CONF="{tmp}/system.conf"\n'
        + f'LBU_CONF="{tmp}/lbu.conf"\n'
        + f'FIRST_BOOT_MARKER="{tmp}/first-boot-completed"\n'
        + f'BOOT_MEDIA_ROOT="{tmp}/media"\n'
        + "stop\n"
    )
    env = {
        **os.environ,
        "RC_GOINGDOWN": going_down,
        "GADNET_HOME": str(REPO),
        "UPDATE_STAGING_DIR": str(tmp / "updates"),
    }
    out = subprocess.run(["sh", "-c", script], capture_output=True, text=True, env=env)
    assert out.returncode == 0, out.stderr
    return out.stdout


def test_commits_at_shutdown(env) -> None:
    tmp, _, marker = env
    _stop(tmp)
    assert marker.read_text(encoding="utf-8").strip() == "commit -d"


def test_manual_stop_is_not_a_shutdown(env) -> None:
    tmp, _, marker = env
    _stop(tmp, going_down="NO")
    assert not marker.exists()


def test_skips_when_the_reboot_path_just_committed(env) -> None:
    tmp, apkovl, marker = env
    now = time.time()
    os.utime(apkovl, (now, now))
    assert "not committing again" in _stop(tmp)
    assert not marker.exists()


def test_skips_mid_update(env) -> None:
    tmp, _, marker = env
    (tmp / "updates" / "state.json").write_text(
        '{"phase": "applying"}', encoding="utf-8"
    )
    assert "Update in progress" in _stop(tmp)
    assert not marker.exists()


def test_skips_before_first_boot_completed(env) -> None:
    tmp, _, marker = env
    (tmp / "first-boot-completed").unlink()
    _stop(tmp)
    assert not marker.exists()


def test_operator_can_disable(env) -> None:
    tmp, _, marker = env
    (tmp / "system.conf").write_text(
        'export LBU_SHUTDOWN_COMMIT_ENABLED="false"\n', encoding="utf-8"
    )
    _stop(tmp)
    assert not marker.exists()


def test_a_stale_update_state_does_not_block_the_commit(env) -> None:
    tmp, _, marker = env
    state = tmp / "updates" / "state.json"
    state.write_text('{"phase": "probing"}', encoding="utf-8")
    old = time.time() - 86400
    os.utime(state, (old, old))
    _stop(tmp)
    assert marker.read_text(encoding="utf-8").strip() == "commit -d"


def test_a_failed_commit_is_tried_once_more(env) -> None:
    tmp, _, marker = env
    tries = tmp / "tries"
    (tmp / "wrapper.sh").write_text(
        f'#!/bin/sh\necho x >> "{tries}"\n'
        f'[ "$(wc -l < "{tries}")" -ge 2 ] || exit 1\necho "$@" > "{marker}"\n',
        encoding="utf-8",
    )
    _stop(tmp)
    assert len(tries.read_text(encoding="utf-8").splitlines()) == 2
    assert marker.read_text(encoding="utf-8").strip() == "commit -d"


def test_ota_sync_starts_the_service_it_enables() -> None:
    text = (REPO / "scripts/deployment/sync-initd-from-gadnet-tree.sh").read_text(
        encoding="utf-8"
    )
    add = text.index("rc-update add gadnet-shutdown-commit default")
    assert "rc-service gadnet-shutdown-commit start" in text[add : add + 600]
