from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_SYNC = _ROOT / "scripts" / "deployment" / "sync-initd-from-gadnet-tree.sh"
_FIRST_BOOT = _ROOT / "router" / "system" / "first-boot"
_FINALIZATION = _FIRST_BOOT / "lib" / "lbu" / "finalization.sh"

BROKEN = "45 2 * * * /usr/local/sbin/gadnet-backup --all >/dev/null 2>&1\n"
FIXED = "45 2 * * * /usr/local/bin/gadnet-backup --all >/dev/null 2>&1\n"
OTHER = "*/5 * * * * /usr/local/sbin/gadnet-log-sync.sh >/dev/null 2>&1\n"


def _find_sh() -> str | None:
    if sys.platform == "win32":
        for base in filter(
            None, (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMW6432"))
        ):
            for rel in ("Git/bin/sh.exe", "Git/usr/bin/sh.exe"):
                candidate = Path(base) / rel
                if candidate.is_file():
                    return str(candidate)
        return None
    return shutil.which("sh")


SH = _find_sh()


def _run_sync(tmp_path: Path, crontab: Path) -> subprocess.CompletedProcess:
    home = tmp_path / "gadnet"
    (home / "scripts" / "deployment" / "init.d").mkdir(parents=True, exist_ok=True)
    initd = tmp_path / "initd"
    initd.mkdir(exist_ok=True)
    env = dict(os.environ)
    env.update(
        {
            "GADNET_HOME": home.as_posix(),
            "GADNET_INITD_DST": initd.as_posix(),
            "GADNET_CRONTAB": crontab.as_posix(),
            "GADNET_LOCAL_PREFIX": (tmp_path / "usr-local").as_posix(),
        }
    )
    return subprocess.run(
        [str(SH), _SYNC.as_posix()],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
        env=env,
    )


_CONTINUITY = (
    "gadnet-dns-watchdog.sh",
    "gadnet-service-guard.sh",
    "gadnet-wan-failover.sh",
    "wireguard-launch.sh --server-maintain",
)


@pytest.mark.skipif(SH is None, reason="no POSIX sh on this host")
def test_boot_sync_moves_the_existing_wireguard_monitor_once(tmp_path: Path) -> None:
    crontab = tmp_path / "root"
    old = (
        "* * * * * /opt/gadnet/venv/bin/python3 -I "
        "/opt/gadnet/scripts/network/wireguard-helper.py --server-maintain "
        ">/dev/null 2>&1"
    )
    new = (
        "* * * * * /bin/sh /opt/gadnet/scripts/network/wireguard-launch.sh "
        "--server-maintain >/dev/null 2>&1"
    )
    crontab.write_text(OTHER + old + "\n", encoding="utf-8")
    for _ in range(2):
        run = _run_sync(tmp_path, crontab)
        assert run.returncode == 0, run.stderr
    lines = crontab.read_text(encoding="utf-8").splitlines()
    assert old not in lines
    assert lines.count(new) == 1
    assert OTHER.strip() in lines


@pytest.mark.skipif(SH is None, reason="no POSIX sh on this host")
def test_boot_sync_refreshes_installed_backup_and_lbu_helpers(tmp_path: Path) -> None:
    home = tmp_path / "gadnet"
    sources = [
        home / "scripts/lib/lbu-commit-wrapper.sh",
        home / "scripts/deployment/maintenance/gadnet-backup.sh",
    ]
    destinations = [
        tmp_path / "usr-local/sbin/lbu-commit-wrapper.sh",
        home / "scripts/maintenance/gadnet-backup.sh",
    ]
    for source, destination in zip(sources, destinations):
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text("#!/bin/sh\necho updated\n", encoding="utf-8")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text("#!/bin/sh\necho old\n", encoding="utf-8")
    crontab = tmp_path / "root"
    crontab.write_text(OTHER, encoding="utf-8")
    first = _run_sync(tmp_path, crontab)
    assert first.returncode == 0, first.stderr
    for source, destination in zip(sources, destinations):
        assert destination.read_bytes() == source.read_bytes()
        assert os.access(destination, os.X_OK)
    inodes = [path.stat().st_ino for path in destinations]
    second = _run_sync(tmp_path, crontab)
    assert second.returncode == 0, second.stderr
    assert [path.stat().st_ino for path in destinations] == inodes


def _without_continuity(text: str) -> str:
    return "".join(
        line
        for line in text.splitlines(keepends=True)
        if not any(job in line for job in _CONTINUITY)
    )


@pytest.mark.skipif(SH is None, reason="no POSIX sh on this host")
def test_boot_sync_repairs_the_backup_cron_line(tmp_path: Path) -> None:
    crontab = tmp_path / "root"
    crontab.write_text(OTHER + BROKEN, encoding="utf-8", newline="\n")

    first = _run_sync(tmp_path, crontab)
    assert first.returncode == 0, first.stderr
    assert _without_continuity(crontab.read_text(encoding="utf-8")) == OTHER + FIXED
    assert "Repaired crontab" in first.stderr

    second = _run_sync(tmp_path, crontab)
    assert second.returncode == 0, second.stderr
    assert _without_continuity(crontab.read_text(encoding="utf-8")) == OTHER + FIXED
    assert "Repaired crontab" not in second.stderr


@pytest.mark.skipif(SH is None, reason="no POSIX sh on this host")
def test_boot_sync_schedules_the_continuity_jobs_once(tmp_path: Path) -> None:
    guard_src = (
        tmp_path / "gadnet" / "scripts" / "deployment" / "maintenance"
    ) / "gadnet-service-guard.sh"
    guard_src.parent.mkdir(parents=True)
    guard_src.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8", newline="\n")
    (tmp_path / "usr-local" / "sbin").mkdir(parents=True)
    crontab = tmp_path / "root"
    crontab.write_text(OTHER, encoding="utf-8", newline="\n")

    for _ in range(2):
        result = _run_sync(tmp_path, crontab)
        assert result.returncode == 0, result.stderr

    text = crontab.read_text(encoding="utf-8")
    assert text.startswith(OTHER)
    for job in _CONTINUITY:
        assert text.count(job) == 1, text
    assert (tmp_path / "usr-local" / "sbin" / "gadnet-service-guard.sh").is_file()


@pytest.mark.skipif(SH is None, reason="no POSIX sh on this host")
def test_boot_sync_leaves_a_real_sbin_binary_alone(tmp_path: Path) -> None:
    sbin = tmp_path / "usr-local" / "sbin"
    sbin.mkdir(parents=True)
    binary = sbin / "gadnet-backup"
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    binary.chmod(0o755)
    crontab = tmp_path / "root"
    crontab.write_text(BROKEN, encoding="utf-8", newline="\n")

    result = _run_sync(tmp_path, crontab)

    assert result.returncode == 0, result.stderr
    if os.access(binary, os.X_OK):
        assert _without_continuity(crontab.read_text(encoding="utf-8")) == BROKEN


def _installed_paths() -> set[str]:
    installed: set[str] = set()
    for script in _FIRST_BOOT.rglob("*.sh"):
        text = script.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            if line.lstrip().startswith("#"):
                continue
            if re.search(r"\b(?:cp|install)\b|\bcat\s*>|\bln\s+-sf\b|_dest=", line):
                installed.update(re.findall(r"/usr/local/s?bin/[\w.-]+", line))
    loop = re.search(
        r"for _wrapper in \\\n(?P<body>.*?); do",
        _FINALIZATION.read_text("utf-8"),
        re.DOTALL,
    )
    assert loop, "sbin wrapper loop not found in finalization.sh"
    for name in re.findall(r'"([\w.-]+):', loop.group("body")):
        installed.add(f"/usr/local/sbin/{name}")
    return installed


def test_every_cron_target_is_installed_by_first_boot() -> None:
    text = _FINALIZATION.read_text(encoding="utf-8")
    targets = set(
        re.findall(
            r'echo "[^"]*?(/usr/local/s?bin/[\w.-]+)[^"]*" >> /etc/crontabs/root', text
        )
    )
    assert "/usr/local/bin/gadnet-backup" in targets
    missing = targets - _installed_paths()
    assert not missing, f"cron runs paths first-boot never installs: {sorted(missing)}"
