from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

BACKUP_SCRIPT = Path("router/scripts/maintenance/gadnet-backup.sh").resolve()
PASSWORD = "s3cret-default-user"


def _find_bash() -> str | None:
    if sys.platform == "win32":
        for base in filter(
            None, (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMW6432"))
        ):
            for rel in ("Git/bin/bash.exe", "Git/usr/bin/bash.exe"):
                candidate = Path(base) / rel
                if candidate.is_file():
                    return str(candidate)
        found = shutil.which("bash")
        return found if found and "system32" not in found.lower() else None
    return shutil.which("bash")


BASH = _find_bash()
pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash on this host")


def _bash(
    script: str, *, root: Path, bindir: Path, extra_env: dict[str, str] | None = None
) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["GADNET_BACKUP_LIB_ONLY"] = "1"
    env["GADNET_BACKUP_ROOT"] = root.as_posix()
    env["BACKUP_REDIS_CREDENTIALS"] = "/nonexistent/config.env"
    env.pop("REDIS_PASSWORD", None)
    env.update(extra_env or {})
    env["STUB_DIR"] = bindir.as_posix()
    body = (
        'PATH="$(cygpath -u "$STUB_DIR" 2>/dev/null || printf %s "$STUB_DIR"):$PATH"\n'
        f"source '{BACKUP_SCRIPT.as_posix()}'\n{script}\n"
    )
    return subprocess.run(
        [str(BASH), "-c", body],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
        env=env,
    )


def _stub(bindir: Path, name: str, body: str) -> None:
    path = bindir / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8", newline="\n")
    path.chmod(0o755)


@pytest.fixture
def bindir(tmp_path: Path) -> Path:
    d = tmp_path / "bin"
    d.mkdir()
    return d


def _df_free_kb(bindir: Path, free_kb: int) -> None:
    _stub(
        bindir,
        "df",
        "echo 'Filesystem 1024-blocks Used Available Capacity Mounted on'\n"
        f"echo '/dev/mmcblk0p1 1046528 100000 {free_kb} 10% /media/mmcblk0p1'\n",
    )


def _auth_redis_cli(bindir: Path, argv_log: Path) -> None:
    _stub(
        bindir,
        "redis-cli",
        f"echo \"$*\" >> '{argv_log.as_posix()}'\n"
        f'if [ "$REDISCLI_AUTH" != "{PASSWORD}" ]; then\n'
        "  echo 'NOAUTH Authentication required.'; exit 0\n"
        "fi\n"
        'case "$*" in\n'
        "  *ping*) echo PONG ;;\n"
        "  *ZREVRANGE*) echo '\"security_event:1\"' ;;\n"
        '  *GET*) echo \'{"event":"login"}\' ;;\n'
        "esac\n",
    )


@pytest.mark.parametrize(
    "filesystem,device,expected",
    [
        ("ext4", "/dev/mmcblk0p2", True),
        ("tmpfs", "tmpfs", False),
        ("vfat", "/dev/mmcblk0p1", False),
    ],
)
def test_backup_prefers_only_a_persistent_linux_filesystem(
    tmp_path: Path, bindir: Path, filesystem: str, device: str, expected: bool
) -> None:
    persistent = tmp_path / "linux-backup"
    _stub(
        bindir,
        "df",
        "echo 'Filesystem Type blocks Used Available Capacity Mounted on'\n"
        f"echo '{device} {filesystem} 100000 1000 99000 1% /'\n",
    )
    _stub(bindir, "mountpoint", "exit 1\n")
    result = _bash(
        "unset GADNET_BACKUP_ROOT\n"
        f"BACKUP_PERSISTENT_ROOT='{persistent.as_posix()}'\n"
        "detect_backup_root",
        root=tmp_path / "explicit",
        bindir=bindir,
    )
    assert result.returncode == 0, result.stderr
    assert (result.stdout.strip() == persistent.as_posix()) is expected


def test_audit_export_authenticates_from_config_env(
    tmp_path: Path, bindir: Path
) -> None:
    root = tmp_path / "backup"
    (root / "logs").mkdir(parents=True)
    argv_log = tmp_path / "argv"
    _auth_redis_cli(bindir, argv_log)
    creds = tmp_path / "config.env"
    creds.write_text(f'ZT_DB_REDIS_PASSWORD="{PASSWORD}"\r\n', encoding="utf-8")

    result = _bash(
        "export_audit_events",
        root=root,
        bindir=bindir,
        extra_env={"BACKUP_REDIS_CREDENTIALS": creds.as_posix()},
    )

    out = root / "logs" / "audit" / "security_events.jsonl"
    assert out.read_text(encoding="utf-8").strip() == '{"event":"login"}', (
        result.stdout + result.stderr
    )
    assert PASSWORD not in argv_log.read_text(encoding="utf-8")


def test_refused_credentials_are_an_error_not_a_skip(
    tmp_path: Path, bindir: Path
) -> None:
    root = tmp_path / "backup"
    (root / "logs").mkdir(parents=True)
    _auth_redis_cli(bindir, tmp_path / "argv")

    result = _bash(
        'export_audit_events; echo "errors=${#BACKUP_ERRORS[@]}"',
        root=root,
        bindir=bindir,
    )

    assert "errors=1" in result.stdout, result.stdout + result.stderr
    assert "refused the credentials" in result.stderr


def _redis_source(tmp_path: Path) -> Path:
    src = tmp_path / "redis"
    aof = src / "appendonlydir"
    aof.mkdir(parents=True)
    (src / "gadnet.rdb").write_bytes(b"R" * 4096)
    (aof / "gadnet.aof.1.base.rdb").write_bytes(b"B" * 88)
    (aof / "gadnet.aof.1.incr.aof").write_bytes(b"I" * 8192)
    (aof / "gadnet.aof.manifest").write_text("manifest\n", encoding="utf-8")
    return src


def test_low_free_space_refuses_the_aof_copy(tmp_path: Path, bindir: Path) -> None:
    root = tmp_path / "backup"
    root.mkdir()
    _df_free_kb(bindir, 100 * 1024)
    src = _redis_source(tmp_path)

    result = _bash(
        "CURRENT_STAGE=complete; SQLITE_SOURCE=/nonexistent; sync_database >/dev/null 2>&1; "
        'printf "%s\\n" "${BACKUP_ERRORS[@]}"',
        root=root,
        bindir=bindir,
        extra_env={"GADNET_REDIS_SOURCE": src.as_posix()},
    )

    assert "Redis AOF skipped: insufficient space" in result.stdout, (
        result.stdout + result.stderr
    )
    assert "Redis RDB skipped: insufficient space" in result.stdout
    assert not list((root / "db" / "redis").glob("appendonlydir_*"))
    assert not list((root / "db" / "redis").glob("*.rdb"))


def test_retention_keeps_configured_generations(tmp_path: Path, bindir: Path) -> None:
    root = tmp_path / "backup"
    redis_dir = root / "db" / "redis"
    redis_dir.mkdir(parents=True)
    for i in range(6):
        (redis_dir / f"gadnet_2026092{i}_000000.rdb").write_bytes(b"old")
        (redis_dir / f"appendonlydir_2026092{i}_000000").mkdir()
    _df_free_kb(bindir, 900 * 1024)
    src = _redis_source(tmp_path)

    result = _bash(
        "CURRENT_STAGE=complete; SQLITE_SOURCE=/nonexistent; "
        "TIMESTAMP=20260930_000000; sync_database >/dev/null 2>&1; echo done",
        root=root,
        bindir=bindir,
        extra_env={
            "GADNET_REDIS_SOURCE": src.as_posix(),
            "BACKUP_REDIS_RDB_KEEP": "3",
            "BACKUP_REDIS_AOF_KEEP": "1",
        },
    )

    assert "done" in result.stdout, result.stderr
    rdbs = sorted(p.name for p in redis_dir.glob("*.rdb"))
    aofs = sorted(p.name for p in redis_dir.glob("appendonlydir_*"))
    assert len(rdbs) == 3, rdbs
    assert "gadnet_20260930_000000.rdb" in rdbs
    assert aofs == ["appendonlydir_20260930_000000"], aofs
