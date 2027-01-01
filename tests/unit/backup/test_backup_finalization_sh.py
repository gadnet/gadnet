from __future__ import annotations

from pathlib import Path

import pytest
from test_backup_space_and_auth_sh import BASH, _bash, _stub

pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash")


@pytest.mark.parametrize("signed", [True, False])
@pytest.mark.parametrize("sync_fails", [True, False])
def test_seal_checks_final_filesystem_sync(tmp_path: Path, signed, sync_fails):
    root = tmp_path / "backup"
    root.mkdir()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _stub(bindir, "logger", "exit 0\n")
    _stub(bindir, "sync", f"exit {int(sync_fails)}\n")
    key = tmp_path / "signing-key"
    if signed:
        key.write_text("synthetic key", encoding="utf-8")
    result = _bash(
        "test_python() {\n"
        '  case "$2" in\n'
        '    build) printf manifest > "$3/MANIFEST.json" ;;\n'
        '    sign) printf signature > "$3/MANIFEST.json.slhdsa.sig" ;;\n'
        "  esac\n"
        "}\n"
        "seal_backup_root FULL",
        root=root,
        bindir=bindir,
        extra_env={
            "BACKUP_PYTHON": "test_python",
            "BACKUP_MANIFEST_TOOL": key.as_posix() if signed else __file__,
            "BACKUP_SLHDSA_PRIV_KEY_PATH": key.as_posix(),
        },
    )
    assert result.returncode == int(sync_fails), result.stdout + result.stderr
    assert ("filesystem sync failed" in result.stderr) is sync_fails
    assert (root / "MANIFEST.json").is_file()


@pytest.mark.parametrize("blocked", [True, False])
def test_report_write_failure_is_recorded(tmp_path: Path, blocked):
    root = tmp_path / "backup"
    if blocked:
        root.write_text("not a directory", encoding="utf-8")
    else:
        root.mkdir()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _stub(bindir, "logger", "exit 0\n")
    result = _bash(
        'write_backup_report FULL; rc=$?; printf "errors=%s\\n" "${#BACKUP_ERRORS[@]}"; exit "$rc"',
        root=root,
        bindir=bindir,
    )
    assert result.returncode == int(blocked), result.stdout + result.stderr
    assert f"errors={int(blocked)}" in result.stdout
    if blocked:
        assert "Backup report saved" not in result.stderr
    else:
        report = next(root.glob("backup-report-*.txt"))
        assert "STATUS: SUCCESS" in report.read_text(encoding="utf-8")
