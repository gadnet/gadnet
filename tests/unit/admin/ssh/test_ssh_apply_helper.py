from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[4]


def _sh() -> str | None:
    return shutil.which("sh") or shutil.which("bash")


@pytest.mark.skipif(_sh() is None, reason="no POSIX shell")
def test_ssh_apply_helper_fixtures(tmp_path: Path) -> None:
    result = subprocess.run(  # noqa: S603
        [
            str(_sh()),
            "tests/shell/ssh_apply_fixtures.sh",
            str(REPO),
            str(tmp_path / "ssh"),
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL SSH APPLY FIXTURES PASS" in result.stdout


def test_doas_permit_matches_the_caller_argv() -> None:
    from api.admin.ssh import apply

    conf = (REPO / "scripts" / "deployment" / "doas.conf").read_text(encoding="utf-8")
    permit = f"permit nopass gadnet as root cmd /bin/sh args {apply.HELPER}"
    assert permit in conf.splitlines()
    sync = (
        REPO / "scripts" / "deployment" / "sync-initd-from-gadnet-tree.sh"
    ).read_text(encoding="utf-8")
    assert sync.count(f"'{permit}'") == 2


@pytest.mark.parametrize(
    ("configured", "expected"),
    [(300, 360.0), (600, 660.0), ("invalid", 360.0), ("nan", 360.0), (0, 360.0)],
)
def test_helper_allows_the_full_commit_budget(
    monkeypatch, configured, expected
) -> None:
    from api.admin.ssh import apply

    monkeypatch.setattr(apply, "_get_system_value", lambda key, default: configured)
    assert apply._helper_timeout_seconds() == expected
