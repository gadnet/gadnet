import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    shutil.which("sh") is None, reason="POSIX shell required"
)

SCRIPT = Path("scripts/deployment/sync-initd-from-gadnet-tree.sh").resolve()


def _validator(tmp_path: Path, rc: int) -> Path:
    stub = tmp_path / f"doas-{rc}"
    stub.write_text(f'#!/bin/sh\n[ "$1" = "-C" ] || exit 2\nexit {rc}\n', newline="\n")
    stub.chmod(0o755)
    return stub


def _sync(tmp_path: Path, policy: Path, validator: Path | None, runs: int = 1):
    home = tmp_path / "home"
    (home / "scripts" / "deployment" / "init.d").mkdir(parents=True, exist_ok=True)
    dest = tmp_path / "init.d"
    dest.mkdir(exist_ok=True)
    env = dict(os.environ)
    env.update(
        GADNET_HOME=str(home),
        GADNET_INITD_DST=str(dest),
        GADNET_DOAS_CONF=str(policy),
        GADNET_DOAS_BIN=str(validator or tmp_path / "no-doas"),
        GADNET_CRONTAB=str(tmp_path / "crontab"),
    )
    result = None
    for _ in range(runs):
        result = subprocess.run(
            ["sh", str(SCRIPT)], env=env, capture_output=True, text=True, check=False
        )
        assert result.returncode == 0, result.stderr
    return result


def test_rollback_permits_are_added_once_without_replacing_operator_policy(tmp_path):
    policy = tmp_path / "doas.conf"
    original = "# operator policy\npermit nopass root\n"
    policy.write_text(original)
    _sync(tmp_path, policy, _validator(tmp_path, 0), runs=2)
    actual = policy.read_text()
    assert actual.startswith(original)
    assert actual.count("args rollback-status\n") == 1
    assert actual.count("gadnet-update-apply.sh rollback\n") == 1
    if os.name != "nt":
        assert policy.stat().st_mode & 0o777 == 0o600


def test_a_policy_doas_rejects_is_left_unchanged(tmp_path):
    policy = tmp_path / "doas.conf"
    original = "permit nopass root\n"
    policy.write_text(original)
    _sync(tmp_path, policy, _validator(tmp_path, 1))
    assert policy.read_text() == original
    assert not list(tmp_path.glob("doas.conf.gadnet-sync.*"))


def test_no_validator_means_no_install(tmp_path):
    policy = tmp_path / "doas.conf"
    original = "permit nopass root\n"
    policy.write_text(original)
    _sync(tmp_path, policy, None)
    assert policy.read_text() == original


def test_an_operator_deny_for_gadnet_still_wins(tmp_path):
    policy = tmp_path / "doas.conf"
    original = "permit nopass root\ndeny gadnet as root\n"
    policy.write_text(original)
    _sync(tmp_path, policy, _validator(tmp_path, 0))
    assert policy.read_text() == original


def test_security_update_removes_legacy_capture_permits_idempotently(tmp_path):
    policy = tmp_path / "doas.conf"
    policy.write_text(
        "# operator policy\npermit nopass root\n"
        "permit nopass gadnet as root cmd /usr/bin/tcpdump\n"
        "permit nopass gadnet as root cmd /usr/sbin/tcpdump\n"
        "permit nopass other as root cmd /usr/bin/tcpdump\n"
    )
    _sync(tmp_path, policy, _validator(tmp_path, 0), runs=2)
    actual = policy.read_text()
    assert "permit nopass root\n" in actual
    assert "permit nopass other as root cmd /usr/bin/tcpdump\n" in actual
    assert "gadnet as root cmd /usr/bin/tcpdump" not in actual
    assert "gadnet as root cmd /usr/sbin/tcpdump" not in actual


def test_invalid_security_migration_cannot_change_live_policy(tmp_path):
    policy = tmp_path / "doas.conf"
    original = "permit nopass gadnet as root cmd /usr/bin/tcpdump\n"
    policy.write_text(original)
    _sync(tmp_path, policy, _validator(tmp_path, 1))
    assert policy.read_text() == original
