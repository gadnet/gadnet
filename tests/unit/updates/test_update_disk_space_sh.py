from __future__ import annotations

import os
import time
from pathlib import Path

import pytest
from tests.unit.updates.test_applier_sh import _sh, _staged_state, home  # noqa: F401

pytestmark = pytest.mark.skipif(
    os.name == "nt", reason="needs a POSIX sh with POSIX paths (run under WSL)"
)

LIVE = "20261001T000000Z-2.0.0"
STALE = "20261005T000000Z-2.0.1"
ATTEMPT = "20261013T000000Z-2.0.1"


def _rollback_set(home: Path, tree_id: str) -> list[Path]:
    rollback = home / "root-updates" / "rollback"
    rollback.mkdir(parents=True, exist_ok=True)
    paths = [
        rollback / f"api-{tree_id}.tar.gz",
        rollback / f"api-{tree_id}.contains",
        rollback / f"scripts-{tree_id}.tar.gz",
        rollback / f"system-conf-{tree_id}.env",
        rollback / f"system-conf-{tree_id}.added",
    ]
    for path in paths:
        path.write_bytes(b"x")
    hostname = rollback / f"hostname-{tree_id}"
    hostname.mkdir()
    (hostname / "system.conf").write_text("x", encoding="utf-8")
    return [*paths, hostname]


def _live_tree(home: Path, tree_id: str = LIVE) -> None:
    (home / "api").mkdir(exist_ok=True)
    (home / "api" / ".gadnet-tree-id").write_text(tree_id + "\n", encoding="utf-8")


def _df_stub(tmp_path: Path, avail_kb: int) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    df = bin_dir / "df"
    df.write_text(
        "#!/bin/sh\n"
        "echo 'Filesystem 1024-blocks Used Available Capacity Mounted on'\n"
        f"echo '/dev/root 1000000 0 {avail_kb} 0% /'\n",
        encoding="utf-8",
    )
    df.chmod(0o755)
    return bin_dir


def test_apply_without_room_is_refused_before_anything_changes(
    home: Path, tmp_path: Path  # noqa: F811
) -> None:
    state = _staged_state(home, "scheduled")
    bundles = home / "updates" / "bundle"
    bundles.mkdir(parents=True, exist_ok=True)
    (bundles / "api-2.0.1.tar.gz").write_bytes(b"b" * 4096)
    _live_tree(home)

    result = _sh(
        "apply_app_track; echo rc=$?",
        home,
        {"UPDATE_MIN_FREE_MB": "256"},
        extra_path=_df_stub(tmp_path, 1024),
    )

    assert "rc=1" in result.stdout, result.stderr
    error = _sh(f'ust_get "{state.as_posix()}" last_error', home).stdout
    assert "not enough free space" in error
    phase = _sh(f'ust_get "{state.as_posix()}" phase', home).stdout.strip()
    assert phase == "pending_approval", "the release must stay offered"
    rollback = home / "root-updates" / "rollback"
    assert not rollback.exists() or not list(rollback.glob("api-*.tar.gz"))


@pytest.mark.parametrize(
    ("short", "error"),
    [
        (
            "archive_bytes=346174464 free_kib=600000 required_kib=741658",
            "needs 741658 KiB, 600000 KiB free",
        ),
        ("busy", "a signed boot archive save is already in progress"),
    ],
)
@pytest.mark.parametrize("drops_after_staging", [False, True])
def test_apply_without_boot_commit_room_keeps_the_service_running(
    home: Path,
    tmp_path: Path,
    drops_after_staging: bool,
    short: str,
    error: str,  # noqa: F811
) -> None:
    state = _staged_state(home, "scheduled")
    bundles = home / "updates" / "bundle"
    bundles.mkdir(parents=True, exist_ok=True)
    (bundles / "api-2.0.1.tar.gz").write_bytes(b"bundle")
    _live_tree(home)

    marker = home / "staging-complete"
    helper = home / "scripts" / "security" / "gadnet-priv.sh"
    helper.parent.mkdir(parents=True, exist_ok=True)
    enough = "archive_bytes=346174464 free_kib=741658 required_kib=741658"
    helper.write_text(
        '#!/bin/sh\n[ "$*" = "verify_boot_config --space" ] || exit 1\n'
        + (
            f'if [ -e "{marker}" ]; then echo "{short}"; else echo "{enough}"; fi\n'
            if drops_after_staging
            else f'echo "{short}"\n'
        ),
        encoding="utf-8",
    )
    helper.chmod(0o755)
    stopped = home / "service-stop"
    binary = _df_stub(tmp_path, 10_000_000)
    service = binary / "rc-service"
    service.write_text(f'#!/bin/sh\ntouch "{stopped}"\n', encoding="utf-8")
    service.chmod(0o755)

    result = _sh(
        "BOOT_SAVE_WAIT=0\n"
        'verify_and_stage_bundle() { echo "$1"; }\n'
        "snapshot_current_tree() { return 0; }\n"
        'extract_bundle() { mkdir -p "$API_NEW"; }\n'
        "take_scripts_overlay() { return 0; }\n"
        f'take_shipped_system_conf() {{ touch "{marker}"; }}\n'
        "apply_app_track; echo rc=$?",
        home,
        extra_path=binary,
    )

    assert "rc=1" in result.stdout, result.stderr
    assert marker.exists() == drops_after_staging
    assert not stopped.exists()
    assert not (home / "root-updates" / "api.new").exists()
    assert (home / "api" / ".gadnet-tree-id").read_text().strip() == LIVE
    assert (
        _sh(f'ust_get "{state.as_posix()}" phase', home).stdout.strip()
        == "pending_approval"
    )
    assert error in _sh(f'ust_get "{state.as_posix()}" last_error', home).stdout


@pytest.mark.parametrize(
    ("metadata", "expected_rc", "expected_error"),
    [
        ("archive_bytes=1048576 free_kib=10000 required_kib=4000", 0, ""),
        (
            "archive_bytes=1048576 free_kib=2000 required_kib=4000",
            1,
            "needs 4000 KiB, 2000 KiB free",
        ),
        (
            "unavailable",
            1,
            "could not confirm free space after a signed boot archive save",
        ),
    ],
)
def test_boot_archive_space_is_measured_after_the_writer_releases_the_lock(
    home: Path, metadata: str, expected_rc: int, expected_error: str
) -> None:
    state = _staged_state(home, "scheduled")
    helper = home / "scripts" / "security" / "gadnet-priv.sh"
    helper.parent.mkdir(parents=True, exist_ok=True)
    helper.write_text(
        '#!/bin/sh\n[ "$*" = "verify_boot_config --space" ] || exit 1\n'
        f'if [ -f "{home / "saved"}" ]; then echo "{metadata}"; else echo busy; fi\n',
        encoding="utf-8",
    )
    helper.chmod(0o755)
    result = _sh(
        "BOOT_SAVE_WAIT=3\n"
        f'sleep() {{ touch "{home / "saved"}"; }}\n'
        "ensure_boot_commit_space 2.0.1; echo rc=$?",
        home,
    )

    assert f"rc={expected_rc}" in result.stdout, result.stderr
    assert (home / "saved").exists()
    error = _sh(f'ust_get "{state.as_posix()}" last_error', home).stdout
    if expected_error:
        assert expected_error in error
    else:
        assert not error.strip()


def test_apply_honors_cancelling_while_waiting_for_the_signed_boot_archive(
    home: Path, tmp_path: Path
) -> None:
    state = _staged_state(home, "scheduled")
    bundles = home / "updates" / "bundle"
    bundles.mkdir(parents=True, exist_ok=True)
    (bundles / "api-2.0.1.tar.gz").write_bytes(b"bundle")
    _live_tree(home)
    helper = home / "scripts" / "security" / "gadnet-priv.sh"
    helper.parent.mkdir(parents=True, exist_ok=True)
    helper.write_text("#!/bin/sh\necho busy\n", encoding="utf-8")
    helper.chmod(0o755)
    verification = home / "verified-during-cancel"

    result = _sh(
        'sleep() { ust_set_phase "$STATE_FILE" pending_approval; }\n'
        f'verify_and_stage_bundle() {{ touch "{verification}"; }}\n'
        "apply_app_track; echo rc=$?",
        home,
        extra_path=_df_stub(tmp_path, 10_000_000),
    )

    assert "rc=0" in result.stdout, result.stderr
    assert not verification.exists()
    assert (home / "api" / ".gadnet-tree-id").read_text().strip() == LIVE
    assert (
        _sh(f'ust_get "{state.as_posix()}" phase', home).stdout.strip()
        == "pending_approval"
    )
    assert not _sh(f'ust_get "{state.as_posix()}" last_error', home).stdout.strip()


def test_both_boot_archive_checks_share_one_wait_budget(home: Path) -> None:
    _staged_state(home, "scheduled")
    helper = home / "scripts" / "security" / "gadnet-priv.sh"
    helper.parent.mkdir(parents=True, exist_ok=True)
    helper.write_text(
        "#!/bin/sh\n"
        f'if [ -e "{home / "saved"}" ] && [ ! -e "{home / "second"}" ]; then\n'
        '    echo "archive_bytes=1048576 free_kib=10000 required_kib=4000"\n'
        "else echo busy; fi\n",
        encoding="utf-8",
    )
    helper.chmod(0o755)
    result = _sh(
        "BOOT_SAVE_WAIT=3\n"
        f'sleep() {{ echo "sleep=$1"; touch "{home / "saved"}"; }}\n'
        "ensure_boot_commit_space 2.0.1; echo first=$?\n"
        f'touch "{home / "second"}"\n'
        "ensure_boot_commit_space; echo second=$?",
        home,
    )
    assert "first=0" in result.stdout, result.stderr
    assert "second=1" in result.stdout, result.stderr
    assert result.stdout.count("sleep=3") == 1


def test_the_space_check_passes_with_room(
    home: Path, tmp_path: Path
) -> None:  # noqa: F811
    bundle = tmp_path / "b.tar.gz"
    bundle.write_bytes(b"b" * 4096)

    result = _sh(
        f'ensure_apply_space "{bundle.as_posix()}"; echo rc=$?',
        home,
        {"UPDATE_MIN_FREE_MB": "1"},
        extra_path=_df_stub(tmp_path, 10_000_000),
    )

    assert "rc=0" in result.stdout, result.stderr


def test_an_early_failure_takes_its_material_and_its_tree_id_away(
    home: Path,  # noqa: F811
) -> None:
    state = _staged_state(home, "applying_swap")
    _live_tree(home)
    kept = _rollback_set(home, LIVE)
    dropped = _rollback_set(home, ATTEMPT)
    (home / "root-updates" / "api.new").mkdir()
    _sh(f'ust_set "{state.as_posix()}" applied_tree_id {ATTEMPT}', home)

    result = _sh(f'abandon_attempt {ATTEMPT} "extract failed"; echo rc=$?', home)

    assert "rc=1" in result.stdout, result.stderr
    assert all(not p.exists() for p in dropped)
    assert all(p.exists() for p in kept)
    assert not (home / "root-updates" / "api.new").exists()
    applied = _sh(f'ust_get "{state.as_posix()}" applied_tree_id', home).stdout
    assert applied.strip() == LIVE, "recovery must not look for the abandoned snapshot"
    phase = _sh(f'ust_get "{state.as_posix()}" phase', home).stdout.strip()
    assert phase == "idle"


def test_leftovers_are_reaped_but_live_and_applied_material_stays(
    home: Path,  # noqa: F811
) -> None:
    state = _staged_state(home, "idle")
    _live_tree(home)
    live = _rollback_set(home, LIVE)
    applied = _rollback_set(home, ATTEMPT)
    stale = _rollback_set(home, STALE)
    _sh(f'ust_set "{state.as_posix()}" applied_tree_id {ATTEMPT}', home)
    (home / "root-updates" / "bundle").mkdir()
    (home / "root-updates" / "bundle" / "api-2.0.1.tar.gz").write_bytes(b"x")

    result = _sh("reap_stale_apply_material; echo rc=$?", home)

    assert "rc=0" in result.stdout, result.stderr
    assert all(p.exists() for p in live), "the manual-rollback copy must survive"
    assert all(p.exists() for p in applied), "recovery restores from applied_tree_id"
    assert all(not p.exists() for p in stale)
    assert not (home / "root-updates" / "bundle").exists()


def test_prune_takes_the_hostname_backup_with_its_archive(
    home: Path,
) -> None:  # noqa: F811
    _live_tree(home, ATTEMPT)
    old = _rollback_set(home, LIVE)
    new = _rollback_set(home, ATTEMPT)

    result = _sh("prune_rollbacks; echo rc=$?", home)

    assert "rc=0" in result.stdout, result.stderr
    assert all(not p.exists() for p in old)
    assert all(p.exists() for p in new)


def test_old_apply_logs_go_without_a_successful_commit(
    home: Path,
) -> None:  # noqa: F811
    logs = home / "root-updates" / "log"
    logs.mkdir(parents=True)
    old = logs / "apply-20260101T000000Z.log"
    fresh = logs / "apply-20261013T000000Z.log"
    old.write_text("old", encoding="utf-8")
    fresh.write_text("new", encoding="utf-8")
    month_ago = time.time() - 40 * 86400
    os.utime(old, (month_ago, month_ago))

    result = _sh("prune_apply_logs; echo rc=$?", home, {"UPDATE_LOG_RETAIN_DAYS": "30"})

    assert "rc=0" in result.stdout, result.stderr
    assert not old.exists()
    assert fresh.exists()
