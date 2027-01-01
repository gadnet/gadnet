from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
FIRST_BOOT = REPO_ROOT / "router" / "system" / "first-boot"
FINALIZATION_SH = FIRST_BOOT / "lib" / "lbu" / "finalization.sh"
RESTART_SH = FIRST_BOOT / "lib" / "stages" / "restart.sh"
STAGE_TRACKING_SH = FIRST_BOOT / "lib" / "core" / "stage-tracking.sh"
SYSTEM_CONF = REPO_ROOT / "config" / "system.conf"


def _code_lines(path: Path) -> list[str]:
    return [
        line
        for line in path.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    ]


def test_finalization_has_no_lbu_commit() -> None:
    code = "\n".join(_code_lines(FINALIZATION_SH))
    assert not re.search(r"\blbu commit\b", code), (
        "finalize_stage1 must stage includes only; the single commit lives in "
        "prepare_restart (lbu-commit-wrapper.sh)"
    )


def test_no_lbu_status_probe_anywhere_in_stage1_finalize_or_restart() -> None:
    for path in (FINALIZATION_SH, RESTART_SH):
        code = "\n".join(_code_lines(path))
        assert not re.search(r"\blbu status\b", code), (
            f"{path.name}: `lbu status` walks 8000+ files (~40 s on RPi5) and its "
            "result was never acted upon"
        )


def test_finalization_no_longer_copies_overlay_to_backup_dir() -> None:
    code = "\n".join(_code_lines(FINALIZATION_SH))
    assert "backup.apkovl.tar.gz" not in code, (
        "the wrapper rotates .lbu-backup itself; a second full-file copy on FAT "
        "is redundant"
    )


def test_restart_still_commits_through_the_wrapper() -> None:
    code = "\n".join(_code_lines(RESTART_SH))
    assert "lbu-commit-wrapper.sh commit -d" in code
    assert 'sync_logs_immediate "final_lbu_commit_failed" "full"' in code


def test_persistence_check_runs_after_the_commit() -> None:
    text = RESTART_SH.read_text(encoding="utf-8")
    commit_ok = text.index("Final LBU commit successful (exit code: 0)")
    overlay_missing = text.index("Final overlay NOT FOUND after LBU commit")
    assert overlay_missing > commit_ok
    assert "No configuration persistence detected" not in text
    assert "overlay_found" not in text


def test_zt_keys_lockdown_survives_in_finalize() -> None:
    code = "\n".join(_code_lines(FINALIZATION_SH))
    assert "chmod 750 /etc/zt-keys" in code


def test_restart_countdown_is_a_system_conf_knob() -> None:
    code = "\n".join(_code_lines(RESTART_SH))
    assert "STAGE1_RESTART_COUNTDOWN" in code
    assert "seq 10 -1 1" not in code
    conf = SYSTEM_CONF.read_text(encoding="utf-8")
    assert re.search(r'^export STAGE1_RESTART_COUNTDOWN="\d+"$', conf, re.MULTILINE)


def test_reboot_path_syncs_once() -> None:
    code = _code_lines(STAGE_TRACKING_SH)
    consecutive = [
        i
        for i in range(len(code) - 1)
        if code[i].strip().startswith("sync") and code[i + 1].strip() == "sync"
    ]
    assert not consecutive, "back-to-back `sync` calls are a no-op pair"
