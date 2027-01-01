from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
STAGE1 = REPO_ROOT / "router" / "system" / "first-boot" / "first-boot-stage1.sh"
STAGE2 = REPO_ROOT / "router" / "system" / "first-boot" / "first-boot-stage2.sh"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def test_stage1_entry_forensics_records_pid_and_rc_env() -> None:
    text = _read(STAGE1)
    assert (
        'log "INFO" "STAGE1_ENTRY pid=$$ instance=$_instance ppid=$PPID '
        "pgid=$_se_pgid wall_boot_elapsed=" in text
    ), "Stage 1 entry forensics must record pid/ppid/pgid/instance/wall_boot_elapsed"
    assert "rc_svcname=${RC_SVCNAME:-} rc_runlevel=${RC_RUNLEVEL:-}" in text


def test_stage1_entry_forensics_records_cmdline_and_parent() -> None:
    text = _read(STAGE1)
    assert 'log "INFO" "STAGE1_ENTRY cmdline=$_se_cmd"' in text
    assert 'log "INFO" "STAGE1_ENTRY parent_cmdline=$_se_pcmd"' in text


def test_stage1_entry_forensics_includes_instance_counter() -> None:
    text = _read(STAGE1)
    assert "stage1-entries.log" in text
    assert "_instance=$(wc -l <" in text
    assert "instance=$_instance" in text


def test_stage1_entry_forensics_logs_watchdog_state() -> None:
    text = _read(STAGE1)
    assert "/sys/class/watchdog/watchdog0" in text
    assert "STAGE1_ENTRY watchdog0 state=" in text
    assert "STAGE1_ENTRY kernel.panic=" in text


def test_stage1_entry_forensics_surfaces_boot_media_missing_sentinel() -> None:
    text = _read(STAGE1)
    assert "/run/gadnet-boot-media-missing" in text
    assert "boot media MISSING" in text


def test_stage1_entry_forensics_reads_prior_boot_exit_beacon() -> None:
    text = _read(STAGE1)
    assert "stage1-exit-prior-boot.txt" in text
    assert "prior-boot exit beacon found" in text


def test_stage1_entry_forensics_syncs_to_sd() -> None:
    text = _read(STAGE1)
    assert 'sync_logs_immediate "stage1_entry_pid_$$"' in text, (
        "Forensics must persist to SD card via sync_logs_immediate so a "
        "post-mortem of a hung first-boot can identify the caller"
    )


def test_stage1_collision_dumps_lock_holders() -> None:
    text = _read(STAGE1)
    assert (
        'fuser "$STAGE1_LOCK_FILE" 2>/dev/null' in text
    ), "Collision branch must call fuser on the lock file to identify holders"
    assert 'log "ERROR" "Lock holder PIDs (fuser): ${_holders:-unknown}"' in text


def test_stage1_collision_dumps_per_holder_proc_state() -> None:
    text = _read(STAGE1)
    assert (
        "tr '\\0' ' ' </proc/$_hp/cmdline" in text
    ), "Collision branch must dump /proc/<holder>/cmdline for each holder"
    assert "grep -E '^(Pid|PPid|State):' /proc/$_hp/status" in text


def test_stage1_collision_emits_filtered_ps_snapshot() -> None:
    text = _read(STAGE1)
    assert "ps -ef 2>/dev/null" in text
    assert "grep -E 'first-boot|openrc|rc-svc'" in text


def test_stage1_collision_syncs_to_sd() -> None:
    text = _read(STAGE1)
    assert 'sync_logs_immediate "stage1_concurrent_collision"' in text


def test_stage1_existing_error_message_preserved() -> None:
    text = _read(STAGE1)
    assert "Cannot start multiple instances simultaneously" in text
    assert "Stage 1 is ALREADY RUNNING" in text


def test_stage2_declares_lock_file_constant() -> None:
    text = _read(STAGE2)
    assert (
        'STAGE2_LOCK_FILE="/var/run/gadnet-stage2.lock"' in text
    ), "Stage 2 must declare its own lock file constant mirroring Stage 1"


def test_stage2_entry_forensics_records_pid_and_rc_env() -> None:
    text = _read(STAGE2)
    assert (
        'log "INFO" "stage2 entry pid=$$ ppid=$PPID pgid=$_se_pgid '
        'rc_svcname=${RC_SVCNAME:-} rc_runlevel=${RC_RUNLEVEL:-}"' in text
    )


def test_stage2_flock_block_present() -> None:
    text = _read(STAGE2)
    assert (
        'exec 200>"$STAGE2_LOCK_FILE"' in text
    ), "Stage 2 must acquire flock on FD 200 against STAGE2_LOCK_FILE"
    assert "if ! flock -n 200; then" in text
    assert "Stage 2 is ALREADY RUNNING" in text


def test_stage2_collision_syncs_to_sd() -> None:
    text = _read(STAGE2)
    assert 'sync_logs_immediate "stage2_concurrent_collision"' in text


def test_stage2_collision_dumps_lock_holders() -> None:
    text = _read(STAGE2)
    assert 'fuser "$STAGE2_LOCK_FILE" 2>/dev/null' in text


def test_stage1_phase9_boundary_logs_pid_tree() -> None:
    text = _read(STAGE1)
    assert (
        'log "INFO" "phase9_boundary my_pid=$$ my_ppid=$PPID bg_sync_pid=${BACKGROUND_SYNC_PID:-none}"'
        in text
    ), "phase 9→10 boundary must log my_pid/my_ppid/bg_sync_pid"


def test_stage1_phase9_boundary_logs_children_via_ps() -> None:
    text = _read(STAGE1)
    assert (
        "ps -ef 2>/dev/null | awk -v me=\"$$\" '$3==me'" in text
    ), "phase 9→10 boundary must snapshot the process's direct children via ps"


def test_stage1_phase9_boundary_includes_reader_note_annotation() -> None:
    text = _read(STAGE1)
    assert (
        "phase9_boundary NOTE: children below are FORKED HELPERS" in text
    ), "phase 9 boundary must annotate children as forked helpers, not invocations"


def test_stage1_phase9_boundary_syncs_to_sd() -> None:
    text = _read(STAGE1)
    assert (
        'sync_logs_immediate "phase9_to_10_boundary"' in text
    ), "phase 9→10 boundary forensics must persist to SD via sync_logs_immediate"


def test_stage1_udev_rules_bracketed_by_child_count_log() -> None:
    text = _read(STAGE1)
    assert "udev_rules begin pid=$$ child_count_before=" in text
    assert "udev_rules end pid=$$ child_count_after=" in text


def test_stage1_bg_sync_restart_block_removed() -> None:
    text = _read(STAGE1)
    assert "bg_sync_restart new_pid=" not in text, (
        "Round 7 removed the bg_sync_restart forensic block — must not "
        "log `bg_sync_restart new_pid=` anymore"
    )
    assert (
        "bg_sync_restart cmdline=" not in text
    ), "Round 7 removed the bg_sync_restart cmdline forensic line"
    assert (
        "bg_sync_restart status=" not in text
    ), "Round 7 removed the bg_sync_restart status forensic line"


def test_stage1_collision_writes_dedicated_dump_file() -> None:
    text = _read(STAGE1)
    assert (
        '_dup_dir="${VAR_LOG_DIR:-/var/log/gadnet}"' in text
    ), "Round 4 dump-file path must follow VAR_LOG_DIR (system.conf)"
    assert '_dup_file="$_dup_dir/stage1-duplicate-invocation-$_dup_ts.log"' in text, (
        "Round 4 hardening: collision branch must persist a dedicated dump "
        "file per incident under VAR_LOG_DIR"
    )


def test_stage1_collision_dump_includes_losing_side_attribution() -> None:
    text = _read(STAGE1)
    assert "LOSING SIDE (this process tried to enter Stage 1)" in text
    for field in (
        "printf 'rc_svcname=%s\\n' \"${RC_SVCNAME:-}\"",
        "printf 'rc_runlevel=%s\\n' \"${RC_RUNLEVEL:-}\"",
        "printf 'cmdline=%s\\n' \"$_self_cmd\"",
        "printf 'parent_cmdline=%s\\n' \"$_self_pcmd\"",
        "printf 'pgid=%s\\n' \"$_self_pgid\"",
    ):
        assert field in text, f"missing losing-side field: {field!r}"


def test_stage1_collision_dump_includes_winning_side_attribution() -> None:
    text = _read(STAGE1)
    assert "WINNING SIDE (already-running Stage 1)" in text


def test_stage1_collision_dump_includes_process_snapshot() -> None:
    text = _read(STAGE1)
    assert "PROCESS SNAPSHOT (ps -ef)" in text
    assert "RC STATUS" in text


def test_stage1_collision_dump_logged_to_fbs1() -> None:
    text = _read(STAGE1)
    assert (
        'log "ERROR" "Duplicate-invocation forensic dump written: $_dup_file"' in text
    )


STAGE_TRACKING = (
    REPO_ROOT
    / "router"
    / "system"
    / "first-boot"
    / "lib"
    / "core"
    / "stage-tracking.sh"
)


def test_stage1_shared_dump_function_defined() -> None:
    text = _read(STAGE1)
    assert "_dump_duplicate_invocation() {" in text, (
        "Round 5 refactor: dump-file writer must be a shared function "
        "callable from both flag-collision and flock-busy detection paths"
    )
    assert '_self_cmd="$(tr ' in text
    assert '_self_pcmd="$(tr ' in text


def test_stage1_shared_dump_function_takes_winning_pids_arg() -> None:
    text = _read(STAGE1)
    assert 'local _winning_pids="${1:-}"' in text
    assert 'local _source="${2:-}"' in text or 'local _source="${2:-unknown}"' in text


def test_stage1_shared_dump_function_writes_kmsg_fallback() -> None:
    text = _read(STAGE1)
    assert "> /dev/kmsg" in text
    assert "DUPLICATE INVOCATION" in text


def test_stage1_flock_busy_branch_calls_shared_dumper() -> None:
    text = _read(STAGE1)
    assert (
        '_dump_duplicate_invocation "${_holders:-}" "flock"' in text
    ), "flock-busy branch must call the shared dumper with source='flock'"


def test_stage1_flag_guard_block_runs_before_flock() -> None:
    text = _read(STAGE1)
    flag_check_idx = text.find('if [ -f "$STAGE1_IN_PROGRESS_FLAG" ]; then')
    flock_attempt_idx = text.find('exec 200>"$STAGE1_LOCK_FILE"')
    assert flag_check_idx != -1, "flag-guard `[ -f $STAGE1_IN_PROGRESS_FLAG ]` missing"
    assert flock_attempt_idx != -1, "flock acquire missing"
    assert flag_check_idx < flock_attempt_idx, (
        "Round 5 flag-guard must appear BEFORE the flock acquire so a "
        "spawner that races us cannot beat the lock window"
    )


def test_stage1_flag_guard_parses_pid_and_checks_liveness() -> None:
    text = _read(STAGE1)
    assert (
        '_prev_pid="$(grep -E \'^pid=\' "$STAGE1_IN_PROGRESS_FLAG"' in text
    ), "guard must parse `pid=` line from flag content"
    assert (
        'kill -0 "$_prev_pid" 2>/dev/null' in text
    ), "guard must verify the holder PID is actually alive (kill -0)"


def test_stage1_flag_guard_verifies_holder_is_first_boot_stage1() -> None:
    text = _read(STAGE1)
    assert "*first-boot-stage1.sh*)" in text, (
        "guard must check holder cmdline against first-boot-stage1.sh "
        "to distinguish real collision from PID reuse"
    )


def test_stage1_flag_guard_calls_shared_dumper_with_flag_source() -> None:
    text = _read(STAGE1)
    assert (
        '_dump_duplicate_invocation "$_prev_pid" "flag"' in text
    ), "flag-collision branch must call shared dumper with source='flag'"


def test_stage1_flag_guard_removes_stale_flag() -> None:
    text = _read(STAGE1)
    assert text.count('rm -f "$STAGE1_IN_PROGRESS_FLAG"') >= 2


def test_stage1_flag_guard_atomic_acquire() -> None:
    text = _read(STAGE1)
    assert (
        '_flag_tmp="${STAGE1_IN_PROGRESS_FLAG}.tmp.$$"' in text
    ), "guard acquire must use a per-PID tempfile"
    assert (
        'mv "$_flag_tmp" "$STAGE1_IN_PROGRESS_FLAG"' in text
    ), "guard acquire must rename tempfile into place"


def test_stage1_flag_content_has_structured_fields() -> None:
    text = _read(STAGE1)
    for line in (
        "printf 'pid=%s\\n' \"$$\"",
        "printf 'started=%s\\n'",
        "printf 'cmdline=%s\\n' \"$_se_cmd\"",
        "printf 'rc_svcname=%s\\n' \"${RC_SVCNAME:-}\"",
    ):
        assert line in text, f"flag content missing field write: {line!r}"


def test_stage1_exit_trap_removes_in_progress_flag() -> None:
    text = _read(STAGE1)
    assert (
        'rm -f "$STAGE1_IN_PROGRESS_FLAG" 2>/dev/null || true' in text
    ), "EXIT trap must include best-effort `rm -f $STAGE1_IN_PROGRESS_FLAG`"
    assert (
        "' EXIT\n" in text or "' EXIT" in text
    ), "must register the cleanup as an EXIT trap"


def test_stage1_redundant_touch_removed() -> None:
    text = _read(STAGE1)
    assert 'touch "$STAGE1_IN_PROGRESS_FLAG"' not in text, (
        "Round 5: remove the post-phase-1 `touch` — it would clobber the "
        "structured content written by the guard block"
    )


def test_stage1_log_marker_for_flag_acquire() -> None:
    text = _read(STAGE1)
    assert (
        "Acquired STAGE1_IN_PROGRESS_FLAG" in text
    ), "flag acquire must emit a log marker for grep-based timeline reconstruction"


def test_stage_tracking_in_progress_paths_use_run_for_stage1() -> None:
    text = STAGE_TRACKING.read_text(encoding="utf-8", errors="replace")
    assert (
        '"${STAGE1_IN_PROGRESS_FLAG:-/run/gadnet/.stage1-in-progress}"' in text
    ), "stage-tracking.sh must honour exported STAGE1_IN_PROGRESS_FLAG with /run/gadnet/ fallback"
    assert (
        '"${STAGE2_IN_PROGRESS_FLAG:-/etc/gadnet/.stage2-in-progress}"' in text
    ), "stage-tracking.sh must honour exported STAGE2_IN_PROGRESS_FLAG"
    assert (
        '"${STAGE1_IN_PROGRESS_FLAG:-/etc/gadnet/.stage1-in-progress}"' not in text
    ), "Round 6 moved Stage 1 in-progress fallback off /etc/gadnet/"


def test_stage_tracking_no_var_lib_in_progress_literals() -> None:
    text = STAGE_TRACKING.read_text(encoding="utf-8", errors="replace")
    assert "/var/lib/gadnet/.stage1-in-progress" not in text
    assert "/var/lib/gadnet/.stage2-in-progress" not in text
