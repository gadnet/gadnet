from __future__ import annotations

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
LOGGING_SH = (
    REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "core" / "logging.sh"
)
STAGE1_SH = REPO_ROOT / "router" / "system" / "first-boot" / "first-boot-stage1.sh"
STAGE2_SH = REPO_ROOT / "router" / "system" / "first-boot" / "first-boot-stage2.sh"
REDIS_SH = REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "apps" / "redis.sh"
STARTUP_CORE_SH = (
    REPO_ROOT
    / "router"
    / "system"
    / "first-boot"
    / "lib"
    / "services"
    / "startup"
    / "core.sh"
)
RESTART_SH = (
    REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "stages" / "restart.sh"
)


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


def test_sync_logs_immediate_accepts_mode_argument() -> None:
    text = _read(LOGGING_SH)
    assert 'local mode="${2:-fast}"' in text, (
        "sync_logs_immediate must accept a 2nd positional arg "
        "with `${2:-fast}` default (Round 7 audit S1-SYNC-HANG)"
    )


def test_fast_mode_short_circuits_on_worker_alive() -> None:
    text = _read(LOGGING_SH)
    assert (
        '[ "$mode" = "fast" ]' in text
    ), "fast-mode short-circuit must check the `mode` arg explicitly"
    assert (
        'kill -0 "$BACKGROUND_SYNC_PID" 2>/dev/null' in text
    ), "fast-mode short-circuit must verify the bg-sync worker is alive"


def test_fast_mode_short_circuit_writes_marker_and_returns() -> None:
    text = _read(LOGGING_SH)
    assert "Mode: fast (worker pid=$BACKGROUND_SYNC_PID)" in text, (
        "fast-mode marker must record `Mode: fast (worker pid=...)` so an "
        "SD-extracting operator can tell which path ran"
    )
    fast_idx = text.find('[ "$mode" = "fast" ]')
    cp_idx = text.find("for logfile in /var/log/gadnet/*.log")
    assert fast_idx > 0 and cp_idx > 0
    assert fast_idx < cp_idx, (
        "fast-mode short-circuit must appear BEFORE the cp loop "
        "(otherwise the cp runs first, defeating the purpose)"
    )


def test_fast_mode_uses_targeted_sync_on_marker() -> None:
    text = _read(LOGGING_SH)
    assert 'timeout 5 sync -- "$logs_dir/.last-sync"' in text, (
        "fast-mode short-circuit must fsync ONLY the .last-sync marker "
        "(not whole-system, not all logs) — bounded < 100ms"
    )


def test_full_mode_replaces_whole_system_sync_with_targeted() -> None:
    text = _read(LOGGING_SH)
    assert "timeout 30 sync 2>/dev/null" not in text, (
        "Round 7 removed `timeout 30 sync` (whole-system fsync that blocks "
        "on apk/openssl/redis dirty pages)"
    )
    assert (
        'timeout 5 sync -- "$logs_dir"/*.log "$logs_dir/.last-sync" 2>/dev/null' in text
    ), (
        "Round 7 full-mode must use `timeout 5 sync -- FILES` (file-targeted) "
        "so the fsync only waits for OUR log copies, not the whole system"
    )


def test_marker_records_mode_full_in_full_path() -> None:
    text = _read(LOGGING_SH)
    assert "Mode: full" in text, (
        "full-mode marker must record `Mode: full` so an SD operator can "
        "distinguish the two paths"
    )


def test_legacy_sync_timeout_kmsg_message_replaced() -> None:
    text = _read(LOGGING_SH)
    assert (
        "sync timeout after 30s" not in text
    ), "Round 7 removed the legacy `sync timeout after 30s` kmsg message"
    assert (
        "targeted sync timeout after 5s" in text
    ), "Round 7 added `targeted sync timeout after 5s` kmsg message"


def test_fatal_error_uses_full_mode() -> None:
    text = _read(LOGGING_SH)
    assert 'sync_logs_immediate "fatal_error" "full"' in text, (
        "fatal_error() in logging.sh must pass `full` (about to exit 1, "
        "worker may not have another cycle)"
    )


def test_log_with_sync_error_branch_uses_full_mode() -> None:
    text = _read(LOGGING_SH)
    assert 'sync_logs_immediate "error: $message" "full"' in text, (
        "log_with_sync ERROR branch must pass `full` — operator forensics "
        "needs synchronous cp + sync at ERROR-tier log lines"
    )


def test_worker_calls_sync_logs_immediate_without_mode_arg() -> None:
    text = _read(LOGGING_SH)
    assert "sync_logs_immediate periodic_sync 2>/dev/null" in text, (
        "worker body must call `sync_logs_immediate periodic_sync` with " "one arg only"
    )
    assert 'sync_logs_immediate periodic_sync "full"' not in text, (
        "worker body must NOT pass `full` explicitly — the fall-through is "
        "by construction (BACKGROUND_SYNC_PID unset in child)"
    )


def test_background_sync_pid_set_after_worker_spawn() -> None:
    text = _read(LOGGING_SH)
    lines = text.splitlines()
    spawn_idx = None
    set_idx = None
    for i, line in enumerate(lines):
        if "setsid bash -c" in line and "gadnet-bg-sync" in line:
            spawn_idx = i
        if "BACKGROUND_SYNC_PID=$!" in line and set_idx is None:
            set_idx = i
    assert spawn_idx is not None, "no `setsid bash -c ... gadnet-bg-sync` spawn found"
    assert set_idx is not None, "no `BACKGROUND_SYNC_PID=$!` assignment found"
    assert spawn_idx < set_idx, (
        "BACKGROUND_SYNC_PID MUST be set AFTER the worker spawn line so the "
        "child cannot see it (this is the fall-through invariant)"
    )


def test_redis_checkpoint_remains_default_fast() -> None:
    text = _read(REDIS_SH)
    assert 'sync_logs_immediate "phase10_$ckpt" 2>/dev/null' in text, (
        "_redis_checkpoint MUST keep its bare single-arg sync_logs_immediate "
        "call so it defaults to fast — that's the whole point of Round 7"
    )
    assert (
        'sync_logs_immediate "phase10_$ckpt" "full"' not in text
    ), "_redis_checkpoint MUST NOT pass `full` — that re-introduces the hang"


def test_sync_after_phase_remains_default_fast() -> None:
    text = _read(LOGGING_SH)
    assert 'sync_logs_immediate "stage${stage}_phase${phase}_complete"' in text, (
        "sync_after_phase must call sync_logs_immediate with single arg "
        "(defaults to fast — happy-path boundaries don't need full)"
    )


HARD_FAILURE_SITES = [
    (STAGE1_SH, "stage1_flag_collision"),
    (STAGE1_SH, "stage1_concurrent_collision"),
    (STAGE1_SH, "phase1_failed"),
    (STAGE1_SH, "phase2_failed"),
    (STAGE1_SH, "phase3_failed"),
    (STAGE1_SH, "phase4_failed"),
    (STAGE1_SH, "phase5_failed"),
    (STAGE1_SH, "phase6_failed"),
    (STAGE1_SH, "phase7_failed"),
    (STAGE1_SH, "phase9_failed"),
    (STAGE1_SH, "phase10_failed"),
    (STAGE1_SH, "phase11_failed"),
    (STAGE1_SH, "phase12_failed"),
    (STAGE1_SH, "phase12_install_failed"),
    (STAGE1_SH, "phase12_stage2_failed"),
    (STAGE1_SH, "phase13_failed"),
    (STAGE1_SH, "phase14_failed"),
    (STAGE1_SH, "phase15_finalize_failed"),
    (STAGE1_SH, "stage1_complete_pre_restart"),
    (STAGE1_SH, "stage1_exit"),
    (STAGE2_SH, "stage2_concurrent_collision"),
    (REDIS_SH, "phase10_urandom_fail"),
    (STARTUP_CORE_SH, "gadnet_start_failed"),
    (STARTUP_CORE_SH, "gadnet_process_died"),
    (STARTUP_CORE_SH, "gadnet_health_timeout"),
    (RESTART_SH, "final_lbu_commit_failed"),
]


@pytest.mark.parametrize("path,context", HARD_FAILURE_SITES)
def test_hard_failure_site_passes_full_mode(path: Path, context: str) -> None:
    text = _read(path)
    needle = f'sync_logs_immediate "{context}" "full"'
    assert needle in text, (
        f'{path.name}: hard-failure site `{context}` must pass `"full"` '
        f"as the 2nd arg so the cp loop runs synchronously regardless of "
        f"worker state (Round 7 audit S1-SYNC-HANG)"
    )


def test_stage1_error_line_trap_uses_full_mode() -> None:
    text = _read(STAGE1_SH)
    assert (
        'sync_logs_immediate "stage1_error_line_${line_number}" "full"' in text
    ), "ERR trap's sync_logs_immediate must pass `full` (about to die)"


HAPPY_PATH_SITES = [
    (STARTUP_CORE_SH, "gadnet_started_ok"),
    (STARTUP_CORE_SH, "gadnet_soft_pass"),
]


@pytest.mark.parametrize("path,context", HAPPY_PATH_SITES)
def test_happy_path_site_does_not_pass_full(path: Path, context: str) -> None:
    text = _read(path)
    bad = f'sync_logs_immediate "{context}" "full"'
    assert bad not in text, (
        f"{path.name}: happy-path site `{context}` MUST stay default-fast "
        f"(passing `full` re-introduces the phase-10 throttle)"
    )
    assert f'sync_logs_immediate "{context}"' in text, (
        f"{path.name}: happy-path site `{context}` must still call "
        f"sync_logs_immediate (just without `full`)"
    )


def test_round_6_lbu_pause_intact() -> None:
    text = _read(RESTART_SH)
    assert "[LBU] paused bg-sync" in text, "lbu-commit bg-sync pause marker missing"
    assert "[LBU] resumed bg-sync" in text, "lbu-commit bg-sync resume marker missing"


def test_phase10_5s_bg_sync_accelerator_removed() -> None:
    text = _read(STAGE1_SH)
    active_lines = [
        line
        for line in text.splitlines()
        if "start_background_log_sync 5" in line and not line.lstrip().startswith("#")
    ]
    assert not active_lines, (
        "Round 7 removed the Phase-10 5s accelerator — `start_background_log_sync 5` "
        f"must NOT appear in active code of first-boot-stage1.sh; found: {active_lines}"
    )
    assert (
        "start_background_log_sync 30" in text
    ), "Stage 1 startup must still kick off the worker at the 30s steady-state cycle"


def test_round_6_uart_mirror_exec_intact() -> None:
    text = _read(STAGE1_SH)
    assert (
        'exec > >(tee -a /dev/ttyAMA0 >> "$FIRST_BOOT_LOG") 2>&1' in text
    ), "Round-6 Phase 10 UART mirror exec must remain intact"


def test_round_6_setsid_bg_sync_argv0_intact() -> None:
    text = _read(LOGGING_SH)
    assert (
        'setsid bash -c "$_worker_body" gadnet-bg-sync' in text
    ), "Round-6 setsid bg-sync worker spawn pattern must remain intact"


def test_stage2_sync_wrapper_accepts_a_mode_argument() -> None:
    text = _read(STAGE2_SH)
    assert (
        'local dispatch="${1:-background}"' in text
    ), "sync_logs_to_sd's first arg selects background/foreground dispatch"
    assert 'local mode="${2:-}"' in text, (
        "sync_logs_to_sd must accept the sync mode as its second argument; "
        "hardcoding it is what made every Stage 2 failure site marker-only"
    )


def test_stage2_sync_wrapper_does_not_hardcode_fast() -> None:
    text = _read(STAGE2_SH)
    assert 'sync_logs_immediate "stage2_checkpoint" "fast"' not in text, (
        "sync_logs_to_sd must not hardcode fast mode - fast copies NO files, "
        "it only stamps .last-sync (logging.sh fast-mode short-circuit)"
    )
    assert (
        'sync_logs_immediate "stage2_checkpoint" "${mode:-full}"' in text
    ), "foreground callers must default to full so the cp loop actually runs"


def test_stage2_exit_trap_syncs_foreground_full() -> None:
    text = _read(STAGE2_SH)
    assert "sync_logs_to_sd foreground full' EXIT" in text, (
        "the EXIT trap is the last chance to get fbs2.log onto the card; "
        "it must be foreground (a forked child dies with the script) and full"
    )


def test_stage2_cleanup_on_failure_syncs_foreground_full() -> None:
    text = _read(STAGE2_SH)
    start = text.index("cleanup_on_failure() {")
    end = text.index("\nBOOT_LOOP_COUNTER_FILE=", start)
    body = text[start:end]
    calls = [
        line.strip()
        for line in body.splitlines()
        if line.strip().startswith("sync_logs_to_sd")
    ]
    assert calls, "cleanup_on_failure must still sync logs before exiting"
    for call in calls:
        assert call == "sync_logs_to_sd foreground full", (
            f"cleanup_on_failure is a hard-failure site; `{call}` must be "
            "`sync_logs_to_sd foreground full`"
        )


def test_full_mode_syncs_the_tmpfs_fallback_log() -> None:
    text = _read(LOGGING_SH)
    assert 'for _fb_log in "${FIRST_BOOT_LOG:-}"' in text, (
        "full mode must also copy FIRST_BOOT_LOG when it lives outside "
        "/var/log/gadnet (the /tmp fallback), or a failure that triggered the "
        "fallback leaves no record at all"
    )


def test_coreutils_listed_in_alpine_packages() -> None:
    pkg_sh = REPO_ROOT / "image" / "build-lib" / "alpine-packages.sh"
    text = pkg_sh.read_text(encoding="utf-8", errors="replace")
    assert "coreutils" in text, (
        "GNU coreutils MUST be in the Alpine package list — the Round-7 "
        "`sync -- FILES` form is a coreutils extension (busybox sync does "
        "not accept file args)"
    )
