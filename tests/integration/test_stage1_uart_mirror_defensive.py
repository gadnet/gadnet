from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
STAGE1_SH = REPO_ROOT / "router" / "system" / "first-boot" / "first-boot-stage1.sh"


def _read() -> str:
    return STAGE1_SH.read_text(encoding="utf-8", errors="replace")


def test_uart_mirror_uses_coproc_not_process_substitution() -> None:
    text = _read()
    forbidden = 'exec > >(tee -a /dev/ttyAMA0 >> "$FIRST_BOOT_LOG") 2>&1'
    live_hits = [
        ln
        for ln in text.splitlines()
        if forbidden in ln and not ln.lstrip().startswith("#")
    ]
    assert (
        not live_hits
    ), f"regression: process-substitution exec re-introduced on live line(s): {live_hits!r} — would silently exit Stage 1 on tee failure (S1-CRIT-01)"
    assert (
        'coproc _PHASE10_UART_TEE { tee -a /dev/ttyAMA0 >> "$FIRST_BOOT_LOG"; }' in text
    ), "UART mirror must spawn tee via `coproc _PHASE10_UART_TEE { tee ... }`"


def test_uart_mirror_probes_writability_before_touching_fds() -> None:
    text = _read()
    assert (
        'if echo "" >/dev/ttyAMA0 2>/dev/null; then' in text
    ), "UART mirror must probe /dev/ttyAMA0 writability before saving parent FDs"


def test_uart_mirror_neutralises_sigpipe() -> None:
    text = _read()
    assert (
        "trap '' PIPE" in text
    ), "UART mirror must install `trap '' PIPE` so tee-death doesn't kill the parent shell"
    assert "trap - PIPE" in text, "UART mirror teardown must restore PIPE trap"


def test_uart_mirror_reaps_coproc_on_phase10_failure_and_success() -> None:
    text = _read()
    reap_blocks = text.count('kill "$_PHASE10_UART_TEE_PID" 2>/dev/null || true')
    assert reap_blocks >= 2, (
        f"UART coproc PID must be killed in both the setup_redis failure path "
        f"and the phase_complete success path; found {reap_blocks} reap call(s)"
    )
    wait_blocks = text.count('wait "$_PHASE10_UART_TEE_PID" 2>/dev/null || true')
    assert wait_blocks >= 2, (
        f"UART coproc PID must be waited on after kill in both code paths; "
        f"found {wait_blocks} wait call(s)"
    )


def test_uart_mirror_restores_fds_on_coproc_spawn_failure() -> None:
    text = _read()
    assert (
        "UART tee coproc failed to spawn" in text
    ), "Recovery branch must log a clear WARN when coproc spawn fails"


def test_setup_redis_still_runs_in_parent_shell() -> None:
    text = _read()
    assert (
        "if ! setup_redis; then" in text
    ), "setup_redis must be called in parent shell (no subshell, no pipe)"
    assert (
        "setup_redis |" not in text
    ), "setup_redis must not be piped (export GADNET_REDIS_TEMP_FILE must survive into phase 11)"
    assert (
        "( setup_redis )" not in text
    ), "setup_redis must not be wrapped in a subshell"
