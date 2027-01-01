from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
STAGE1_SH = REPO_ROOT / "router" / "system" / "first-boot" / "first-boot-stage1.sh"


def _read() -> str:
    return STAGE1_SH.read_text(encoding="utf-8", errors="replace")


REQUIRED_BREADCRUMBS = (
    'log "INFO" "pre_phase10:substep=after_udev_block"',
    'log "INFO" "pre_phase10:substep=after_pre_phase10_sync"',
    'log "INFO" "pre_phase10:substep=before_uart_check"',
    'log "INFO" "pre_phase10:substep=before_uart_probe"',
    'log "INFO" "pre_phase10:substep=before_uart_save_fd"',
    'log "INFO" "pre_phase10:substep=before_uart_coproc"',
    'log "INFO" "pre_phase10:substep=before_uart_dup',
    'log "INFO" "pre_phase10:substep=after_uart_dup uart_mirror=on"',
    'log "INFO" "pre_phase10:substep=before_phase_start_10',
)


def test_all_breadcrumbs_present() -> None:
    text = _read()
    missing = [bc for bc in REQUIRED_BREADCRUMBS if bc not in text]
    assert (
        not missing
    ), f"Missing pre_phase10 breadcrumbs (S1-CRIT-01 Track 1): {missing!r}"


def test_breadcrumbs_appear_before_phase_start_10() -> None:
    text = _read()
    phase_start_10_idx = text.find('phase_start 10 "Configuring Redis database"')
    assert phase_start_10_idx > 0, "phase_start 10 banner missing"
    bc_idx = text.find("pre_phase10:substep=before_phase_start_10")
    assert bc_idx > 0, "before_phase_start_10 breadcrumb missing"
    assert (
        bc_idx < phase_start_10_idx
    ), "before_phase_start_10 breadcrumb must be logged BEFORE phase_start 10"


def test_breadcrumb_after_udev_block_appears_after_post_write_log() -> None:
    text = _read()
    post_write = text.find("udev_rules post-write ifaces=")
    assert post_write > 0, "udev_rules post-write anchor log line missing"
    after_udev = text.find("pre_phase10:substep=after_udev_block")
    assert after_udev > 0, "after_udev_block breadcrumb missing"
    assert (
        after_udev > post_write
    ), "after_udev_block breadcrumb must follow udev_rules post-write log line"
