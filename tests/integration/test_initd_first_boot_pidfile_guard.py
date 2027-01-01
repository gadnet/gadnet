from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
INITD = REPO_ROOT / "router" / "system" / "init.d"
INITD_FIRST_BOOT = INITD / "first-boot"
INITD_FIRST_BOOT_STAGE2 = INITD / "first-boot-stage2"
INITD_OVERLAY_CHECK = INITD / "overlay-check"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def test_initd_first_boot_declares_pidfile() -> None:
    text = _read(INITD_FIRST_BOOT)
    assert 'pidfile="/run/first-boot.pid"' in text, (
        "init.d/first-boot must declare local pidfile=/run/first-boot.pid "
        "so duplicate rc-service starts can be detected"
    )


def test_initd_first_boot_short_circuits_on_live_pid() -> None:
    text = _read(INITD_FIRST_BOOT)
    assert 'kill -0 "$existing_pid"' in text, (
        "init.d/first-boot must verify the pidfile's PID is alive before "
        "short-circuiting (kill -0)"
    )
    assert (
        "first-boot already running" in text
    ), "Duplicate dispatch must emit a recognizable einfo line"
    assert "ignoring duplicate start" in text


def test_initd_first_boot_cleans_pidfile_after_run() -> None:
    text = _read(INITD_FIRST_BOOT)
    occurrences = text.count('rm -f "$pidfile" 2>/dev/null || true')
    assert occurrences >= 2, (
        "init.d/first-boot must rm the pidfile both on stale-detection and "
        "after /bin/bash returns; found "
        f"{occurrences} occurrences"
    )


def test_initd_first_boot_stage2_declares_pidfile() -> None:
    text = _read(INITD_FIRST_BOOT_STAGE2)
    assert 'pidfile="/run/first-boot-stage2.pid"' in text, (
        "init.d/first-boot-stage2 must declare its own pidfile to mirror "
        "the Stage 1 guard"
    )


def test_initd_first_boot_stage2_short_circuits_on_live_pid() -> None:
    text = _read(INITD_FIRST_BOOT_STAGE2)
    assert 'kill -0 "$existing_pid"' in text
    assert "first-boot-stage2 already running" in text


def test_initd_first_boot_stage2_cleans_pidfile_on_both_exit_paths() -> None:
    text = _read(INITD_FIRST_BOOT_STAGE2)
    occurrences = text.count('rm -f "$pidfile" 2>/dev/null || true')
    assert occurrences >= 3, (
        "init.d/first-boot-stage2 must rm the pidfile on the stale path, "
        "the post-bash path, and the not-executable path; found "
        f"{occurrences} occurrences"
    )


def test_initd_first_boot_depend_extends_after() -> None:
    text = _read(INITD_FIRST_BOOT)
    assert "after hostname swclock overlay-check gadnet-initd-sync" in text, (
        "init.d/first-boot depend() must list gadnet-initd-sync in `after` "
        "to suppress the parallel race with the init.d rsync"
    )


def test_initd_first_boot_depend_declares_before() -> None:
    text = _read(INITD_FIRST_BOOT)
    assert "before gadnet first-boot-stage2" in text, (
        "init.d/first-boot depend() must declare `before gadnet "
        "first-boot-stage2` so default-runlevel transitions cannot race "
        "ahead of Stage 1"
    )


def test_overlay_check_self_heal_gated_by_pgrep() -> None:
    text = _read(INITD_OVERLAY_CHECK)
    assert "(^|[/[:space:]])first-boot-stage1\\.sh($|[[:space:]])" in text, (
        "overlay-check self-heal must use the anchored Round-6 pgrep regex "
        "so it matches only processes whose cmdline genuinely names the "
        "Stage 1 script"
    )
    assert (
        "! pgrep -f first-boot-stage1.sh >/dev/null 2>&1" not in text
    ), "Round 6 replaced the bare-token pgrep with the anchored regex form"


def test_initd_first_boot_stage2_uses_anchored_pgrep_regex() -> None:
    text = _read(INITD_FIRST_BOOT_STAGE2)
    assert (
        "(^|[/[:space:]])first-boot-stage1\\.sh($|[[:space:]])" in text
    ), "init.d/first-boot-stage2 must use the anchored Round-6 pgrep regex"
    assert (
        'pgrep -f "first-boot-stage1.sh"' not in text
    ), "Round 6 replaced the bare-token pgrep guard in first-boot-stage2"


def test_modified_initd_files_are_lf_only() -> None:
    for path in (INITD_FIRST_BOOT, INITD_FIRST_BOOT_STAGE2, INITD_OVERLAY_CHECK):
        raw = path.read_bytes()
        assert b"\r\n" not in raw, (
            f"{path.name} contains CRLF line endings (H1 hook would block); "
            "init.d scripts must be LF only or OpenRC's shebang parsing fails"
        )
