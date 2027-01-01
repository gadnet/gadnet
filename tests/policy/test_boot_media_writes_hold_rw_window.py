from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
FINALIZATION_SH = (
    REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "lbu" / "finalization.sh"
)


def _read() -> str:
    return FINALIZATION_SH.read_text(encoding="utf-8", errors="replace")


def _code(text: str) -> str:
    return "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )


def test_cmdline_write_is_not_an_unchecked_redirect() -> None:
    text = _code(_read())
    assert 'echo -n "$cmdline" > "${lbu_media}/cmdline.txt"' not in text, (
        "an unchecked redirect onto the boot media dies via errexit with only a "
        "line number; this write must report EROFS itself"
    )
    assert (
        'printf \'%s\' "$cmdline" > "${lbu_media}/cmdline.txt"' in text
    ), "cmdline.txt must still be written without a trailing newline"


def test_cmdline_write_failure_is_reported() -> None:
    text = _read()
    assert 'log "ERROR" "Failed to write ${lbu_media}/cmdline.txt"' in text, (
        "a failed cmdline.txt write must say so - without apkovl= the next boot "
        "ignores the overlay and re-runs Stage 1"
    )
    assert "/proc/mounts" in text, (
        "the failure path must dump the boot-media mount state; read-only there "
        "is the whole diagnosis"
    )


def test_cmdline_backup_failure_is_not_swallowed() -> None:
    text = _code(_read())
    assert (
        'cp "${lbu_media}/cmdline.txt" "${lbu_media}/cmdline.txt.backup" '
        "2>/dev/null || true" not in text
    ), (
        "the backup copy is the first write to fail when the media goes ro; "
        "swallowing it discards the earliest warning"
    )


def test_boot_media_write_windows_are_paired() -> None:
    text = _read()
    assert "_fin_boot_media_rw_begin() {" in text
    assert "_fin_boot_media_rw_end() {" in text

    body = text[text.index("finalize_stage1() {") :]
    opens = len(re.findall(r"^\s*_fin_boot_media_rw_begin\s*$", body, re.MULTILINE))
    closes = len(re.findall(r"^\s*_fin_boot_media_rw_end\s*$", body, re.MULTILINE))
    assert opens > 0, "finalize_stage1 writes to the boot media and must hold a window"
    assert closes >= opens, (
        f"unbalanced FAT rw windows in finalize_stage1: {opens} begin, "
        f"{closes} end - a leaked window keeps the card writable across a power cut"
    )


def test_window_helper_never_hard_fails() -> None:
    text = _read()
    start = text.index("_fin_boot_media_rw_begin() {")
    end = text.index("\n}\n", start)
    body = text[start:end]
    assert "return 0" in body, "the helper must fall through rather than fail"
    assert "return 1" not in body, (
        "failing to open a window must not be fatal - the bare remount may "
        "already have made the media writable"
    )
