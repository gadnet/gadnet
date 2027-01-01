from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SYNC_SCRIPT = REPO_ROOT / "scripts" / "deployment" / "sync-initd-from-gadnet-tree.sh"


def _read() -> str:
    return SYNC_SCRIPT.read_text(encoding="utf-8", errors="replace")


def test_sync_initd_uses_install_T_for_atomic_rename() -> None:
    text = _read()
    assert "install -m 0755 -T" in text, (
        "sync-initd must use `install -m 0755 -T` (atomic rename) instead "
        "of direct `cp -f src dst` (audit S1-MED-04)"
    )


def test_sync_initd_uses_mktemp_staging() -> None:
    text = _read()
    assert (
        "mktemp" in text
    ), "sync-initd must stage to a mktemp file before the atomic install"
    assert (
        ".gadnet-sync." in text
    ), "staging file pattern must include .gadnet-sync. for easy cleanup"


def test_sync_initd_crlf_strip_on_staging_not_destination() -> None:
    text = _read()
    lines = text.splitlines()
    sed_idx = None
    install_idx = None
    for i, line in enumerate(lines):
        if "sed -i 's/\\r$//' \"$_staging\"" in line:
            sed_idx = i
        if "install -m 0755 -T" in line:
            install_idx = i
    assert (
        sed_idx is not None
    ), 'CRLF strip must target the staging file (`sed -i ... "$_staging"`)'
    assert install_idx is not None, "no install -T line found"
    assert sed_idx < install_idx, (
        "CRLF strip must occur BEFORE the atomic install (or the rename " "is defeated)"
    )


def test_sync_initd_no_legacy_direct_cp_to_destination() -> None:
    text = _read()
    assert (
        'cp -f "$src" "$dst"' not in text
    ), "Round 6 removed the legacy direct `cp -f src dst` to the destination"


def test_sync_initd_cleanup_on_failure() -> None:
    text = _read()
    assert (
        'rm -f "$_staging"' in text
    ), "sync-initd must clean up the staging file on both success and failure paths"
