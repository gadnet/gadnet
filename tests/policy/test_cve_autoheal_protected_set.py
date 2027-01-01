from __future__ import annotations

import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from cve_autoheal import (  # noqa: E402
    MIN_PROTECTED_ROWS,
    parse_vendor_exceptions,
    protected_apk_pins,
    protected_row_for,
)

CLAUDE_MD = REPO_ROOT / "docs" / "security" / "vendor-exceptions.md"
BUILD_LIB = REPO_ROOT / "image" / "build-lib"

EXPECTED = (
    "linux-rpi",
    "openssl",
    "hostapd",
    "unbound",
    "unbound-libs",
    "unbound-openrc",
    "python3",
    "avahi",
    "avahi-tools",
    "curl",
    "cups-filters",
    "cups-libs",
)


def test_the_real_table_protects_every_documented_pin() -> None:
    exact, prefixes, readable = protected_apk_pins(CLAUDE_MD, BUILD_LIB)
    assert readable, "the shipped vendor-exception table must parse"
    missing = [
        name for name in EXPECTED if protected_row_for(name, exact, prefixes) is None
    ]
    assert not missing, f"unprotected vendor-exception pins: {missing}"
    assert len(exact) >= MIN_PROTECTED_ROWS


def test_each_protected_row_can_explain_itself() -> None:
    exact, _, _ = protected_apk_pins(CLAUDE_MD, BUILD_LIB)
    for name in EXPECTED:
        row = exact[name]
        assert row.site, f"{name} has no site"
        assert row.rationale, f"{name} has no rationale"
        if row.source == "CLAUDE.md":
            assert row.revisit_by, f"{name} has no revisit-by date"


def test_the_py3_prefix_family_is_protected() -> None:
    exact, prefixes, _ = protected_apk_pins(CLAUDE_MD, BUILD_LIB)
    assert prefixes, "the python3 row documents a py3-* sibling family"
    assert protected_row_for("py3-scikit-learn", exact, prefixes) is not None


def test_an_apkbuild_variable_is_not_mistaken_for_a_package() -> None:
    rows = parse_vendor_exceptions(CLAUDE_MD.read_text(encoding="utf-8"))
    assert "pkgver" not in rows
    assert "pkgrel" not in rows


def test_deleting_the_unbound_rows_does_not_unprotect_the_local_build(
    tmp_path: Path,
) -> None:
    stripped = "\n".join(
        line
        for line in CLAUDE_MD.read_text(encoding="utf-8").splitlines()
        if "unbound" not in line.lower()
    )
    claude_copy = tmp_path / "CLAUDE.md"
    claude_copy.write_text(stripped, encoding="utf-8")

    exact, prefixes, readable = protected_apk_pins(claude_copy, BUILD_LIB)
    assert readable, "the remaining rows should still parse"
    row = protected_row_for("unbound", exact, prefixes)
    assert row is not None, "unbound lost its protection when the row was removed"
    assert row.source == "APKBUILD"
    assert "APKBUILD" in row.site


def test_a_renamed_heading_protects_everything_rather_than_nothing(
    tmp_path: Path,
) -> None:
    renamed = CLAUDE_MD.read_text(encoding="utf-8").replace(
        "#### Vendor exceptions", "#### Vendor notes"
    )
    claude_copy = tmp_path / "CLAUDE.md"
    claude_copy.write_text(renamed, encoding="utf-8")

    exact, _, readable = protected_apk_pins(claude_copy, BUILD_LIB)
    assert not readable, "a table that cannot be found must not read as parsed"
    assert "unbound" in exact


def test_a_new_local_build_is_protected_with_no_edit_anywhere(
    tmp_path: Path,
) -> None:
    build_lib = tmp_path / "build-lib"
    shutil.copytree(BUILD_LIB, build_lib, dirs_exist_ok=True)
    invented = build_lib / "hostapd-sae" / "APKBUILD"
    invented.parent.mkdir(parents=True, exist_ok=True)
    invented.write_text(
        'pkgname=hostapd-sae\npkgver=2.11\nsubpackages="$pkgname-openrc:openrc"\n',
        encoding="utf-8",
    )
    exact, prefixes, _ = protected_apk_pins(CLAUDE_MD, build_lib)
    assert protected_row_for("hostapd-sae", exact, prefixes) is not None
    assert protected_row_for("hostapd-sae-openrc", exact, prefixes) is not None
