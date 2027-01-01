from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "card-updater"


def test_embedded_release_key_is_the_routers() -> None:
    embedded = (TOOL / "internal" / "release" / "anchor.pem").read_bytes()
    assert embedded == (ROOT / "config" / "release-public-key-slhdsa.pem").read_bytes()


def test_handoff_names_match_the_restore_script() -> None:
    go = (TOOL / "internal" / "card" / "handoff.go").read_text(encoding="utf-8")
    sh = (ROOT / "scripts" / "lib" / "offline-restore.sh").read_text(encoding="utf-8")
    go_names = dict(re.findall(r'^\s*(\w+File)\s*=\s*"([^"]+)"', go, re.MULTILINE))
    sh_names = dict(re.findall(r'^OFFLINE_(\w+)="([^"]+)"', sh, re.MULTILINE))
    assert go_names == {
        "HandoffFile": sh_names["HANDOFF"],
        "OverlayFile": sh_names["OVERLAY"],
        "ExtrasFile": sh_names["EXTRAS"],
        "ReadyFile": sh_names["READY"],
    }


def test_root_extras_match_the_migration_tool() -> None:
    go = (TOOL / "internal" / "source" / "source.go").read_text(encoding="utf-8")
    py = (ROOT / "scripts" / "lib" / "apkovl_migrate.py").read_text(encoding="utf-8")
    block = re.search(r"RootExtras = \[\]string\{(.*?)\}", go, re.DOTALL).group(1)
    go_extras = re.findall(r'"([^"]+)"', block)
    py_block = re.search(r"ROOT_EXTRAS = \((.*?)\)", py, re.DOTALL).group(1)
    assert go_extras == re.findall(r'"([^"]+)"', py_block)
    go_boot = re.findall(
        r'"([^"]+)"',
        re.search(r"BootExtras = \[\]string\{(.*?)\}", go, re.DOTALL).group(1),
    )
    py_boot = re.findall(
        r'"([^"]+)"', re.search(r"BOOT_EXTRAS = \((.*?)\)", py, re.DOTALL).group(1)
    )
    assert go_boot == py_boot


def test_root_extra_dirs_match_the_migration_tool() -> None:
    go = (TOOL / "internal" / "source" / "source.go").read_text(encoding="utf-8")
    py = (ROOT / "scripts" / "lib" / "apkovl_migrate.py").read_text(encoding="utf-8")
    go_dirs = re.findall(
        r'"([^"]+)"',
        re.search(r"RootExtraDirs = \[\]string\{(.*?)\}", go, re.DOTALL).group(1),
    )
    py_dirs = re.findall(
        r'"([^"]+)"',
        re.search(r"ROOT_EXTRA_DIRS = \((.*?)\)", py, re.DOTALL).group(1),
    )
    assert go_dirs == py_dirs and go_dirs
