from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
INITD_DIR = REPO / "router" / "system" / "init.d"
DEPLOYMENT_DIR = REPO / "scripts" / "deployment"
INSTALLER = DEPLOYMENT_DIR.parents[1] / "image" / "build-lib" / "gadnet-install.sh"
SYNC_SCRIPT = DEPLOYMENT_DIR / "sync-initd-from-gadnet-tree.sh"

UNREGISTERED_BY_DESIGN = {
    "gadnet-worker": (
        "started only in separate_process worker mode; the script itself notes "
        "that an accidental rc-update add must never launch it"
    ),
    "gadnet-enforcer": (
        "same guard as gadnet-worker - starts with no daemon unless explicitly "
        "enabled"
    ),
    "ippeveprinter": (
        "two-gated on PRINT_MODE=audit AND a Stage 2 admin; enabled at runtime, "
        "never at build"
    ),
    "avahi-daemon": (
        "package-provided unit that GADNET overrides in place; enabled by the "
        "mDNS reflector path, not by the image build"
    ),
    "redis": "package-provided; enabled by first-boot (lib/apps/redis.sh)",
    "bridge-interfaces": (
        "enabled by first-boot (lib/stages/stage2-finalize.sh) once the zone "
        "layout exists, not at build time"
    ),
}


def _init_scripts() -> list[str]:
    return sorted(
        p.name
        for p in INITD_DIR.iterdir()
        if p.is_file() and p.suffix != ".md" and not p.name.startswith(".")
    )


def _wiring_corpus() -> str:
    chunks: list[str] = []
    tracked = subprocess.check_output(
        [
            "git",
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            "scripts/deployment",
            "image",
            "router/system/first-boot",
        ],
        cwd=REPO,
    )
    for name in tracked.decode("utf-8").split("\0"):
        if not name:
            continue
        path = REPO / name
        if not path.is_file() or path.parent == INITD_DIR:
            continue
        if path.suffix in {".md", ".img", ".gz"}:
            continue
        try:
            chunks.append(path.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
    return "\n".join(chunks)


CORPUS = _wiring_corpus()


@pytest.mark.parametrize("name", _init_scripts())
def test_every_init_script_is_registered_or_documented(name: str) -> None:
    if name in UNREGISTERED_BY_DESIGN:
        pytest.skip(f"{name}: {UNREGISTERED_BY_DESIGN[name]}")

    installed = re.search(
        rf"install_initd_service\s+\S+\s+[\"']{re.escape(name)}[\"']",
        CORPUS,
    )
    rc_added = re.search(rf"rc-update\s+add\s+[\"']?{re.escape(name)}[\"']?\b", CORPUS)

    assert installed or rc_added, (
        f"router/system/init.d/{name} is installed by nothing. Register it "
        f"with install_initd_service in build-lib/gadnet-install.sh, or add it "
        f"to UNREGISTERED_BY_DESIGN in this test with the reason."
    )


def test_update_recover_is_registered_in_the_boot_runlevel() -> None:
    text = INSTALLER.read_text(encoding="utf-8")
    assert re.search(
        r"install_initd_service\s+\"\$update_recover_src\"\s+"
        r"\"gadnet-update-recover\"\s+\"boot\"",
        text,
    ), "gadnet-update-recover must be installed into the boot runlevel"


@pytest.mark.parametrize("service", ["gadnet-update-recover", "boot-window-cleanup"])
def test_boot_safety_service_is_refreshed_by_the_initd_sync_allowlist(
    service: str,
) -> None:
    text = SYNC_SCRIPT.read_text(encoding="utf-8")
    scripts = re.search(r'^SCRIPTS="([^"]*)"$', text, re.MULTILINE)
    assert scripts is not None
    assert (
        service in scripts[1].split()
    ), f"{service} missing from the SCRIPTS allowlist in sync-initd-from-gadnet-tree.sh"


def test_update_recover_is_not_in_the_lbu_critical_files() -> None:
    hook = INITD_DIR.parent / "lbu-hooks" / "99-verify-critical-files.sh"
    if not hook.exists():
        pytest.skip("lbu critical-files hook not present")
    assert "gadnet-update-recover" not in hook.read_text(encoding="utf-8")
