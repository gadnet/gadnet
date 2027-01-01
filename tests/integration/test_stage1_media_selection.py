from __future__ import annotations

import os
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
GENERAL_SH = REPO_ROOT / "router/system/first-boot/lib/validation/general.sh"
FINALIZATION_SH = REPO_ROOT / "router/system/first-boot/lib/lbu/finalization.sh"

BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(
    BASH is None or os.name == "nt", reason="needs a POSIX bash (run under WSL)"
)


def _run(
    tmp_path: Path, media: str, *, media_dev: str, writable: bool
) -> tuple[int, str]:
    shims = tmp_path / "bin"
    shims.mkdir(exist_ok=True)
    (shims / "df").write_text(textwrap.dedent(f"""\
            #!/bin/bash
            path="${{@: -1}}"
            if [ "$path" = "/" ]; then dev=/dev/mmcblk0p2; fstype=ext4; else dev="{media_dev}"; fstype=vfat; fi
            case " $* " in
              *" -T "*) echo "Filesystem Type 1K-blocks Used Available Use% Mounted"; echo "$dev $fstype 1000000 40000 950000 4% $path" ;;
              *)        echo "Filesystem 1024-blocks Used Available Capacity Mounted"; echo "$dev 1000000 40000 950000 4% $path" ;;
            esac
            """))
    (shims / "mount").write_text(textwrap.dedent(f"""\
            #!/bin/bash
            echo "mount $*" >> "{tmp_path}/mount.log"
            /usr/bin/touch "{tmp_path}/remounted"
            exit 0
            """))
    (shims / "touch").write_text(textwrap.dedent(f"""\
            #!/bin/bash
            if [ "{int(writable)}" = "1" ] || [ -e "{tmp_path}/remounted" ]; then /usr/bin/touch "$@"; exit $?; fi
            echo "touch: cannot touch '$1': Read-only file system" >&2
            exit 1
            """))
    for f in shims.iterdir():
        f.chmod(0o755)
    script = textwrap.dedent(f"""\
        log() {{ echo "[$1] $2"; }}
        debug() {{ :; }}
        source "{GENERAL_SH}"
        check_media_space "{media}"
        """)
    env = {**os.environ, "PATH": f"{shims}:{os.environ.get('PATH', '')}"}
    stage1 = tmp_path / "scripts/deployment/first-boot/first-boot-stage1.sh"
    stage1.parent.mkdir(parents=True)
    (tmp_path / "scripts/lib").symlink_to(
        REPO_ROOT / "scripts/lib", target_is_directory=True
    )
    proc = subprocess.run(
        [BASH, "-c", script, str(stage1)],
        capture_output=True,
        text=True,
        env=env,
        cwd=REPO_ROOT,
    )
    return proc.returncode, proc.stdout + proc.stderr


def test_a_directory_on_the_root_filesystem_is_never_a_boot_medium(tmp_path):
    floppy = tmp_path / "floppy"
    floppy.mkdir()
    rc, out = _run(tmp_path, str(floppy), media_dev="/dev/mmcblk0p2", writable=True)
    assert rc == 1
    assert "not a mounted boot medium" in out
    assert not (tmp_path / "mount.log").exists(), "must not remount a rootfs dir"


def test_a_read_only_boot_partition_is_remounted_and_accepted(tmp_path):
    boot = tmp_path / "mmcblk0p1"
    boot.mkdir()
    rc, out = _run(tmp_path, str(boot), media_dev="/dev/mmcblk0p1", writable=False)
    assert rc == 0, out
    assert "Remounted" in out and "validated" in out
    assert "remount,rw,noatime" in (tmp_path / "mount.log").read_text()


def test_a_writable_boot_partition_passes_without_a_remount(tmp_path):
    boot = tmp_path / "mmcblk0p1"
    boot.mkdir()
    rc, out = _run(tmp_path, str(boot), media_dev="/dev/mmcblk0p1", writable=True)
    assert rc == 0, out
    assert not (tmp_path / "mount.log").exists()


def test_finalize_stage1_holds_the_rw_window_across_the_selection():
    text = FINALIZATION_SH.read_text(encoding="utf-8")
    body = text[text.index("finalize_stage1() {") :]
    begin = body.index("_fin_boot_media_rw_begin")
    mount = body.index("if ! mount_boot_partition; then")
    first_check = body.index('check_media_space "$media"')
    assert begin < mount < first_check, (
        "the FAT rw window must be open before mount_boot_partition and the "
        "check_media_space loop (2026-09-22 phase-15 race)"
    )
    end = body.index('log "INFO" "[OK] Persistent storage directories created')
    section = body[begin:end]
    for m in __import__("re").finditer(r"\n\s*return 1\n", section):
        preceding = section[: m.start()].rstrip().splitlines()[-1]
        assert "_fin_boot_media_rw_end" in preceding, (
            "return 1 inside the held window without _fin_boot_media_rw_end: "
            + preceding.strip()
        )
