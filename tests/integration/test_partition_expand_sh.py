from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
EXPAND = REPO / "router/system/first-boot/lib/system/partition-expand.sh"

BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash unavailable on this host")

DISK_SECTORS = 60_972_480
P2_START = 2_099_200
P2_BUILD_SECTORS = 6_289_408
AVAILABLE_SECTORS = DISK_SECTORS - P2_START
BLOCK_SIZE = 4096


def _write(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8", newline="\n")
    path.chmod(0o755)


PASSTHROUGH = ("grep", "sed", "head", "awk", "cat", "expr")


def _make_stubs(bin_dir: Path, state: Path, *, omit: tuple[str, ...] = ()) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    s = state.as_posix()

    for name in PASSTHROUGH:
        real = shutil.which(name)
        if real is None:  # pragma: no cover
            pytest.skip(f"{name} unavailable on this host")
        target = bin_dir / name
        try:
            target.symlink_to(real)
        except (OSError, NotImplementedError):
            _write(target, f'#!/bin/sh\nexec "{Path(real).as_posix()}" "$@"\n')

    _write(
        bin_dir / "blockdev",
        "#!/bin/sh\n"
        'case "$1" in\n'
        f"  --getsz)     cat {s}/disk_sectors ;;\n"
        f"  --getsize64) cat {s}/part_bytes ;;\n"
        "  *) exit 1 ;;\n"
        "esac\n",
    )

    _write(
        bin_dir / "sfdisk",
        "#!/bin/sh\n"
        f"S={s}\n"
        'if [ "$1" = "-d" ]; then\n'
        '    echo "label: dos"\n'
        '    echo "unit: sectors"\n'
        '    echo ""\n'
        '    echo "/dev/mmcblk0p1 : start=        2048, size=     2097152, type=c"\n'
        f'    echo "/dev/mmcblk0p2 : start=  {P2_START}, size=  $(cat "$S"/part_sectors), type=83"\n'
        "    exit 0\n"
        "fi\n"
        'if [ "$1" = "-N" ]; then\n'
        '    echo "$2" >> "$S"/sfdisk_n_calls\n'
        '    if [ -f "$S"/sfdisk_fails ]; then exit 1; fi\n'
        f'    echo {AVAILABLE_SECTORS} > "$S"/part_sectors\n'
        f'    expr {AVAILABLE_SECTORS} "*" 512 > "$S"/part_bytes\n'
        "    exit 0\n"
        "fi\n"
        "exit 1\n",
    )

    _write(
        bin_dir / "partx",
        "#!/bin/sh\n"
        f"S={s}\n"
        'if [ -f "$S"/partx_fails ]; then exit 1; fi\n'
        "# A kernel that refuses BLKPG_RESIZE_PARTITION reports success but the\n"
        "# partition device keeps its old size.\n"
        'if [ -f "$S"/kernel_stale ]; then\n'
        f'    expr {P2_BUILD_SECTORS} "*" 512 > "$S"/part_bytes\n'
        "fi\n"
        "exit 0\n",
    )

    _write(
        bin_dir / "resize2fs",
        "#!/bin/sh\n"
        f"S={s}\n"
        'if [ -f "$S"/resize_noop ]; then\n'
        "    # Exit 0 while leaving the filesystem exactly as it was.\n"
        '    echo "The filesystem is already sized. Nothing to do!"\n'
        "    exit 0\n"
        "fi\n"
        'cat "$S"/part_bytes > "$S"/fs_bytes\n'
        'echo "The filesystem on $1 is now longer."\n'
        "exit 0\n",
    )

    _write(
        bin_dir / "dumpe2fs",
        "#!/bin/sh\n"
        f"S={s}\n"
        'echo "Filesystem volume name:   rootfs"\n'
        f'echo "Block count:              $(expr "$(cat "$S"/fs_bytes)" / {BLOCK_SIZE})"\n'
        f'echo "Block size:               {BLOCK_SIZE}"\n'
        "exit 0\n",
    )

    _write(
        bin_dir / "df",
        "#!/bin/sh\n"
        f"S={s}\n"
        'echo "Filesystem     1K-blocks    Used Available Use% Mounted on"\n'
        'echo "/dev/mmcblk0p2 $(expr "$(cat "$S"/fs_bytes)" / 1024) 1 1 1% /"\n'
        "exit 0\n",
    )

    _write(bin_dir / "sleep", "#!/bin/sh\nexit 0\n")

    for name in omit:
        (bin_dir / name).unlink(missing_ok=True)


def _run(
    tmp_path: Path,
    *,
    part_sectors: int = P2_BUILD_SECTORS,
    fs_sectors: int | None = None,
    flags: tuple[str, ...] = (),
    omit: tuple[str, ...] = (),
    disk_sectors: int = DISK_SECTORS,
    root_disk: str = "/dev/mmcblk0",
) -> tuple[subprocess.CompletedProcess, Path]:
    state = tmp_path / "state"
    state.mkdir()
    bin_dir = tmp_path / "bin"
    _make_stubs(bin_dir, state, omit=omit)
    if root_disk != "/dev/mmcblk0":
        prefix = root_disk + ("p" if root_disk[-1].isdigit() else "")
        for name in ("sfdisk", "df"):
            path = bin_dir / name
            _write(path, path.read_text().replace("/dev/mmcblk0p", prefix))

    def _put(name: str, value: object) -> None:
        (state / name).write_text(str(value), encoding="utf-8", newline="\n")

    _put("disk_sectors", disk_sectors)
    _put("part_sectors", part_sectors)
    _put("part_bytes", part_sectors * 512)
    _put("fs_bytes", (part_sectors if fs_sectors is None else fs_sectors) * 512)
    for flag in flags:
        _put(flag, 1)

    env = dict(os.environ)
    env["PATH"] = bin_dir.as_posix()
    env["ROOT_DISK"] = root_disk

    script = (
        "set -u\n"
        'info()  { printf "INFO %s\\n" "$*"; }\n'
        'error() { printf "ERROR %s\\n" "$*" >&2; }\n'
        f'. "{EXPAND.as_posix()}"\n'
        "expand_root_partition\n"
    )
    proc = subprocess.run(
        [str(BASH), "-c", script],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )
    return proc, state


def test_expands_to_fill_a_32gb_card(tmp_path: Path) -> None:
    proc, state = _run(tmp_path)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert (state / "sfdisk_n_calls").read_text().strip() == "2"
    assert int((state / "part_sectors").read_text()) == AVAILABLE_SECTORS
    assert int((state / "fs_bytes").read_text()) == AVAILABLE_SECTORS * 512
    available_mb = AVAILABLE_SECTORS * 512 // 1048576
    assert f"Filesystem now: {available_mb} MB" in proc.stdout, proc.stdout
    assert "Expansion verified" in proc.stdout


@pytest.mark.parametrize("root_disk", ["/dev/sde", "/dev/nvme0n1"])
def test_partition_name_matches_usb_and_nvme_media(tmp_path: Path, root_disk: str):
    proc, state = _run(tmp_path, root_disk=root_disk)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert int((state / "fs_bytes").read_text()) == AVAILABLE_SECTORS * 512


def test_claims_remaining_space_when_partition_already_occupies_96_percent(
    tmp_path: Path,
) -> None:
    current = AVAILABLE_SECTORS * 96 // 100
    proc, state = _run(tmp_path, part_sectors=current)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert (state / "sfdisk_n_calls").read_text().strip() == "2"
    assert int((state / "fs_bytes").read_text()) == AVAILABLE_SECTORS * 512


def test_skips_when_already_expanded(tmp_path: Path) -> None:
    proc, state = _run(tmp_path, part_sectors=AVAILABLE_SECTORS)
    assert proc.returncode == 0, proc.stderr
    assert not (state / "sfdisk_n_calls").exists(), "sfdisk -N ran on an expanded disk"
    assert "skipping" in proc.stdout


def test_resumes_when_partition_grew_but_filesystem_did_not(tmp_path: Path) -> None:
    proc, state = _run(
        tmp_path, part_sectors=AVAILABLE_SECTORS, fs_sectors=P2_BUILD_SECTORS
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert not (state / "sfdisk_n_calls").exists()
    assert int((state / "fs_bytes").read_text()) == AVAILABLE_SECTORS * 512
    assert "resuming filesystem expansion" in proc.stdout
    assert "Expansion verified" in proc.stdout


def test_resumed_expansion_still_rejects_a_filesystem_that_does_not_grow(
    tmp_path: Path,
) -> None:
    proc, state = _run(
        tmp_path,
        part_sectors=AVAILABLE_SECTORS,
        fs_sectors=P2_BUILD_SECTORS,
        flags=("resize_noop",),
    )
    assert proc.returncode == 1
    assert not (state / "sfdisk_n_calls").exists()
    assert "Expansion verification failed" in proc.stderr


def test_hard_fails_when_a_required_tool_is_missing(tmp_path: Path) -> None:
    proc, _ = _run(tmp_path, omit=("resize2fs",))
    assert proc.returncode == 1
    assert "resize2fs not found" in proc.stderr


def test_hard_fails_when_the_disk_size_is_unreadable(tmp_path: Path) -> None:
    proc, _ = _run(tmp_path, disk_sectors=0)
    assert proc.returncode == 1
    assert "Could not read disk size" in proc.stderr


def test_hard_fails_when_the_kernel_never_saw_the_new_size(tmp_path: Path) -> None:
    proc, _ = _run(tmp_path, flags=("kernel_stale",))
    assert proc.returncode == 1
    assert "Kernel partition table not refreshed" in proc.stderr


def test_measures_the_filesystem_via_df_when_dumpe2fs_is_absent(tmp_path: Path) -> None:
    proc, state = _run(tmp_path, omit=("dumpe2fs",))
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert int((state / "fs_bytes").read_text()) == AVAILABLE_SECTORS * 512
    assert "Expansion verified" in proc.stdout


def test_df_fallback_also_catches_a_filesystem_that_did_not_grow(
    tmp_path: Path,
) -> None:
    proc, _ = _run(tmp_path, flags=("resize_noop",), omit=("dumpe2fs",))
    assert proc.returncode == 1
    assert "FILESYSTEM did not grow" in proc.stderr


def test_hard_fails_when_the_filesystem_size_is_unmeasurable(tmp_path: Path) -> None:
    proc, _ = _run(tmp_path, omit=("dumpe2fs", "df"))
    assert proc.returncode == 1
    assert "Could not read post-resize filesystem size" in proc.stderr


def test_hard_fails_when_resize2fs_leaves_the_filesystem_small(tmp_path: Path) -> None:
    proc, state = _run(tmp_path, flags=("resize_noop",))
    assert int((state / "part_sectors").read_text()) == AVAILABLE_SECTORS
    assert int((state / "fs_bytes").read_text()) == P2_BUILD_SECTORS * 512
    assert proc.returncode == 1, (
        "expansion reported success while the filesystem stayed at 3071 MiB:\n"
        + proc.stdout
    )
    assert "3071 MB" in (proc.stdout + proc.stderr)
