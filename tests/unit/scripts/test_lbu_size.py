import os
import re
import subprocess
import sys
from pathlib import Path, PureWindowsPath

import pytest

HELPER = Path(__file__).resolve().parents[3] / "scripts/lib/lbu-size.sh"


@pytest.mark.parametrize("ceiling,allowed", [(0, True), (1024, False), (2048, True)])
def test_optional_input_ceiling_does_not_block_large_data_when_disabled(
    ceiling, allowed
):
    hook = HELPER.parents[2] / "router/system/lbu-hooks/99-verify-critical-files.sh"
    source = hook.read_text(encoding="utf-8")
    gate = source[
        source.index('if [ "$LBU_MAX_SIZE" -gt 0 ]') : source.index(
            "# The application packages on separate staging storage"
        )
    ]
    result = subprocess.run(
        [
            "sh",
            "-c",
            f"LBU_MAX_SIZE={ceiling}\nLBU_WARN_SIZE=512\noverlay_size_mb=1030\n"
            'log_msg() { printf "%s\\n" "$*"; }\n' + gate,
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert (result.returncode == 0) is allowed


def sh_path(path):
    if sys.platform != "win32":
        return str(path)
    win = PureWindowsPath(path)
    return "/" + win.drive.rstrip(":").lower() + win.as_posix()[len(win.drive) :]


def write_manifest(manifest, lines):
    manifest.write_bytes("".join(f"{line}\n" for line in lines).encode())


def entry(path):
    return f"-{sh_path(path).lstrip('/')}"


def measure(manifest, *roots):
    result = subprocess.run(
        [
            "sh",
            "-c",
            '. "$1"; shift; lbu_estimate_kb "$@"',
            "sh",
            sh_path(HELPER),
            sh_path(manifest),
            *map(sh_path, roots),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return int(result.stdout.strip())


def test_downloads_and_old_api_trees_do_not_exhaust_overlay_limit(tmp_path):
    root = tmp_path / "gadnet"
    root.mkdir()
    (root / "config").write_bytes(b"x" * 8192)
    manifest = tmp_path / "lbu.list"
    write_manifest(manifest, [])
    baseline = measure(manifest, root)
    for name in ["updates", ".api.prev", "venv"]:
        folder = root / name
        folder.mkdir()
        (folder / "large").write_bytes(b"x" * 1024 * 1024)
    write_manifest(
        manifest, [entry(root / name) for name in ["updates", ".api.prev", "venv"]]
    )
    assert measure(manifest, root) == baseline
    write_manifest(manifest, [])
    assert measure(manifest, root) > baseline + 3000


def test_nested_duplicate_and_unrelated_exclusions_are_not_subtracted_twice(tmp_path):
    root = tmp_path / "with space"
    child = root / "updates" / "nested"
    child.mkdir(parents=True)
    (child / "file").write_bytes(b"x" * 32768)
    (root / "keep").write_bytes(b"x" * 8192)
    unrelated = tmp_path / "unrelated"
    unrelated.write_bytes(b"x" * 65536)
    manifest = tmp_path / "lbu.list"
    paths = [root / "updates", child, root / "updates", unrelated]
    write_manifest(manifest, [entry(path) for path in paths])
    actual = measure(manifest, root)
    write_manifest(manifest, [entry(root / "updates")])
    assert actual == measure(manifest, root)
    assert actual > 0


def test_globs_remain_conservatively_counted_and_missing_paths_are_allowed(tmp_path):
    root = tmp_path / "gadnet"
    root.mkdir()
    (root / "cache_data").write_bytes(b"x" * 8192)
    manifest = tmp_path / "lbu.list"
    write_manifest(manifest, [])
    baseline = measure(manifest, root)
    write_manifest(manifest, [f"-{sh_path(root).lstrip('/')}/cache_*"])
    assert measure(manifest, root, tmp_path / "missing") == baseline


@pytest.mark.parametrize(
    "free_kb,allowed", [(2207 * 1024, True), (1400 * 1024, False), ("bad", False)]
)
def test_completed_package_capacity_uses_compressed_bytes_and_keeps_reserve(
    tmp_path, free_kb, allowed
):
    package = tmp_path / "package.tar.gz"
    with package.open("wb") as stream:
        stream.truncate(315 * 1024 * 1024)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "df"
    stub.write_bytes(
        (
            "#!/bin/sh\nprintf 'Filesystem 1024-blocks Used Available Use%% Mounted\\n"
            f"test 4000000 0 {free_kb} 0%% /boot\\n'\n"
        ).encode()
    )
    stub.chmod(0o755)
    result = subprocess.run(
        [
            "sh",
            "-c",
            '. "$1"; lbu_check_package_space "$2" "$3" 512',
            "sh",
            sh_path(HELPER),
            sh_path(package),
            sh_path(tmp_path),
        ],
        env={**os.environ, "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"]},
        capture_output=True,
        text=True,
    )
    assert (result.returncode == 0) is allowed, result.stderr


def test_staged_hook_defers_only_media_capacity_until_package_is_complete():
    root = HELPER.parents[2]
    hook = (root / "router/system/lbu-hooks/99-verify-critical-files.sh").read_text()
    helper = (root / "scripts/security/gadnet-priv.sh").read_text()
    assert hook.index('if [ "${GADNET_LBU_STAGED_PACKAGE:-0}" != 1 ]') > hook.index(
        "Overlay size critically large"
    )
    command = helper.replace(chr(92) + "\n", " ")
    assert re.search(
        r'GADNET_LBU_STAGED_PACKAGE=1\s+(?:GADNET_LBU_SINGLE_COPY="\$lc_link_package"\s+)?'
        r'lbu_with_workspace lbu package "\$TMP_PKG"',
        command,
    )
    assert helper.index('lbu_check_package_space "$TMP_PKG"') < helper.index(
        'cp -- "$TMP_PKG" "${TARGET}.new"'
    )


@pytest.mark.parametrize(
    "prev_copy,free_kb,allowed",
    [
        ("false", 1913000, True),
        ("true", 1913000, False),
        ("false", 1500000, False),
        ("invalid", 4000000, False),
    ],
)
def test_capacity_counts_only_enabled_recovery_copies(
    tmp_path, prev_copy, free_kb, allowed
):
    package = tmp_path / "package.tar.gz"
    with package.open("wb") as stream:
        stream.truncate(570166153)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "df"
    stub.write_bytes(
        (
            "#!/bin/sh\nprintf 'Filesystem 1024-blocks Used Available Use%% Mounted\\n"
            f"test 4186096 0 {free_kb} 0%% /boot\\n'\n"
        ).encode()
    )
    stub.chmod(0o755)
    result = subprocess.run(
        [
            "sh",
            "-c",
            '. "$1"; lbu_check_package_space "$2" "$3" 512 "$4"',
            "sh",
            sh_path(HELPER),
            sh_path(package),
            sh_path(tmp_path),
            prev_copy,
        ],
        env={**os.environ, "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"]},
        capture_output=True,
        text=True,
    )
    assert (result.returncode == 0) is allowed, result.stderr


@pytest.mark.skipif(os.name == "nt", reason="POSIX allocation and link semantics")
@pytest.mark.parametrize(
    "mode,prev_copy,free_mb,allowed",
    [
        ("regular", "false", 10, True),
        ("regular", "false", 8, False),
        ("regular", "true", 10, False),
        ("previous", "true", 10, True),
        ("hardlink", "false", 10, False),
        ("symlink", "false", 10, False),
        ("outside", "false", 10, False),
    ],
)
def test_capacity_accounts_for_atomic_replacement_without_spending_reserve(
    tmp_path, mode, prev_copy, free_mb, allowed
):
    media = tmp_path / "boot"
    media.mkdir()
    target = media / "live.apkovl.tar.gz"
    old = b"a" * (8 * 1024 * 1024)
    target.write_bytes(old)
    if mode == "previous":
        target.with_name(target.name + ".prev").write_bytes(old)
    elif mode == "hardlink":
        os.link(target, media / "another-name")
    elif mode in ("symlink", "outside"):
        outside = tmp_path / "other.apkovl.tar.gz"
        target.rename(outside)
        if mode == "symlink":
            target.symlink_to(outside)
        else:
            target = outside
    package = tmp_path / "package.tar.gz"
    with package.open("wb") as stream:
        stream.truncate(len(old))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "df"
    stub.write_bytes(
        (
            "#!/bin/sh\nprintf 'Filesystem 1024-blocks Used Available Use%% Mounted\\n"
            f"test 65536 0 {free_mb * 1024} 0%% /boot\\n'\n"
        ).encode()
    )
    stub.chmod(0o755)
    result = subprocess.run(
        [
            "sh",
            "-c",
            '. "$1"; lbu_check_package_space "$2" "$3" 1 "$4" "$5"',
            "sh",
            str(HELPER),
            str(package),
            str(media),
            prev_copy,
            str(target),
        ],
        env={**os.environ, "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"]},
        capture_output=True,
        text=True,
    )
    assert (result.returncode == 0) is allowed, result.stderr
    assert target.read_bytes() == old


@pytest.mark.parametrize(
    "message,allowed",
    [
        ("du: cannot access '/x/a.tmp': No such file or directory", True),
        ("du: cannot read directory '/x/a': Permission denied", False),
        ("du: cannot access '/x/a': Input/output error", False),
    ],
)
def test_only_a_file_that_vanished_meanwhile_is_tolerated(tmp_path, message, allowed):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "du"
    stub.write_bytes(
        f'#!/bin/sh\necho "{message}" >&2\nprintf \'42\\t%s\\n\' "$2"\nexit 1\n'.encode()
    )
    stub.chmod(0o755)
    root = tmp_path / "data"
    root.mkdir()
    result = subprocess.run(
        [
            "sh",
            "-c",
            'PATH="$3:$PATH"; . "$1"; lbu_estimate_kb /nonexistent "$2"',
            "sh",
            sh_path(HELPER),
            sh_path(root),
            sh_path(bin_dir),
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert (result.returncode == 0) is allowed, result.stderr
    assert result.stdout.strip() == ("42" if allowed else "")
