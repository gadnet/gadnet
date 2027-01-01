import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
pytestmark = pytest.mark.skipif(
    os.name != "posix" or os.geteuid() != 0, reason="root POSIX workspace"
)


@pytest.fixture
def workspace(tmp_path):
    stage = tmp_path / "stage"
    stage.mkdir(mode=0o700)
    ram = tmp_path / "ram"
    ram.mkdir(mode=0o700)
    vendor = tmp_path / "libalpine.sh"
    vendor.write_text(
        'vendor_marker() { echo original-vendor; }\ndie() { echo "$*" >&2; exit 1; }\ninit_tmpdir() { echo should-be-overridden >&2; exit 99; }\n'
    )
    helper = tmp_path / "workspace.sh"
    text = (ROOT / "scripts/lib/lbu-package-workspace.sh").read_text()
    helper.write_text(
        text.replace("_lw_root=/var/lib/gadnet-lbu-staging", f'_lw_root="{stage}"')
        .replace("/run/gadnet-priv/lbu-stage", str(ram))
        .replace(". /usr/lib/libalpine.sh", f'. "{vendor}"')
    )
    return helper, stage, vendor, ram


@pytest.mark.parametrize("status", [0, 7])
def test_vendor_library_retained_paths_relocated_and_cleanup_preserves_status(
    workspace, status
):
    helper, stage, vendor, _ = workspace
    before = vendor.read_bytes()
    body = f"""set -eu
. "{helper}"
lbu_with_workspace sh -c '
. "$LIBDIR/libalpine.sh"
vendor_marker
init_tmpdir tmp
test "$(stat -c %a "$tmp")" = 700
printf "%s\\n" "$tmp"
list=$(mktemp /tmp/lbu-filelist-unit-XXXXXXXXXX)
printf "%s\\n" "$list"
echo archive > "$tmp/package"
exit {status}'
"""
    result = subprocess.run(
        ["sh", "-c", body], capture_output=True, text=True, timeout=15
    )
    assert result.returncode == status, result.stderr
    lines = result.stdout.splitlines()
    assert lines[0] == "original-vendor"
    for path in lines[1:]:
        assert Path(path).is_relative_to(stage)
        assert not Path(path).exists()
    assert not list(stage.iterdir())
    assert vendor.read_bytes() == before


def test_unsafe_directory_is_refused_without_touching_destination(workspace, tmp_path):
    helper, stage, _, _ = workspace
    stage.rmdir()
    protected = tmp_path / "protected"
    protected.mkdir()
    marker = protected / "keep"
    marker.write_text("keep")
    stage.symlink_to(protected, target_is_directory=True)
    result = subprocess.run(
        ["sh", "-c", f'. "{helper}"; lbu_with_workspace true'],
        capture_output=True,
        timeout=15,
    )
    assert result.returncode != 0
    assert marker.read_text() == "keep"
    assert list(protected.iterdir()) == [marker]


@pytest.mark.parametrize("status", [0, 7])
def test_ram_package_keeps_internal_archive_and_filelist_off_disk(
    workspace, tmp_path, status
):
    helper, disk, _, ram = workspace
    binary = tmp_path / "bin"
    binary.mkdir()
    lbu = binary / "lbu"
    lbu.write_text(
        '#!/bin/sh\n. "$LIBDIR/libalpine.sh"\ninit_tmpdir work\n'
        'printf "%s\\n" "$work"\n'
        "list=$(mktemp /tmp/lbu-filelist-unit-XXXXXXXXXX)\n"
        'printf "%s\\n" "$list"\n'
        'echo archive > "$work/archive"\n'
        'cp "$work/archive" "$2"\n'
        f"exit {status}\n"
    )
    lbu.chmod(0o755)
    output = ram / "apkovl.output"
    result = subprocess.run(
        ["sh", "-c", f'. "{helper}"; lbu_with_workspace lbu package "{output}"'],
        env={**os.environ, "PATH": f"{binary}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == status, result.stderr
    assert output.read_text() == "archive\n"
    assert not list(disk.iterdir())
    assert list(ram.iterdir()) == [output]
    for name in result.stdout.splitlines():
        assert Path(name).is_relative_to(ram)
        assert not Path(name).exists()


def test_full_shared_tmpfs_fails_without_promoting_partial_archive(workspace, tmp_path):
    helper, disk, _, ram = workspace
    mounted = subprocess.run(
        ["mount", "-t", "tmpfs", "-o", "size=1m,mode=0700", "tmpfs", str(ram)],
        capture_output=True,
        text=True,
    )
    if mounted.returncode:
        pytest.skip("isolated mount capability required")
    try:
        binary = tmp_path / "bin"
        binary.mkdir()
        lbu = binary / "lbu"
        lbu.write_text(
            '#!/bin/sh\nset -e\n. "$LIBDIR/libalpine.sh"\ninit_tmpdir work\n'
            'dd if=/dev/zero of="$work/archive" bs=1024 count=700 2>/dev/null\n'
            'cp "$work/archive" "$2.new"\nmv "$2.new" "$2"\n'
        )
        lbu.chmod(0o755)
        output = ram / "apkovl.output"
        output.write_bytes(b"previous-valid-archive")
        result = subprocess.run(
            ["sh", "-c", f'. "{helper}"; lbu_with_workspace lbu package "{output}"'],
            env={**os.environ, "PATH": f"{binary}:{os.environ['PATH']}"},
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert result.returncode != 0
        assert "No space left on device" in result.stderr
        assert output.read_bytes() == b"previous-valid-archive"
        assert not list(ram.glob("work.*"))
        assert not list(disk.iterdir())
    finally:
        subprocess.run(["umount", str(ram)], check=True)


@pytest.mark.parametrize("publish", ["link", "bypass", "wrong_source"])
def test_disk_single_copy_requires_published_inode(workspace, tmp_path, publish):
    helper, stage, _, _ = workspace
    with helper.open("a") as script:
        script.write("\nlbu_stage_copies() { echo 1; }\n")
    binary = tmp_path / "bin"
    binary.mkdir()
    lbu = binary / "lbu"
    lbu.write_text(
        '#!/bin/sh\nset -e\n. "$LIBDIR/libalpine.sh"\ninit_tmpdir work\n'
        'echo archive > "$work/${2##*/}"\n'
        'case "$PUBLISH" in\n'
        '  bypass) echo unexpected > "$2" ;;\n'
        '  wrong_source) echo wrong > "$work/other"; cp "$work/other" "$2.new" ;;\n'
        '  link) cp "$work/${2##*/}" "$2.new"; '
        'test "$(stat -c %h "$2.new")" -eq 2; mv "$2.new" "$2" ;;\n'
        "esac\n"
    )
    lbu.chmod(0o755)
    output = stage / "apkovl.output"
    output.touch()
    result = subprocess.run(
        ["sh", "-c", f'. "{helper}"; lbu_with_workspace lbu package "{output}"'],
        env={
            **os.environ,
            "PATH": f"{binary}:{os.environ['PATH']}",
            "GADNET_LBU_SINGLE_COPY": "1",
            "PUBLISH": publish,
        },
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert (result.returncode == 0) is (publish == "link"), result.stderr
    if publish == "link":
        assert output.read_text() == "archive\n"
        assert output.stat().st_nlink == 1
    assert list(stage.iterdir()) == [output]
