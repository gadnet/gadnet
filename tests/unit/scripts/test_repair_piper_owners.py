import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location(
    "repair_piper_owners", ROOT / "tools/router-recovery/windows/repair_piper_owners.py"
)
repair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(repair)


@pytest.mark.skipif(
    not shutil.which("mke2fs")
    or not shutil.which("debugfs")
    or not shutil.which("e2fsck"),
    reason="e2fsprogs required",
)
@pytest.mark.parametrize("block_size", [1024, 4096])
def test_inode_repair_preserves_real_ext4_checksums(tmp_path, block_size):
    image = tmp_path / "root.ext4"
    with image.open("wb") as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run(
        ["mke2fs", "-q", "-t", "ext4", "-F", "-b", str(block_size), str(image)],
        check=True,
    )
    commands = tmp_path / "debugfs.txt"
    commands.write_text(
        "mkdir /data\nmkdir /data/models\nset_inode_field / uid 1000\nset_inode_field / gid 1000\nset_inode_field /data uid 1000\nset_inode_field /data gid 1000\n"
    )
    subprocess.run(
        ["debugfs", "-w", "-f", str(commands), str(image)],
        check=True,
        capture_output=True,
    )
    with image.open("r+b", buffering=0) as stream:
        fs = repair.Ext4(stream)
        plan = fs.plan([("/", True), ("/data", True), ("/data/models", True)])
        assert [entry["path"] for entry in plan["edits"]] == ["/", "/data"]
        original = image.read_bytes()
        repair.apply_plan(stream, plan)
        assert repair.Ext4(stream).plan([("/", True), ("/data", True)])["edits"] == []
        updated = image.read_bytes()
        allowed = set()
        for sector in plan["sectors"]:
            allowed.update(range(sector["offset"], sector["offset"] + 512))
        assert all(
            i in allowed for i, (a, b) in enumerate(zip(original, updated)) if a != b
        )
        with pytest.raises(ValueError, match="changed since inspection"):
            repair.apply_plan(stream, plan)
    result = subprocess.run(
        ["e2fsck", "-fn", str(image)], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stdout + result.stderr
