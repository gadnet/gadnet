import asyncio
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not hasattr(os, "geteuid") or os.geteuid() != 0,
    reason="requires POSIX flock and a root-owned test inode",
)


def _module(path: Path):
    source = (
        Path(__file__).resolve().parents[3]
        / "router/api/infrastructure/system/lbu_store_lock.py"
    )
    spec = importlib.util.spec_from_file_location("store_lock_under_test", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.STORE_LOCK_PATH = str(path)
    return module


@pytest.mark.asyncio
async def test_shell_commit_blocks_mutation_without_blocking_the_event_loop(tmp_path):
    path = tmp_path / "lock"
    path.touch()
    module = _module(path)
    child = subprocess.Popen(
        [
            "sh",
            "-c",
            'exec 6<"$1"; flock -x 6; echo locked; read release',
            "lock-test",
            str(path),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    task = None
    try:
        assert child.stdout.readline().strip() == "locked"
        entered = asyncio.Event()

        async def mutate():
            async with module.store_mutation_guard():
                entered.set()

        task = asyncio.create_task(mutate())
        await asyncio.sleep(0.15)
        assert not entered.is_set()
        child.communicate("release\n", timeout=5)
        await asyncio.wait_for(task, 2)
        assert entered.is_set()
    finally:
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        if child.poll() is None:
            child.kill()
            child.communicate()


@pytest.mark.asyncio
async def test_shared_mutation_lock_is_released_when_cancelled(tmp_path):
    import fcntl

    path = tmp_path / "lock"
    path.touch()
    module = _module(path)
    entered = asyncio.Event()

    async def mutate():
        async with module.store_mutation_guard():
            entered.set()
            await asyncio.Event().wait()

    task = asyncio.create_task(mutate())
    await asyncio.wait_for(entered.wait(), 2)
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    with path.open() as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)


@pytest.mark.asyncio
async def test_rejects_a_symlink_instead_of_locking_its_target(tmp_path):
    target = tmp_path / "target"
    target.touch()
    path = tmp_path / "lock"
    path.symlink_to(target)
    module = _module(path)
    with pytest.raises(OSError):
        async with module.store_mutation_guard():
            pytest.fail("followed a symlink")


def test_shell_prepare_preserves_inode_and_refuses_symlinks(tmp_path):
    source = Path(__file__).resolve().parents[3] / "scripts/lib/lbu-store-lock.sh"
    path = tmp_path / "lock"
    body = source.read_text().replace("/run/gadnet-lbu-store.lock", str(path))
    body = body.replace("root:gadnet", "root:root")
    script = tmp_path / "helper.sh"
    script.write_text(body)
    command = ["sh", "-c", '. "$1"; lbu_store_lock_prepare', "test", str(script)]
    subprocess.run(command, check=True)
    before = path.stat().st_ino
    subprocess.run(command, check=True)
    assert path.stat().st_ino == before
    assert path.stat().st_mode & 0o777 == 0o640
    path.unlink()
    target = tmp_path / "target"
    target.write_text("untouched")
    path.symlink_to(target)
    assert subprocess.run(command).returncode != 0
    assert target.read_text() == "untouched"
