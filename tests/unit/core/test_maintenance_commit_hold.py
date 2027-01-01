import json
import math
import os
import subprocess
import time
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from api.infrastructure.system import maintenance_commit_hold as model

pytestmark = pytest.mark.skipif(
    os.name != "posix" or os.geteuid() != 0, reason="isolated root POSIX host"
)


@pytest.fixture
def marker(tmp_path):
    path = tmp_path / "lease.json"
    payload = {
        "version": 1,
        "pid": os.getpid(),
        "start_ticks": model.process_start(os.getpid()),
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "created_monotonic": time.monotonic() - 1,
        "expires_monotonic": time.monotonic() + 30,
    }
    path.write_text(json.dumps(payload))
    path.chmod(0o644)
    return path, payload


def test_valid_and_release(marker):
    path, _ = marker
    assert model.maintenance_commit_active(path)
    path.unlink()
    assert not model.maintenance_commit_active(path)


@pytest.mark.parametrize(
    "field,value",
    [
        ("pid", True),
        ("pid", 1),
        ("pid", -1),
        ("pid", 999999999),
        ("start_ticks", 0),
        ("start_ticks", "bad"),
        ("boot_id", "other-boot"),
        ("version", 9),
        ("version", True),
        ("expires_monotonic", float("inf")),
        ("expires_monotonic", float("nan")),
        ("created_monotonic", "bad"),
    ],
)
def test_forged_or_invalid_identity_refuses(marker, field, value):
    path, payload = marker
    payload[field] = value
    path.write_text(json.dumps(payload))
    assert not model.maintenance_commit_active(path)


@pytest.mark.parametrize("begin", [284.190918663, 0.1, 1234.1])
def test_exact_maximum_budget_is_accepted_but_next_float_is_not(marker, begin):
    path, payload = marker
    deadline = begin + model.MAX_HOLD_SECONDS
    payload.update(created_monotonic=begin, expires_monotonic=deadline)
    path.write_text(json.dumps(payload))
    assert model.maintenance_commit_active(path, now=begin)
    payload["expires_monotonic"] = math.nextafter(deadline, math.inf)
    path.write_text(json.dumps(payload))
    assert not model.maintenance_commit_active(path, now=begin)


@pytest.mark.parametrize("kind", ["expired", "future", "over_budget"])
def test_monotonic_deadline_is_bounded(marker, kind):
    path, payload = marker
    now = time.monotonic()
    payload.update(created_monotonic=now - 1, expires_monotonic=now + 30)
    if kind == "expired":
        payload["expires_monotonic"] = now - 0.1
    elif kind == "future":
        payload["created_monotonic"] = now + 1
    else:
        payload["expires_monotonic"] = now + model.MAX_HOLD_SECONDS
    path.write_text(json.dumps(payload))
    assert not model.maintenance_commit_active(path, now=now)


@pytest.mark.parametrize(
    "kind",
    [
        "symlink",
        "hardlink",
        "writable",
        "owner",
        "parent",
        "fifo",
        "oversize",
        "broken",
        "list",
    ],
)
def test_unsafe_files_cannot_hold_backups(marker, kind):
    path, _ = marker
    if kind == "symlink":
        target = path.with_name("real")
        path.rename(target)
        path.symlink_to(target)
    elif kind == "hardlink":
        os.link(path, path.with_name("other"))
    elif kind == "writable":
        path.chmod(0o666)
    elif kind == "owner":
        os.chown(path, 65534, 65534)
    elif kind == "parent":
        path.parent.chmod(0o777)
    elif kind == "fifo":
        path.unlink()
        os.mkfifo(path)
    elif kind == "oversize":
        path.write_bytes(b"x" * 1025)
    elif kind == "broken":
        path.write_text("{")
    else:
        path.write_text("[]")
    assert not model.maintenance_commit_active(path)


def test_dead_process_immediately_releases_hold(marker):
    path, payload = marker
    child = subprocess.Popen(["sleep", "30"])
    try:
        payload.update(pid=child.pid, start_ticks=model.process_start(child.pid))
        path.write_text(json.dumps(payload))
        assert model.maintenance_commit_active(path)
    finally:
        child.terminate()
        child.wait(timeout=5)
    assert not model.maintenance_commit_active(path)


def test_nonroot_process_cannot_supply_hold_identity(marker):
    path, payload = marker
    child = subprocess.Popen(["sleep", "30"], user=65534, group=65534)
    try:
        payload.update(pid=child.pid, start_ticks=model.process_start(child.pid))
        path.write_text(json.dumps(payload))
        assert not model.maintenance_commit_active(path)
    finally:
        child.terminate()
        child.wait(timeout=5)


@pytest.mark.asyncio
async def test_ordinary_dirty_generations_survive_hold_and_commit_after_release(
    marker, monkeypatch
):
    from api.infrastructure.system import lbu_debounce as lbu

    path, _ = marker
    monkeypatch.setattr(lbu, "update_commit_due", lambda: False)
    monkeypatch.setattr(
        lbu, "maintenance_commit_active", lambda: model.maintenance_commit_active(path)
    )
    monkeypatch.setattr(lbu, "_dirty", True)
    monkeypatch.setattr(lbu, "_derived_dirty", True)
    monkeypatch.setattr(lbu, "_dirty_generation", 7)
    monkeypatch.setattr(lbu, "_derived_generation", 9)
    commit = AsyncMock(return_value=True)
    monkeypatch.setattr(lbu, "priv_lbu_commit_async", commit)
    assert await lbu.commit_lbu_if_dirty() is None
    assert lbu._dirty and lbu._derived_dirty
    assert (lbu._dirty_generation, lbu._derived_generation) == (7, 9)
    commit.assert_not_awaited()
    path.unlink()
    assert await lbu.commit_lbu_if_dirty() is True
    commit.assert_awaited_once()
    assert not lbu._dirty and not lbu._derived_dirty


@pytest.mark.asyncio
async def test_forced_power_flush_is_not_suppressed_by_model(marker, monkeypatch):
    import asyncio

    from api.infrastructure.system import lbu_debounce as lbu

    path, _ = marker
    monkeypatch.setattr(lbu, "update_commit_due", lambda: False)
    monkeypatch.setattr(
        lbu, "maintenance_commit_active", lambda: model.maintenance_commit_active(path)
    )
    monkeypatch.setattr(lbu, "_lbu_commit_lock", asyncio.Lock())
    monkeypatch.setattr(lbu, "_lbu_commit_task", None)
    commit = AsyncMock(return_value=True)
    monkeypatch.setattr(lbu, "priv_lbu_commit_async", commit)
    assert await lbu.flush_lbu_commit_now("test-forced") is True
    commit.assert_awaited_once()


@pytest.mark.asyncio
async def test_reusing_ota_gate_would_skip_shutdown_and_is_rejected(
    marker, monkeypatch
):
    from api.core.lifespan_context import LifespanContext
    from api.infrastructure.system import lbu_debounce as lbu

    path, _ = marker
    flush = AsyncMock(return_value=True)
    monkeypatch.setattr(lbu, "flush_lbu_commit_now", flush)
    context = LifespanContext.__new__(LifespanContext)
    monkeypatch.setattr(lbu, "update_commit_due", lambda: False)
    await context._flush_overlay_on_shutdown()
    flush.assert_awaited_once_with(reason="shutdown")
    flush.reset_mock()
    monkeypatch.setattr(
        lbu, "update_commit_due", lambda: model.maintenance_commit_active(path)
    )
    await context._flush_overlay_on_shutdown()
    flush.assert_not_awaited()


def test_wall_clock_changes_do_not_extend_lease(marker, monkeypatch):
    path, payload = marker
    monkeypatch.setattr(model.time, "time", lambda: -1000000000)
    assert model.maintenance_commit_active(path)
    assert not model.maintenance_commit_active(path, now=payload["expires_monotonic"])


def test_root_issuer_publishes_once_and_cleans_on_exception(tmp_path):
    path = tmp_path / "lease.json"
    with pytest.raises(RuntimeError):
        with model.maintenance_commit_lease(path=path, seconds=30):
            assert model.maintenance_commit_active(path)
            assert path.stat().st_mode & 0o777 == 0o644
            with pytest.raises(BlockingIOError):
                with model.maintenance_commit_lease(path=path):
                    pytest.fail("second issuer entered")
            raise RuntimeError("synthetic deployment failure")
    assert not path.exists()
    assert not list(tmp_path.glob(".gadnet-maintenance-*"))
    with model.maintenance_commit_lease(path=path):
        assert model.maintenance_commit_active(path)


@pytest.mark.parametrize("seconds", [0, -1, 301, float("nan"), float("inf"), True])
def test_issuer_rejects_bad_budget_before_publishing(tmp_path, seconds):
    path = tmp_path / "lease.json"
    with pytest.raises(ValueError):
        with model.maintenance_commit_lease(path=path, seconds=seconds):
            pytest.fail("invalid issuer entered")
    assert not path.exists()


@pytest.mark.parametrize("kind", ["symlink", "writable", "hardlink"])
def test_issuer_never_overwrites_unsafe_signal(tmp_path, kind):
    path = tmp_path / "lease.json"
    target = tmp_path / "keep"
    target.write_text("do not touch")
    if kind == "symlink":
        path.symlink_to(target)
    else:
        path.write_text("old")
        if kind == "writable":
            path.chmod(0o666)
        else:
            os.link(path, tmp_path / "other")
    before = path.read_bytes()
    with pytest.raises(PermissionError):
        with model.maintenance_commit_lease(path=path):
            pytest.fail("unsafe signal replaced")
    assert path.read_bytes() == before and target.read_text() == "do not touch"


def test_dead_issuer_is_reclaimable_without_waiting_for_expiry(tmp_path):
    import sys

    path = tmp_path / "lease.json"
    code = """from pathlib import Path
import os,sys
from api.infrastructure.system.maintenance_commit_hold import maintenance_commit_lease
with maintenance_commit_lease(path=Path(sys.argv[1])):
    os._exit(0)
"""
    subprocess.run([sys.executable, "-c", code, str(path)], check=True)
    assert path.exists() and not model.maintenance_commit_active(path)
    with model.maintenance_commit_lease(path=path):
        assert model.maintenance_commit_active(path), {
            "signal": json.loads(path.read_text()),
            "now": time.monotonic(),
            "pid": os.getpid(),
            "start_ticks": model.process_start(os.getpid()),
            "directory_mode": oct(path.parent.stat().st_mode & 0o777),
        }
    assert not path.exists()


@pytest.mark.asyncio
async def test_actual_shutdown_flush_is_preserved_during_hotfix_hold(
    marker, monkeypatch
):
    from api.core.lifespan_context import LifespanContext
    from api.infrastructure.system import lbu_debounce as lbu

    path, _ = marker
    monkeypatch.setattr(lbu, "update_commit_due", lambda: False)
    monkeypatch.setattr(
        lbu, "maintenance_commit_active", lambda: model.maintenance_commit_active(path)
    )
    flush = AsyncMock(return_value=True)
    monkeypatch.setattr(lbu, "flush_lbu_commit_now", flush)
    assert lbu._automatic_commit_held()
    await LifespanContext._flush_overlay_on_shutdown(
        LifespanContext.__new__(LifespanContext)
    )
    flush.assert_awaited_once_with(reason="shutdown")


def test_issuer_denies_nonroot_before_touching_files(tmp_path, monkeypatch):
    path = tmp_path / "lease.json"
    monkeypatch.setattr(model.os, "geteuid", lambda: 65534)
    with pytest.raises(PermissionError):
        with model.maintenance_commit_lease(path=path):
            pytest.fail("nonroot issuer entered")
    assert not list(tmp_path.iterdir())


def test_cleanup_never_removes_replaced_signal(tmp_path):
    path = tmp_path / "lease.json"
    with model.maintenance_commit_lease(path=path):
        replacement = tmp_path / "replacement"
        replacement.write_text("other root operation")
        os.replace(replacement, path)
    assert path.read_text() == "other root operation"


def test_publication_is_atomic_and_budget_is_not_renewed(tmp_path, monkeypatch):
    path = tmp_path / "lease.json"
    replace = model.os.replace
    observed = []

    def publish(source, target):
        assert not model.maintenance_commit_active(path)
        assert model.maintenance_commit_active(Path(source))
        observed.append(True)
        replace(source, target)

    monkeypatch.setattr(model.os, "replace", publish)
    with model.maintenance_commit_lease(path=path, seconds=30):
        data = path.read_bytes()
        deadline = json.loads(data)["expires_monotonic"]
        assert not model.maintenance_commit_active(path, now=deadline)
        assert path.read_bytes() == data
    assert observed == [True] and not path.exists()


@pytest.mark.asyncio
async def test_hold_is_rechecked_after_async_lock_without_clearing_dirty(monkeypatch):
    import asyncio

    from api.infrastructure.system import lbu_debounce as lbu

    calls = []

    def held():
        calls.append(True)
        return len(calls) > 1

    monkeypatch.setattr(lbu, "_automatic_commit_held", held)
    monkeypatch.setattr(lbu, "_dirty", True)
    monkeypatch.setattr(lbu, "_dirty_generation", 7)
    monkeypatch.setattr(lbu, "_lbu_commit_lock", asyncio.Lock())
    monkeypatch.setattr(lbu, "_lbu_commit_task", None)
    commit = AsyncMock(return_value=True)
    monkeypatch.setattr(lbu, "priv_lbu_commit_async", commit)
    assert await lbu.commit_lbu_if_dirty() is None
    assert len(calls) == 2 and lbu._dirty and lbu._dirty_generation == 7
    commit.assert_not_awaited()
