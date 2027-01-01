from __future__ import annotations

import os
from pathlib import Path

import pytest
from _cov_startup_misc_helpers import FakeAudit, install_audit

from api.startup import first_boot as fb


@pytest.fixture
def audit(monkeypatch):
    return install_audit(monkeypatch, FakeAudit())


@pytest.fixture
def mgr(tmp_path):
    return fb.FirstBootManager(
        marker_file=tmp_path / "etc" / ".first-boot-completed",
        fallback_marker_file=tmp_path / "var" / ".first-boot-completed",
    )


def test_fresh_install_is_first_boot(mgr):
    assert mgr.is_first_boot() is True
    assert mgr.get_boot_metadata() is None


def test_mark_complete_writes_primary_with_metadata(mgr, audit):
    mgr.mark_first_boot_complete({"startup_completed": "true", "who": "a:b"})
    assert mgr.marker_file.exists()
    assert not mgr.fallback_marker_file.exists()
    assert mgr.is_first_boot() is False
    meta = mgr.get_boot_metadata()
    assert meta["startup_completed"] == "true"
    assert meta["who"] == "a:b"
    assert "timestamp" in meta
    assert [p.name for p in mgr.marker_dir.iterdir()] == [".first-boot-completed"]
    assert audit.events == []


def test_fallback_marker_counts_as_completed(mgr):
    mgr.fallback_marker_file.parent.mkdir(parents=True)
    mgr.fallback_marker_file.write_text("# Timestamp: 2026-01-01T00:00:00\n")
    assert mgr.is_first_boot() is False
    assert mgr.get_boot_metadata() == {"timestamp": "2026-01-01T00:00:00"}


async def test_primary_failure_falls_back_and_audits(mgr, audit, monkeypatch):
    real = fb.FirstBootManager._write_marker

    def write(self, path, d, meta):
        if path == self.marker_file:
            raise PermissionError("EPERM /etc/gadnet")
        return real(self, path, d, meta)

    monkeypatch.setattr(fb.FirstBootManager, "_write_marker", write)
    mgr.mark_first_boot_complete()
    assert mgr.fallback_marker_file.exists()
    assert not mgr.marker_file.exists()
    import asyncio

    await asyncio.sleep(0)
    assert audit.types() == ["first_boot_marker_fallback_used"]
    assert audit.events[0]["severity"] == "high"


def test_both_writes_failing_raises_and_audits_critical(mgr, audit, monkeypatch):
    def write(self, path, d, meta):
        raise OSError("read-only fs")

    monkeypatch.setattr(fb.FirstBootManager, "_write_marker", write)
    with pytest.raises(OSError, match=r"primary=.*fallback="):
        mgr.mark_first_boot_complete()
    assert audit.types() == ["first_boot_marker_write_failed"]
    assert audit.events[0]["details"]["fallback_attempted"] is True
    assert audit.events[0]["severity"] == "critical"


def test_dev_mode_same_path_has_no_second_chance(tmp_path, audit, monkeypatch):
    marker = tmp_path / ".gadnet" / ".first-boot-completed"
    mgr = fb.FirstBootManager(marker_file=marker, fallback_marker_file=marker)

    def write(self, path, d, meta):
        raise PermissionError("denied")

    monkeypatch.setattr(fb.FirstBootManager, "_write_marker", write)
    with pytest.raises(OSError, match="Unable to mark first boot complete"):
        mgr.mark_first_boot_complete()
    assert audit.events[0]["details"]["fallback_attempted"] is False


def test_audit_emission_failure_never_breaks_marker_contract(mgr, monkeypatch):
    from api.infrastructure.logging import audit_logger as al_mod

    class Exploding:
        def log_security_event(self, **kw):
            raise RuntimeError("no audit")

    monkeypatch.setattr(al_mod, "audit_logger", Exploding())
    fb.FirstBootManager._emit_marker_audit_event(
        event_type="x", severity="high", details={}
    )


def test_write_failure_removes_temp_file(mgr, monkeypatch):
    def bad_replace(src, dst):
        raise OSError("cross-device")

    monkeypatch.setattr(fb.os, "replace", bad_replace)
    with pytest.raises(OSError, match="cross-device"):
        mgr._write_marker(mgr.marker_file, mgr.marker_dir, None)
    assert list(mgr.marker_dir.iterdir()) == []


def test_write_failure_tolerates_temp_unlink_error(mgr, monkeypatch):
    monkeypatch.setattr(
        fb.os, "replace", lambda s, d: (_ for _ in ()).throw(OSError("x"))
    )

    def bad_unlink(self, *a, **k):
        raise OSError("busy")

    monkeypatch.setattr(Path, "unlink", bad_unlink)
    with pytest.raises(OSError, match="x"):
        mgr._write_marker(mgr.marker_file, mgr.marker_dir, None)


def test_reset_removes_both_markers(mgr):
    for p in (mgr.marker_file, mgr.fallback_marker_file):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x")
    mgr.reset_first_boot()
    assert mgr.is_first_boot() is True
    mgr.reset_first_boot()


def test_reset_tolerates_unlink_error(mgr, monkeypatch):
    mgr.marker_file.parent.mkdir(parents=True)
    mgr.marker_file.write_text("x")
    monkeypatch.setattr(
        Path, "unlink", lambda self, *a, **k: (_ for _ in ()).throw(OSError("ro"))
    )
    mgr.reset_first_boot()
    assert mgr.marker_file.exists()


def test_metadata_read_error_returns_partial(mgr, monkeypatch):
    mgr.marker_file.parent.mkdir(parents=True)
    mgr.marker_file.write_text("x")
    import builtins

    real_open = builtins.open

    def bad_open(path, *a, **k):
        if Path(path) == mgr.marker_file:
            raise OSError("eio")
        return real_open(path, *a, **k)

    monkeypatch.setattr(builtins, "open", bad_open)
    assert mgr.get_boot_metadata() == {}


def test_module_level_wrappers_use_global_manager(tmp_path, monkeypatch, audit):
    m = fb.FirstBootManager(
        marker_file=tmp_path / "p" / "m", fallback_marker_file=tmp_path / "f" / "m"
    )
    monkeypatch.setattr(fb, "_first_boot_manager", m)
    assert fb.get_first_boot_manager() is m
    assert fb.is_first_boot() is True
    fb.mark_first_boot_complete({"k": "v"})
    assert fb.is_first_boot() is False
    fb.reset_first_boot()
    assert fb.is_first_boot() is True


def test_global_manager_created_lazily(monkeypatch):
    monkeypatch.setattr(fb, "_first_boot_manager", None)
    m = fb.get_first_boot_manager()
    assert m.marker_file == fb.FIRST_BOOT_MARKER_FILE
    assert fb.get_first_boot_manager() is m


async def test_clear_marker_removes_and_audits(tmp_path, monkeypatch, audit):
    m = fb.FirstBootManager(
        marker_file=tmp_path / "p" / "m", fallback_marker_file=tmp_path / "f" / "m"
    )
    monkeypatch.setattr(fb, "_first_boot_manager", m)
    assert await fb.clear_first_boot_marker() is False
    assert audit.events == []

    m.fallback_marker_file.parent.mkdir(parents=True)
    m.fallback_marker_file.write_text("x")
    assert await fb.clear_first_boot_marker() is True
    assert not m.fallback_marker_file.exists()
    ev = audit.events[0]
    assert ev["event_type"] == "first_boot_marker_cleared"
    assert ev["details"]["primary_existed"] is False
    assert ev["details"]["fallback_existed"] is True


async def test_clear_marker_audit_failure_still_reports_removal(tmp_path, monkeypatch):
    install_audit(monkeypatch, FakeAudit(fail=RuntimeError("down")))
    marker = tmp_path / "m"
    marker.write_text("x")
    m = fb.FirstBootManager(marker_file=marker, fallback_marker_file=marker)
    monkeypatch.setattr(fb, "_first_boot_manager", m)
    assert await fb.clear_first_boot_marker() is True
    assert not os.path.exists(marker)
