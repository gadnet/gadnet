from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from api.startup.first_boot import FirstBootManager

if TYPE_CHECKING:
    import pytest


def test_mark_first_boot_complete_falls_back_on_eperm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    primary_dir = tmp_path / "etc-gadnet"
    fallback_dir = tmp_path / "var-lib-gadnet"
    primary_dir.mkdir()
    fallback_dir.mkdir()
    primary_marker = primary_dir / ".first-boot-completed"
    fallback_marker = fallback_dir / ".first-boot-completed"

    mgr = FirstBootManager(
        marker_file=primary_marker, fallback_marker_file=fallback_marker
    )

    real_write = mgr._write_marker

    def stub_write(path: Path, marker_dir: Path, metadata: dict | None) -> None:
        if path == primary_marker:
            raise PermissionError("simulated EPERM on /etc/gadnet")
        return real_write(path, marker_dir, metadata)

    monkeypatch.setattr(mgr, "_write_marker", stub_write)

    mgr.mark_first_boot_complete({"ctx": "test"})

    assert not primary_marker.exists()
    assert fallback_marker.exists()
    assert mgr.is_first_boot() is False


def test_is_first_boot_recognises_fallback_only(tmp_path: Path) -> None:
    primary_marker = tmp_path / "primary" / ".first-boot-completed"
    fallback_marker = tmp_path / "fallback" / ".first-boot-completed"
    fallback_marker.parent.mkdir()
    fallback_marker.write_text("# marker present\n")

    mgr = FirstBootManager(
        marker_file=primary_marker, fallback_marker_file=fallback_marker
    )

    assert mgr.is_first_boot() is False


def test_mark_first_boot_complete_succeeds_on_primary(tmp_path: Path) -> None:
    primary_marker = tmp_path / "primary" / ".first-boot-completed"
    fallback_marker = tmp_path / "fallback" / ".first-boot-completed"
    primary_marker.parent.mkdir()
    fallback_marker.parent.mkdir()

    mgr = FirstBootManager(
        marker_file=primary_marker, fallback_marker_file=fallback_marker
    )
    mgr.mark_first_boot_complete()

    assert primary_marker.exists()
    assert not fallback_marker.exists()
    assert mgr.is_first_boot() is False


def test_reset_first_boot_removes_both_locations(tmp_path: Path) -> None:
    primary_marker = tmp_path / "primary" / ".first-boot-completed"
    fallback_marker = tmp_path / "fallback" / ".first-boot-completed"
    primary_marker.parent.mkdir()
    fallback_marker.parent.mkdir()
    primary_marker.write_text("# x\n")
    fallback_marker.write_text("# y\n")

    mgr = FirstBootManager(
        marker_file=primary_marker, fallback_marker_file=fallback_marker
    )
    mgr.reset_first_boot()

    assert not primary_marker.exists()
    assert not fallback_marker.exists()
    assert mgr.is_first_boot() is True
