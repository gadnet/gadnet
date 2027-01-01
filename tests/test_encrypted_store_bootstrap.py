from __future__ import annotations

import re
from pathlib import Path

import pytest

from api.infrastructure.persistence.encrypted_file_backend import (
    REQUIRED_SUBDIRS,
    EncryptedFileBackend,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_HELPER = _REPO_ROOT / "scripts" / "lib" / "encrypted-store-access.sh"


def _shell_subdirs() -> set[str]:
    text = _HELPER.read_text(encoding="utf-8")
    match = re.search(
        r'^GADNET_ENCRYPTED_SUBDIRS="(?P<body>[^"]*)"', text, re.MULTILINE
    )
    assert match, f"GADNET_ENCRYPTED_SUBDIRS not found in {_HELPER}"
    return set(match.group("body").split())


def test_required_subdirs_are_created_by_start_pre_helper():
    missing = set(REQUIRED_SUBDIRS) - _shell_subdirs()
    assert not missing, (
        f"REQUIRED_SUBDIRS entries {sorted(missing)} are not in "
        f"GADNET_ENCRYPTED_SUBDIRS; the gadnet user would have to create them "
        f"under a 0700 root-owned parent at first start"
    )


def test_write_probe_recreates_a_missing_category_dir(tmp_path, monkeypatch):
    real_mkdir = Path.mkdir
    removed: list[Path] = []

    def mkdir_then_vanish(self: Path, *args, **kwargs):
        real_mkdir(self, *args, **kwargs)
        if self.name == "general" and not removed:
            self.rmdir()
            removed.append(self)

    monkeypatch.setattr(Path, "mkdir", mkdir_then_vanish)
    backend = EncryptedFileBackend(data_dir=tmp_path)
    monkeypatch.undo()

    assert removed, "fixture never removed the directory; the test proves nothing"
    assert (backend.data_dir / "general").is_dir(), (
        "the write probe left a missing category directory in place instead of "
        "recreating it"
    )
    assert backend.spool_dir.is_dir()


def test_write_probe_reports_enoent_with_a_mkdir_remedy(tmp_path, monkeypatch, caplog):
    real_touch = Path.touch

    def always_enoent(self: Path, *args, **kwargs):
        if self.name == ".write_test":
            raise FileNotFoundError(2, "No such file or directory", str(self))
        return real_touch(self, *args, **kwargs)

    monkeypatch.setattr(Path, "touch", always_enoent)
    with caplog.at_level("CRITICAL"):
        EncryptedFileBackend(data_dir=tmp_path)
    monkeypatch.undo()

    criticals = [r.message for r in caplog.records if r.levelname == "CRITICAL"]
    assert criticals, "no CRITICAL emitted for an unrepairable store"
    assert any(
        "mkdir -p" in m for m in criticals
    ), f"ENOENT reported without a mkdir remedy: {criticals}"


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__])
