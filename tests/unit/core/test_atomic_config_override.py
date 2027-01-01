import os

import pytest

from api.infrastructure.persistence.atomic_config import write_override_atomic


def test_reader_sees_old_file_until_atomic_replace(tmp_path, monkeypatch):
    path = tmp_path / "override"
    path.write_text("old", encoding="utf-8")
    replace = os.replace

    def observe(source, target):
        assert path.read_text(encoding="utf-8") == "old"
        assert source != str(path)
        replace(source, target)

    monkeypatch.setattr(os, "replace", observe)
    write_override_atomic(path, "complete new value")
    assert path.read_text(encoding="utf-8") == "complete new value"
    assert list(tmp_path.iterdir()) == [path]


def test_failed_replace_keeps_previous_setting_and_cleans_staging(
    tmp_path, monkeypatch
):
    path = tmp_path / "override"
    path.write_text("1", encoding="utf-8")

    def fail(*args):
        raise OSError("disk unavailable")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        write_override_atomic(path, "0")
    assert path.read_text(encoding="utf-8") == "1"
    assert list(tmp_path.iterdir()) == [path]
