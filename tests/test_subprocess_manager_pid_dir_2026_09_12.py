import importlib
import os
from pathlib import Path

import pytest

from api.infrastructure.system import subprocess_manager as sm


def _reload():
    return importlib.reload(sm)


@pytest.fixture(autouse=True)
def _restore_module():
    yield
    importlib.reload(sm)


def test_prefers_writable_gadnet_run_dir(monkeypatch, tmp_path: Path) -> None:
    run_dir = tmp_path / "run" / "gadnet"
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None, value_type=str: run_dir.as_posix(),
    )
    monkeypatch.setattr(sm, "IS_UNIX", True)
    assert sm._resolve_pid_tracking_dir() == run_dir
    assert run_dir.is_dir()


def test_falls_through_when_run_dir_cannot_be_created(
    monkeypatch, tmp_path: Path
) -> None:
    denied = tmp_path / "denied"
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None, value_type=str: denied.as_posix(),
    )
    monkeypatch.setattr(sm, "IS_UNIX", True)
    real_mkdir = Path.mkdir

    def mkdir(self, *args, **kwargs):
        if self == denied:
            raise PermissionError(13, "Permission denied", str(self))
        return real_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", mkdir)
    monkeypatch.setattr(
        os, "access", lambda path, mode: Path(path) != denied and Path(path).exists()
    )
    monkeypatch.chdir(tmp_path)
    result = sm._resolve_pid_tracking_dir()
    assert result != denied
    assert result in (Path("/var/run"), tmp_path / ".gadnet")


def test_import_survives_every_mkdir_failing(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)

    def mkdir(self, *args, **kwargs):
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "mkdir", mkdir)
    monkeypatch.setattr(os, "access", lambda path, mode: False)
    module = _reload()
    assert tmp_path / ".gadnet" == module.PID_TRACKING_DIR
    assert module.CHILDREN_PID_FILE.parent == module.PID_TRACKING_DIR


def test_pid_file_is_named_per_openrc_service(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RC_SVCNAME", "gadnet-enforcer")
    assert _reload().CHILDREN_PID_FILE.name == "gadnet-enforcer-children.pids"
    monkeypatch.delenv("RC_SVCNAME")
    assert _reload().CHILDREN_PID_FILE.name == "gadnet-children.pids"
