from __future__ import annotations

import os
from pathlib import Path

import pytest

from api.infrastructure.persistence import secret_persistence as sp
from api.infrastructure.system.privileged import PrivilegedOperationError

DEPLOY = "/etc/gadnet/config.env"


@pytest.fixture
def env_names(monkeypatch):

    def _register(*names: str) -> None:
        for name in names:
            monkeypatch.setenv(name, "placeholder")

    return _register


@pytest.fixture
def backup_dir(tmp_path, monkeypatch):
    d = tmp_path / "backups"
    monkeypatch.setattr(sp, "ENV_BACKUP_DIR", d)
    return d


def test_get_env_file_deployment_file_exists(tmp_path, monkeypatch):
    monkeypatch.delenv("GADNET_DEV_ENV_FILE", raising=False)
    cfg = tmp_path / "config.env"
    cfg.write_text("")
    monkeypatch.setattr(sp, "DEPLOYMENT_CONFIG_FILE", cfg)
    assert sp._get_env_file() == cfg


def test_get_env_file_deployment_dir_only(tmp_path, monkeypatch):
    monkeypatch.delenv("GADNET_DEV_ENV_FILE", raising=False)
    cfg = tmp_path / "config.env"
    monkeypatch.setattr(sp, "DEPLOYMENT_CONFIG_FILE", cfg)
    assert sp._get_env_file() == cfg


def test_get_env_file_development(tmp_path, monkeypatch):
    monkeypatch.delenv("GADNET_DEV_ENV_FILE", raising=False)
    monkeypatch.setattr(sp, "DEPLOYMENT_CONFIG_FILE", tmp_path / "no" / "config.env")
    monkeypatch.setattr(sp, "PROJECT_ROOT", tmp_path)
    assert sp._get_env_file() == tmp_path / ".env"


def test_get_env_file_dev_override_avoids_deployment_probe(tmp_path, monkeypatch):
    class InaccessibleDeployment:
        def exists(self):
            raise PermissionError("deployment directory is inaccessible")

    override = tmp_path / "test.env"
    monkeypatch.setenv("GADNET_DEV_ENV_FILE", str(override))
    monkeypatch.setattr(sp, "DEPLOYMENT_CONFIG_FILE", InaccessibleDeployment())
    assert sp._get_env_file() == override


def test_set_env_secret_rejects_blank(env_names):
    with pytest.raises(ValueError):
        sp._set_env_secret("COVPC_X", "   ")


def test_set_env_secret_sets_value(env_names):
    env_names("COVPC_SET")
    sp._set_env_secret("COVPC_SET", "abc")
    assert os.environ["COVPC_SET"] == "abc"


def test_write_with_doas_calls_priv_write(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(sp, "priv_write", lambda p, c: calls.append((p, c)))
    sp._write_with_doas("A=1\n", tmp_path / "f")
    assert calls == [(tmp_path / "f", "A=1\n")]


def test_write_with_doas_maps_privileged_error(monkeypatch, tmp_path):
    def boom(p, c):
        raise PrivilegedOperationError("write", 1, "denied")

    monkeypatch.setattr(sp, "priv_write", boom)
    with pytest.raises(PermissionError, match="gadnet-priv"):
        sp._write_with_doas("x", tmp_path / "f")


def test_write_with_doas_missing_binary(monkeypatch, tmp_path):
    def boom(p, c):
        raise FileNotFoundError("doas")

    monkeypatch.setattr(sp, "priv_write", boom)
    with pytest.raises(OSError, match="doas command not found"):
        sp._write_with_doas("x", tmp_path / "f")


@pytest.mark.parametrize(
    ("name", "value"),
    [("", "v"), ("   ", "v"), ("GOOD", ""), ("BAD-NAME", "v")],
)
def test_persist_secret_validation(name, value, tmp_path):
    with pytest.raises(ValueError):
        sp.persist_secret_to_env(name, value, env_file=tmp_path / ".env")


def test_persist_secret_creates_file_and_appends(tmp_path, backup_dir, env_names):
    env_names("COVPC_NEW")
    env = tmp_path / "sub" / ".env"
    sp.persist_secret_to_env("COVPC_NEW", "s3cret", env_file=env)
    assert env.read_text() == "COVPC_NEW=s3cret\n"
    assert os.environ["COVPC_NEW"] == "s3cret"


def test_persist_secret_updates_existing_and_backs_up(tmp_path, backup_dir, env_names):
    env_names("COVPC_UPD")
    env = tmp_path / ".env"
    env.write_text("OTHER=1\nCOVPC_UPD=old\nLAST=2")
    sp.persist_secret_to_env("COVPC_UPD", "new", env_file=env)
    assert env.read_text() == "OTHER=1\nCOVPC_UPD=new\nLAST=2"
    backups = list(backup_dir.glob(".env.backup_*"))
    assert len(backups) == 1
    assert "COVPC_UPD=old" in backups[0].read_text()


def test_persist_secret_appends_newline_when_missing(tmp_path, backup_dir, env_names):
    env_names("COVPC_APP")
    env = tmp_path / ".env"
    env.write_text("OTHER=1")
    sp.persist_secret_to_env("COVPC_APP", "v", env_file=env)
    assert env.read_text() == "OTHER=1\nCOVPC_APP=v\n"


def test_persist_secret_touch_permission_error_non_deploy(tmp_path, monkeypatch):
    env = tmp_path / ".env"

    def deny(self, *a, **k):
        raise PermissionError("no")

    monkeypatch.setattr(Path, "touch", deny)
    with pytest.raises(OSError, match="insufficient permissions"):
        sp.persist_secret_to_env("COVPC_T", "v", env_file=env)


class _FakeInit:
    result: tuple[bool, str] = (True, "ok")

    def fix_env_permissions(self):
        return self.result


def _install_fake_init(monkeypatch, result):
    import api.infrastructure.configuration.env_initializer as ei

    class Init(_FakeInit):
        pass

    Init.result = result
    monkeypatch.setattr(ei, "EnvironmentInitializer", Init)


def _fake_access(monkeypatch, answers):
    seq = list(answers)

    def access(path, mode):
        return seq.pop(0) if len(seq) > 1 else seq[0]

    monkeypatch.setattr(sp.os, "access", access)


def test_persist_secret_fix_success_then_accessible(
    tmp_path, backup_dir, monkeypatch, env_names
):
    env_names("COVPC_FIX")
    env = tmp_path / ".env"
    env.write_text("")
    _install_fake_init(monkeypatch, (True, "fixed"))
    _fake_access(monkeypatch, [False, True])
    sp.persist_secret_to_env("COVPC_FIX", "v", env_file=env)
    assert env.read_text() == "COVPC_FIX=v\n"


def test_persist_secret_fix_success_but_still_denied(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("")
    _install_fake_init(monkeypatch, (True, "fixed"))
    _fake_access(monkeypatch, [False])
    with pytest.raises(OSError, match="still not accessible"):
        sp.persist_secret_to_env("COVPC_X", "v", env_file=env)


def test_persist_secret_fix_failed_non_deploy(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("")
    _install_fake_init(monkeypatch, (False, "nope"))
    _fake_access(monkeypatch, [False])
    with pytest.raises(OSError, match="nope"):
        sp.persist_secret_to_env("COVPC_X", "v", env_file=env)


def _deploy_path(tmp_path, monkeypatch, content: str | None):
    real = tmp_path / "config.env"
    if content is not None:
        real.write_text(content)

    base = type(real)

    class DeployPath(base):
        def __str__(self):
            return (
                DEPLOY if base.__str__(self) == os.fspath(real) else base.__str__(self)
            )

        def __fspath__(self):
            return base.__str__(self)

    p = DeployPath(real)
    return p, real


def test_persist_secret_deploy_fix_failed_uses_doas(tmp_path, monkeypatch, env_names):
    env_names("COVPC_D")
    p, real = _deploy_path(tmp_path, monkeypatch, "A=1\nCOVPC_D=old")
    _install_fake_init(monkeypatch, (False, "nope"))
    _fake_access(monkeypatch, [False])
    writes = []
    monkeypatch.setattr(sp, "_write_with_doas", lambda c, t: writes.append((c, t)))
    sp.persist_secret_to_env("COVPC_D", "new", env_file=p)
    assert writes == [("A=1\nCOVPC_D=new\n", p)]
    assert os.environ["COVPC_D"] == "new"


def test_persist_secret_deploy_fix_ok_but_denied_uses_doas_appends(
    tmp_path, monkeypatch, env_names
):
    env_names("COVPC_E")
    p, real = _deploy_path(tmp_path, monkeypatch, "A=1")
    _install_fake_init(monkeypatch, (True, "ok"))
    _fake_access(monkeypatch, [False])
    writes = []
    monkeypatch.setattr(sp, "_write_with_doas", lambda c, t: writes.append(c))
    sp.persist_secret_to_env("COVPC_E", "v", env_file=p)
    assert writes == ["A=1\nCOVPC_E=v\n"]


def test_persist_secret_deploy_missing_file_doas(tmp_path, monkeypatch, env_names):
    env_names("COVPC_M")
    p, real = _deploy_path(tmp_path, monkeypatch, None)

    def deny(self, *a, **k):
        raise PermissionError("no")

    monkeypatch.setattr(Path, "touch", deny)
    _install_fake_init(monkeypatch, (False, "nope"))
    _fake_access(monkeypatch, [False])
    writes = []
    monkeypatch.setattr(sp, "_write_with_doas", lambda c, t: writes.append(c))
    sp.persist_secret_to_env("COVPC_M", "v", env_file=p)
    assert writes == ["COVPC_M=v\n"]


def test_persist_secret_import_error_deploy_uses_doas(tmp_path, monkeypatch, env_names):
    import builtins

    env_names("COVPC_I")
    p, real = _deploy_path(tmp_path, monkeypatch, "")
    _fake_access(monkeypatch, [False])
    real_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
        if "env_initializer" in name or (
            fromlist and "EnvironmentInitializer" in fromlist
        ):
            raise ImportError("gone")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    writes = []
    monkeypatch.setattr(sp, "_write_with_doas", lambda c, t: writes.append(c))
    sp.persist_secret_to_env("COVPC_I", "v", env_file=p)
    assert writes == ["COVPC_I=v\n"]


def test_persist_secret_import_error_non_deploy(tmp_path, monkeypatch):
    import builtins

    env = tmp_path / ".env"
    env.write_text("")
    _fake_access(monkeypatch, [False])
    real_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
        if fromlist and "EnvironmentInitializer" in fromlist:
            raise ImportError("gone")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(OSError, match="Error 13"):
        sp.persist_secret_to_env("COVPC_X", "v", env_file=env)


def test_persist_multiple_empty_is_noop(tmp_path):
    env = tmp_path / ".env"
    sp.persist_multiple_secrets({}, env_file=env)
    assert not env.exists()


@pytest.mark.parametrize(
    "secrets",
    [{"": "v"}, {"GOOD": ""}, {"BAD-N": "v"}],
)
def test_persist_multiple_validation(secrets, tmp_path):
    with pytest.raises(ValueError):
        sp.persist_multiple_secrets(secrets, env_file=tmp_path / ".env")


def test_persist_multiple_update_and_append(tmp_path, backup_dir, env_names):
    env_names("COVPC_A", "COVPC_B", "COVPC_C")
    env = tmp_path / ".env"
    env.write_text(
        "X=1\nCOVPC_B=old\n  COVPC_B=duplicate\n"
        "COVPC_B_EXTRA=untouched\nCOVPC_B =untouched\nY=2"
    )
    sp.persist_multiple_secrets(
        {"COVPC_C": "c", "COVPC_B": "b", "COVPC_A": "a"}, env_file=env
    )
    assert env.read_text() == (
        "X=1\nCOVPC_B=b\nCOVPC_B=b\n"
        "COVPC_B_EXTRA=untouched\nCOVPC_B =untouched\nY=2\nCOVPC_A=a\nCOVPC_C=c\n"
    )
    assert os.environ["COVPC_A"] == "a" and os.environ["COVPC_C"] == "c"


def test_persist_multiple_creates_file(tmp_path, backup_dir, env_names):
    env_names("COVPC_N1")
    env = tmp_path / "d" / ".env"
    sp.persist_multiple_secrets({"COVPC_N1": "1"}, env_file=env)
    assert env.read_text() == "COVPC_N1=1\n"


def test_persist_multiple_touch_denied(tmp_path, monkeypatch):
    def deny(self, *a, **k):
        raise PermissionError("no")

    monkeypatch.setattr(Path, "touch", deny)
    with pytest.raises(OSError, match="insufficient permissions"):
        sp.persist_multiple_secrets({"COVPC_X": "v"}, env_file=tmp_path / ".env")


def test_persist_multiple_fix_ok_accessible(
    tmp_path, backup_dir, monkeypatch, env_names
):
    env_names("COVPC_F")
    env = tmp_path / ".env"
    env.write_text("")
    _install_fake_init(monkeypatch, (True, "ok"))
    _fake_access(monkeypatch, [False, True])
    sp.persist_multiple_secrets({"COVPC_F": "v"}, env_file=env)
    assert env.read_text() == "COVPC_F=v\n"


def test_persist_multiple_fix_ok_still_denied(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("")
    _install_fake_init(monkeypatch, (True, "ok"))
    _fake_access(monkeypatch, [False])
    with pytest.raises(OSError, match="still not accessible"):
        sp.persist_multiple_secrets({"COVPC_X": "v"}, env_file=env)


def test_persist_multiple_fix_failed_non_deploy(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("")
    _install_fake_init(monkeypatch, (False, "broken"))
    _fake_access(monkeypatch, [False])
    with pytest.raises(OSError, match="broken"):
        sp.persist_multiple_secrets({"COVPC_X": "v"}, env_file=env)


@pytest.mark.parametrize("fix_result", [(False, "nope"), (True, "ok")])
def test_persist_multiple_deploy_doas(tmp_path, monkeypatch, env_names, fix_result):
    env_names("COVPC_P", "COVPC_Q")
    p, real = _deploy_path(tmp_path, monkeypatch, "COVPC_P=old\nZ=9")
    _install_fake_init(monkeypatch, fix_result)
    _fake_access(monkeypatch, [False])
    writes = []
    monkeypatch.setattr(sp, "_write_with_doas", lambda c, t: writes.append(c))
    sp.persist_multiple_secrets({"COVPC_P": "p", "COVPC_Q": "q"}, env_file=p)
    assert writes == ["COVPC_P=p\nZ=9\nCOVPC_Q=q\n"]
    assert os.environ["COVPC_Q"] == "q"


def test_persist_multiple_deploy_missing_file(tmp_path, monkeypatch, env_names):
    env_names("COVPC_R")
    p, real = _deploy_path(tmp_path, monkeypatch, None)

    def deny(self, *a, **k):
        raise PermissionError("no")

    monkeypatch.setattr(Path, "touch", deny)
    _install_fake_init(monkeypatch, (False, "nope"))
    _fake_access(monkeypatch, [False])
    writes = []
    monkeypatch.setattr(sp, "_write_with_doas", lambda c, t: writes.append(c))
    sp.persist_multiple_secrets({"COVPC_R": "r"}, env_file=p)
    assert writes == ["COVPC_R=r\n"]


@pytest.mark.parametrize("deploy", [True, False])
def test_persist_multiple_import_error(tmp_path, monkeypatch, env_names, deploy):
    import builtins

    env_names("COVPC_S")
    if deploy:
        p, _ = _deploy_path(tmp_path, monkeypatch, "")
    else:
        p = tmp_path / ".env"
        p.write_text("")
    _fake_access(monkeypatch, [False])
    real_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
        if fromlist and "EnvironmentInitializer" in fromlist:
            raise ImportError("gone")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    writes = []
    monkeypatch.setattr(sp, "_write_with_doas", lambda c, t: writes.append(c))
    if deploy:
        sp.persist_multiple_secrets({"COVPC_S": "s"}, env_file=p)
        assert writes == ["COVPC_S=s\n"]
    else:
        with pytest.raises(OSError, match="Error 13"):
            sp.persist_multiple_secrets({"COVPC_S": "s"}, env_file=p)


def test_backup_missing_file_is_noop(tmp_path, backup_dir):
    sp._backup_env_file(tmp_path / "absent")
    assert not backup_dir.exists()


@pytest.mark.parametrize("exc", [PermissionError("no"), OSError("ro")])
def test_backup_dir_creation_failure_skips(tmp_path, backup_dir, monkeypatch, exc):
    env = tmp_path / ".env"
    env.write_text("A=1")
    real_mkdir = Path.mkdir

    def mkdir(self, *a, **k):
        if self == backup_dir:
            raise exc
        return real_mkdir(self, *a, **k)

    monkeypatch.setattr(Path, "mkdir", mkdir)
    copies = []
    monkeypatch.setattr(sp.shutil, "copy2", lambda *a: copies.append(a))
    sp._backup_env_file(env)
    assert copies == []


@pytest.mark.parametrize("exc", [PermissionError("no"), OSError("full")])
def test_backup_copy_failure_skips_cleanup(tmp_path, backup_dir, monkeypatch, exc):
    env = tmp_path / ".env"
    env.write_text("A=1")

    def copy(*a):
        raise exc

    cleaned = []
    monkeypatch.setattr(sp.shutil, "copy2", copy)
    monkeypatch.setattr(sp, "_cleanup_old_backups", lambda: cleaned.append(1))
    sp._backup_env_file(env)
    assert cleaned == []


def test_backup_unexpected_error_is_swallowed(tmp_path, backup_dir, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("A=1")

    class Boom:
        def now(self):
            raise RuntimeError("clock")

    monkeypatch.setattr(sp, "datetime", Boom())
    sp._backup_env_file(env)
    assert list(backup_dir.iterdir()) == []


def test_cleanup_keeps_most_recent(tmp_path, backup_dir):
    backup_dir.mkdir()
    for i in range(5):
        f = backup_dir / f".env.backup_{i}"
        f.write_text(str(i))
        os.utime(f, (1000 + i, 1000 + i))
    sp._cleanup_old_backups(max_backups=2)
    assert sorted(p.name for p in backup_dir.iterdir()) == [
        ".env.backup_3",
        ".env.backup_4",
    ]


def test_cleanup_missing_dir_and_error(tmp_path, backup_dir, monkeypatch):
    sp._cleanup_old_backups()
    backup_dir.mkdir()
    f = backup_dir / ".env.backup_1"
    f.write_text("x")

    def boom(self, *a, **k):
        raise OSError("glob")

    monkeypatch.setattr(Path, "glob", boom)
    sp._cleanup_old_backups(max_backups=0)
    assert f.exists()
