from __future__ import annotations

import base64
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from _cov_persist_config_helpers import install_fast_kdf

from api.core import startup_state
from api.infrastructure.persistence import encrypted_file_backend as efb_mod
from api.infrastructure.persistence import secret_persistence
from api.infrastructure.persistence.encrypted_file_backend import (
    EncryptedFileBackend,
    _describe_path,
)
from api.infrastructure.system import privileged
from api.startup import first_boot


@pytest.fixture(autouse=True)
def _fast(monkeypatch):
    install_fast_kdf(monkeypatch)


@pytest.fixture
def backend(tmp_path):
    return EncryptedFileBackend(data_dir=tmp_path)


def test_describe_path_variants(tmp_path):
    assert "parent" in _describe_path(tmp_path / "a" / "b")
    assert "missing (parent" in _describe_path(tmp_path / "a" / "b")
    missing = _describe_path(tmp_path / "nope")
    assert missing.startswith("missing; parent")
    assert "mode=" in missing
    assert _describe_path(tmp_path).startswith("directory uid=")
    f = tmp_path / "file.txt"
    f.write_text("x")
    assert _describe_path(f).startswith("non-directory uid=")


def test_describe_path_unstatable(tmp_path, monkeypatch):
    def boom(self, *a, **k):
        raise OSError("io error")

    monkeypatch.setattr(Path, "exists", boom)
    assert _describe_path(tmp_path).startswith("unstatable: io error")


def test_describe_path_unreadable_parent(tmp_path, monkeypatch):
    real_stat = Path.stat
    child = tmp_path / "child"

    def exists(self, *a, **k):
        return self == tmp_path

    def stat(self, *a, **k):
        if self == tmp_path:
            raise OSError("denied")
        return real_stat(self, *a, **k)

    monkeypatch.setattr(Path, "exists", exists)
    monkeypatch.setattr(Path, "stat", stat)
    assert "unreadable: denied" in _describe_path(child)


def test_constructor_creates_layout_and_sweeps_spool(tmp_path):
    spool = tmp_path / "encrypted" / ".tmp"
    spool.mkdir(parents=True)
    (spool / "stale.123.tmp").write_bytes(b"x")
    os.utime(spool / "stale.123.tmp", (1, 1))
    (spool / "subdir").mkdir()
    backend = EncryptedFileBackend(data_dir=tmp_path)
    for sub in efb_mod.REQUIRED_SUBDIRS:
        assert (backend.data_dir / sub).is_dir()
    assert [p.name for p in spool.iterdir()] == ["subdir"]
    assert (backend.data_dir / ".key_canary.enc").exists()
    assert backend._keys_derived is True


def test_constructor_falls_back_to_relative_data_dir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def no_config():
        raise RuntimeError("not ready")

    monkeypatch.setattr(efb_mod, "get_config", no_config)
    backend = EncryptedFileBackend()
    assert backend.data_dir == Path("./data") / "encrypted"
    assert (tmp_path / "data" / "encrypted" / "general").is_dir()


def test_constructor_uses_config_data_dir(tmp_path, monkeypatch):
    cfg = SimpleNamespace(database=SimpleNamespace(DATA_DIR=str(tmp_path / "cfg")))
    monkeypatch.setattr(efb_mod, "get_config", lambda: cfg)
    backend = EncryptedFileBackend()
    assert backend.data_dir == tmp_path / "cfg" / "encrypted"


def test_constructor_repairs_each_subdir_on_chmod_permission_error(
    tmp_path, monkeypatch
):
    fixes: list[Path] = []
    monkeypatch.setattr(
        EncryptedFileBackend,
        "_fix_directory_permissions_with_doas",
        staticmethod(lambda p: fixes.append(Path(p)) or True),
    )

    def chmod(path, mode):
        raise PermissionError("EPERM")

    monkeypatch.setattr(efb_mod.os, "chmod", chmod)
    backend = EncryptedFileBackend(data_dir=tmp_path)
    expected = {backend.data_dir} | {
        backend.data_dir / s for s in efb_mod.REQUIRED_SUBDIRS
    }
    assert expected <= set(fixes)


def test_constructor_handles_missing_root_and_subdir_on_chmod(tmp_path, monkeypatch):
    fixes: list[Path] = []
    monkeypatch.setattr(
        EncryptedFileBackend,
        "_fix_directory_permissions_with_doas",
        staticmethod(lambda p: fixes.append(Path(p)) or True),
    )
    real_chmod = os.chmod
    seen: dict[str, int] = {}

    def chmod(path, mode):
        name = Path(path).name
        seen[name] = seen.get(name, 0) + 1
        if name == "encrypted":
            raise FileNotFoundError("root vanished")
        if name == "zones" and seen[name] == 1:
            raise FileNotFoundError("subdir vanished")
        if name == "users":
            raise FileNotFoundError("always missing")
        return real_chmod(path, mode)

    monkeypatch.setattr(efb_mod.os, "chmod", chmod)
    backend = EncryptedFileBackend(data_dir=tmp_path)
    assert seen["zones"] == 2
    assert backend.data_dir / "users" in fixes
    assert backend.data_dir / "zones" not in fixes


def test_constructor_mkdir_permission_errors_use_doas(tmp_path, monkeypatch):
    fixes: list[Path] = []
    monkeypatch.setattr(
        EncryptedFileBackend,
        "_fix_directory_permissions_with_doas",
        staticmethod(lambda p: fixes.append(Path(p)) or True),
    )
    real_mkdir = Path.mkdir

    def mkdir(self, *a, **k):
        if self.name in ("encrypted", "sessions"):
            real_mkdir(self, *a, **k)
            raise PermissionError("EACCES")
        return real_mkdir(self, *a, **k)

    monkeypatch.setattr(Path, "mkdir", mkdir)
    backend = EncryptedFileBackend(data_dir=tmp_path)
    assert backend.data_dir in fixes
    assert backend.data_dir / "sessions" in fixes


@pytest.mark.parametrize("second_ok", [True, False])
def test_constructor_write_probe_recovery(tmp_path, monkeypatch, caplog, second_ok):
    real_touch = Path.touch
    calls: dict[str, int] = {}

    def touch(self, *a, **k):
        if self.name == ".write_test":
            key = str(self.parent)
            calls[key] = calls.get(key, 0) + 1
            if calls[key] == 1 or not second_ok:
                raise FileNotFoundError("ENOENT")
        return real_touch(self, *a, **k)

    monkeypatch.setattr(Path, "touch", touch)
    with caplog.at_level("WARNING"):
        EncryptedFileBackend(data_dir=tmp_path)
    text = caplog.text
    if second_ok:
        assert "recreated the directory and recovered" in text
    else:
        assert "WRITE ACCESS DENIED" in text
        assert "mkdir -p" in text
    assert len(calls) == 2


def test_constructor_write_probe_permission_remedy(tmp_path, monkeypatch, caplog):
    fixes: list[Path] = []
    monkeypatch.setattr(
        EncryptedFileBackend,
        "_fix_directory_permissions_with_doas",
        staticmethod(lambda p: fixes.append(Path(p)) or True),
    )
    real_touch = Path.touch
    real_mkdir = Path.mkdir
    probing = {"on": False}

    def touch(self, *a, **k):
        if self.name == ".write_test":
            probing["on"] = True
            raise PermissionError("EACCES")
        return real_touch(self, *a, **k)

    def mkdir(self, *a, **k):
        if probing["on"] and self.name == "general":
            raise PermissionError("EACCES")
        if probing["on"] and self.name == ".tmp":
            raise OSError("EIO")
        return real_mkdir(self, *a, **k)

    monkeypatch.setattr(Path, "touch", touch)
    monkeypatch.setattr(Path, "mkdir", mkdir)
    with caplog.at_level("CRITICAL"):
        backend = EncryptedFileBackend(data_dir=tmp_path)
    assert backend.data_dir / "general" in fixes
    assert "Fix: chown -R gadnet:gadnet" in caplog.text
    assert "mkdir -p" not in caplog.text


def test_blocked_ancestors_stops_at_first_traversable(tmp_path, monkeypatch):
    leaf = tmp_path / "a" / "b" / "c"
    blocked = {tmp_path / "a" / "b", tmp_path / "a"}

    def access(path, mode):
        return Path(path) not in blocked

    monkeypatch.setattr(efb_mod.os, "access", access)
    assert EncryptedFileBackend._blocked_ancestors(leaf) == [
        tmp_path / "a",
        tmp_path / "a" / "b",
    ]


def test_blocked_ancestors_access_error_stops_walk(tmp_path, monkeypatch):
    def access(path, mode):
        raise OSError("weird")

    monkeypatch.setattr(efb_mod.os, "access", access)
    assert EncryptedFileBackend._blocked_ancestors(tmp_path / "x") == []


def test_fix_dir_permissions_success(tmp_path, monkeypatch):
    target = tmp_path / "leaf"
    target.mkdir()
    ancestor = tmp_path
    runs: list[list[str]] = []
    chowns: list[tuple] = []
    chmods: list[tuple] = []
    monkeypatch.setattr(
        EncryptedFileBackend, "_blocked_ancestors", staticmethod(lambda p: [ancestor])
    )
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: runs.append(cmd))
    monkeypatch.setattr(privileged, "priv_chown", lambda *a, **k: chowns.append((a, k)))
    monkeypatch.setattr(privileged, "priv_chmod", lambda *a: chmods.append(a))

    assert EncryptedFileBackend._fix_directory_permissions_with_doas(target) is True
    assert runs == [["doas", "/bin/mkdir", "-p", str(target)]]
    assert chowns[0] == (("gadnet:gadnet", str(ancestor)), {"recursive": False})
    assert chowns[-1] == (("gadnet:gadnet", str(target)), {"recursive": False})
    assert chmods == [("2770", str(ancestor)), ("2770", str(target))]


def test_fix_dir_permissions_ancestor_failure_and_invisible_leaf(tmp_path, monkeypatch):
    target = tmp_path / "never-created"
    monkeypatch.setattr(
        EncryptedFileBackend, "_blocked_ancestors", staticmethod(lambda p: [tmp_path])
    )
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: None)

    def chown(owner, path, recursive=False):
        if path == str(tmp_path):
            raise privileged.PrivilegedOperationError("not allowed")

    monkeypatch.setattr(privileged, "priv_chown", chown)
    monkeypatch.setattr(privileged, "priv_chmod", lambda *a: None)
    assert EncryptedFileBackend._fix_directory_permissions_with_doas(target) is False


def test_fix_dir_permissions_subprocess_error(tmp_path, monkeypatch):
    def run(cmd, **k):
        raise subprocess.CalledProcessError(1, cmd)

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(
        EncryptedFileBackend, "_blocked_ancestors", staticmethod(lambda p: [])
    )
    assert (
        EncryptedFileBackend._fix_directory_permissions_with_doas(tmp_path / "z")
        is False
    )


def test_encryption_key_deferred_before_env_loaded(backend, monkeypatch):
    monkeypatch.setattr(
        startup_state, "get_phase", lambda: startup_state.StartupPhase.ENV_LOADING
    )
    backend._keys_derived = False
    backend._encryption_key = None
    with pytest.raises(RuntimeError, match="not available"):
        _ = backend.encryption_key
    assert backend._keys_derived is False


def test_encryption_key_lazily_derived(backend):
    backend._keys_derived = False
    backend._encryption_key = None
    key = backend.encryption_key
    assert isinstance(key, bytes) and len(key) == 32
    assert backend._keys_derived is True


def test_key_loaded_from_env_file_fallback(backend, monkeypatch):
    salt = os.environ["ZT_FILE_STORAGE_SALT"]
    file_values = {"ZT_FILE_ENCRYPTION_KEY": "k" * 43, "ZT_FILE_STORAGE_SALT": salt}
    monkeypatch.setattr(
        backend, "_read_env_var_from_file", lambda name: file_values.get(name)
    )
    with patch.dict(os.environ):
        del os.environ["ZT_FILE_ENCRYPTION_KEY"]
        del os.environ["ZT_FILE_STORAGE_SALT"]
        backend._init_encryption_key()
        assert os.environ["ZT_FILE_ENCRYPTION_KEY"] == "k" * 43
        assert os.environ["ZT_FILE_STORAGE_SALT"] == salt
    assert backend._keys_derived is True


def test_first_boot_generates_and_persists_both_secrets(backend, monkeypatch):
    persisted: dict[str, str] = {}
    monkeypatch.setattr(backend, "_read_env_var_from_file", lambda name: None)
    monkeypatch.setattr(first_boot, "is_first_boot", lambda: True)
    monkeypatch.setattr(
        secret_persistence,
        "persist_secret_to_env",
        lambda name, value: persisted.__setitem__(name, value),
    )
    with patch.dict(os.environ):
        del os.environ["ZT_FILE_ENCRYPTION_KEY"]
        del os.environ["ZT_FILE_STORAGE_SALT"]
        backend._init_encryption_key()
    assert set(persisted) == {"ZT_FILE_ENCRYPTION_KEY", "ZT_FILE_STORAGE_SALT"}
    assert len(base64.b64decode(persisted["ZT_FILE_STORAGE_SALT"])) == 32
    assert backend._keys_derived is True


@pytest.mark.parametrize("missing", ["ZT_FILE_ENCRYPTION_KEY", "ZT_FILE_STORAGE_SALT"])
def test_first_boot_persist_failure_is_fatal(backend, monkeypatch, missing):
    monkeypatch.setattr(backend, "_read_env_var_from_file", lambda name: None)
    monkeypatch.setattr(first_boot, "is_first_boot", lambda: True)

    def fail(name, value):
        raise OSError("read-only fs")

    monkeypatch.setattr(secret_persistence, "persist_secret_to_env", fail)
    with patch.dict(os.environ):
        del os.environ[missing]
        with pytest.raises(RuntimeError, match="insecure file storage") as exc:
            backend._init_encryption_key()
    assert "FIRST BOOT ERROR" in str(exc.value.__cause__)


@pytest.mark.parametrize("missing", ["ZT_FILE_ENCRYPTION_KEY", "ZT_FILE_STORAGE_SALT"])
def test_missing_secret_on_later_boot_is_fatal(backend, monkeypatch, missing):
    monkeypatch.setattr(backend, "_read_env_var_from_file", lambda name: None)
    monkeypatch.setattr(first_boot, "is_first_boot", lambda: False)
    with patch.dict(os.environ):
        del os.environ[missing]
        with pytest.raises(RuntimeError) as exc:
            backend._init_encryption_key()
    assert missing in str(exc.value.__cause__)


def test_non_base64_salt_is_fatal(backend):
    with patch.dict(os.environ, {"ZT_FILE_STORAGE_SALT": "not base64!!"}):
        with pytest.raises(RuntimeError) as exc:
            backend._init_encryption_key()
    assert "base64" in str(exc.value.__cause__)


def test_short_derived_key_is_fatal(backend, monkeypatch):
    monkeypatch.setattr(
        type(backend.crypto), "derive_key", staticmethod(lambda *a, **k: b"short")
    )
    with pytest.raises(RuntimeError) as exc:
        backend._init_encryption_key()
    assert "too short" in str(exc.value.__cause__)


def test_read_env_var_from_file(backend, tmp_path, monkeypatch):
    monkeypatch.setenv("GADNET_DEV_ENV_FILE", str(tmp_path / ".env"))
    assert backend._read_env_var_from_file("ZT_X") is None
    (tmp_path / ".env").write_text(
        '# ZT_X=commented\nOTHER=1\nZT_X = "quoted-value"\nZT_X=later\n'
    )
    assert backend._read_env_var_from_file("ZT_Y") is None
    (tmp_path / ".env").write_text("OTHER=1\nZT_X='quoted-value'\n")
    assert backend._read_env_var_from_file("ZT_X") == "quoted-value"


def test_read_env_var_from_unreadable_file(backend, tmp_path, monkeypatch):
    monkeypatch.setenv("GADNET_DEV_ENV_FILE", str(tmp_path / ".env"))
    (tmp_path / ".env").write_text("ZT_X=1\n")

    def boom(self, *a, **k):
        raise OSError("EACCES")

    monkeypatch.setattr(Path, "read_text", boom)
    assert backend._read_env_var_from_file("ZT_X") is None


def test_canary_verified_on_second_start(tmp_path, caplog):
    EncryptedFileBackend(data_dir=tmp_path)
    with caplog.at_level("INFO"):
        second = EncryptedFileBackend(data_dir=tmp_path)
    assert second._key_mismatch_detected is False
    assert "Key canary verified" in caplog.text


def test_canary_with_other_key_flags_mismatch(tmp_path, backend):
    canary = backend.data_dir / ".key_canary.enc"
    canary.write_bytes(
        backend.crypto.encrypt_data(b"GADNET_KEY_CANARY_OK", os.urandom(32)).encode()
    )
    other = EncryptedFileBackend(data_dir=tmp_path)
    assert other._key_mismatch_detected is True


def test_canary_with_wrong_plaintext_flags_mismatch(tmp_path, backend):
    canary = backend.data_dir / ".key_canary.enc"
    canary.write_bytes(
        backend.crypto.encrypt_data(b"SOMETHING_ELSE", backend._encryption_key).encode()
    )
    other = EncryptedFileBackend(data_dir=tmp_path)
    assert other._key_mismatch_detected is True


def test_empty_canary_is_ignored(tmp_path, backend):
    (backend.data_dir / ".key_canary.enc").write_bytes(b"")
    other = EncryptedFileBackend(data_dir=tmp_path)
    assert other._key_mismatch_detected is False


def test_canary_write_failure_is_non_fatal(backend, monkeypatch, caplog):
    (backend.data_dir / ".key_canary.enc").unlink()

    def chmod(path, mode):
        raise PermissionError("EPERM")

    monkeypatch.setattr(efb_mod.os, "chmod", chmod)
    backend._verify_or_create_key_canary()
    assert (backend.data_dir / ".key_canary.enc").exists()

    monkeypatch.setattr(backend, "data_dir", backend.data_dir / "missing-dir")
    with caplog.at_level("WARNING"):
        backend._verify_or_create_key_canary()
    assert "Key canary check failed" in caplog.text
