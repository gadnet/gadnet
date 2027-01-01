from __future__ import annotations

import builtins
import logging
import platform
import sys
import types

import pytest
from _cov_api_root_helpers import import_main

import api.core.config as core_config
from api import app_factory
from api.core import database, startup_state
from api.infrastructure.configuration import env_initializer

_SECRETS = (
    "REDIS_PASSWORD",
    "ENCRYPTION_KEY",
    "JWT_SECRET_KEY",
    "ZT_BACKUP_ENCRYPTION_KEY",
    "ZT_FILE_ENCRYPTION_KEY",
    "ZT_FILE_STORAGE_SALT",
    "API_SECRET_KEY",
)


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    return import_main(tmp_path_factory.mktemp("main_import"))


@pytest.fixture
def boot(m, monkeypatch, tmp_path):
    st = types.SimpleNamespace(app=object(), db_set=[], fail_import=None)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(sys, "_gadnet_startup_logged", True, raising=False)
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setattr(env_initializer, "initialize_secure_environment", lambda: True)
    monkeypatch.setattr(core_config, "FIRST_BOOT_MARKER", str(tmp_path / "no-marker"))
    monkeypatch.setattr(core_config, "config", core_config.config, raising=False)
    monkeypatch.setattr(app_factory, "create_app", lambda: st.app)
    monkeypatch.setattr(database, "get_db", lambda: "DB")
    monkeypatch.setattr(database, "set_db", st.db_set.append)
    monkeypatch.setattr(database, "is_db_initialized", lambda: True)

    def run():
        path = m.__file__
        with open(path, encoding="utf-8") as fh:
            code = compile(fh.read(), path, "exec")
        bdict = dict(vars(builtins))
        real_import = builtins.__import__

        def _import(name, globals=None, locals=None, fromlist=(), level=0):
            if st.fail_import and name == st.fail_import and not fromlist:
                raise ImportError(f"cannot import {name}")
            return real_import(name, globals, locals, fromlist, level)

        bdict["__import__"] = _import
        ns = {
            "__name__": "api._cov_main_reexec",
            "__file__": path,
            "__package__": "api",
            "__builtins__": bdict,
        }
        exec(code, ns)  # noqa: S102
        return ns

    st.run = run
    return st


def _exit_code(boot):
    with pytest.raises(SystemExit) as info:
        boot.run()
    return info.value.code


def test_healthy_boot_builds_app_and_installs_db(boot, caplog):
    caplog.set_level(logging.DEBUG, logger="gadnet.startup")
    ns = boot.run()

    assert ns["app"] is boot.app
    assert boot.db_set == ["DB"]
    assert ns["config"] is core_config.get_config()
    assert startup_state.get_phase() == startup_state.StartupPhase.CONFIG_READY
    assert "assuming first boot" in caplog.text


def test_empty_system_conf_only_warns(boot, monkeypatch, caplog):
    monkeypatch.setattr(core_config, "SYSTEM_CONFIG", {})
    caplog.set_level(logging.WARNING, logger="gadnet.startup")
    ns = boot.run()
    assert ns["app"] is boot.app
    assert "system.conf not loaded" in caplog.text


def test_banner_written_once_and_unwritable_log_does_not_stop_boot(
    boot, monkeypatch, tmp_path, capsys
):
    monkeypatch.setattr(sys, "_gadnet_startup_logged", False)
    log = tmp_path / "gadnet" / "logs" / "startup.log"
    log.mkdir(parents=True)

    ns = boot.run()

    assert ns["app"] is boot.app
    assert sys._gadnet_startup_logged is True
    assert "Could not write to emergency log" in capsys.readouterr().err


def test_banner_goes_to_emergency_log(boot, monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "_gadnet_startup_logged", False)
    boot.run()
    text = (tmp_path / "gadnet" / "logs" / "startup.log").read_text(encoding="utf-8")
    assert "GADNET STARTUP" in text
    assert "Step 1/10" in text


def test_secure_environment_refused_is_fatal(boot, monkeypatch, capsys):
    monkeypatch.setattr(env_initializer, "initialize_secure_environment", lambda: False)
    assert _exit_code(boot) == 1
    assert "Failed to initialize secure environment" in capsys.readouterr().err


def test_secure_environment_crash_is_fatal(boot, monkeypatch, capsys):
    def _boom():
        raise PermissionError("config.env")

    monkeypatch.setattr(env_initializer, "initialize_secure_environment", _boom)
    assert _exit_code(boot) == 1
    assert "Environment initialization failed: config.env" in capsys.readouterr().err


def test_after_first_boot_missing_secrets_is_fatal(boot, monkeypatch, tmp_path, capsys):
    marker = tmp_path / ".first-boot-completed"
    marker.write_text("", encoding="utf-8")
    monkeypatch.setattr(core_config, "FIRST_BOOT_MARKER", str(marker))
    for name in _SECRETS:
        monkeypatch.setenv(name, "x" * 40)
    monkeypatch.delenv("REDIS_PASSWORD")

    assert _exit_code(boot) == 1
    err = capsys.readouterr().err
    assert "Required secrets missing: REDIS_PASSWORD (Redis authentication)" in err


def test_after_first_boot_all_secrets_present_boots(
    boot, monkeypatch, tmp_path, caplog
):
    marker = tmp_path / ".first-boot-completed"
    marker.write_text("", encoding="utf-8")
    monkeypatch.setattr(core_config, "FIRST_BOOT_MARKER", str(marker))
    for name in _SECRETS:
        monkeypatch.setenv(name, "x" * 40)
    caplog.set_level(logging.INFO, logger="gadnet.startup")

    ns = boot.run()

    assert ns["app"] is boot.app
    assert "All required secrets validated" in caplog.text


def test_config_before_env_loaded_is_fatal(boot, monkeypatch, capsys):
    monkeypatch.setattr(
        startup_state, "get_phase", lambda: startup_state.StartupPhase.ENV_LOADING
    )
    assert _exit_code(boot) == 1
    assert (
        "Environment not loaded before config initialization" in capsys.readouterr().err
    )


def test_config_module_import_failure_exits(boot, caplog):
    boot.fail_import = "api.core.config"
    caplog.set_level(logging.CRITICAL, logger="gadnet.startup")
    assert _exit_code(boot) == 1
    assert "Import FAILED: ImportError" in caplog.text
    assert "config_module was never created" in caplog.text
    assert "This is an ImportError" in caplog.text


@pytest.mark.parametrize(
    ("exc", "diagnosis"),
    [
        (ImportError("partially initialized module 'x'"), "CIRCULAR IMPORT DETECTED"),
        (RuntimeError("environment not ready"), "race condition"),
        (
            AttributeError("'NoneType' object has no attribute 'x'"),
            "wasn't initialized",
        ),
        (ValueError("odd"), "Unexpected exception type: ValueError"),
    ],
)
def test_config_init_failure_diagnoses_cause_and_exits(
    boot, monkeypatch, caplog, exc, diagnosis
):
    def _broken():
        raise exc

    monkeypatch.setattr(core_config, "get_config", _broken)
    caplog.set_level(logging.CRITICAL, logger="gadnet.startup")

    assert _exit_code(boot) == 1
    assert diagnosis in caplog.text
    assert "config_module exists" in caplog.text
    assert "Current startup phase" in caplog.text


def test_config_failure_with_unreadable_phase_still_exits(boot, monkeypatch, caplog):
    calls = {"n": 0}

    def _phase():
        calls["n"] += 1
        if calls["n"] > 1:
            raise RuntimeError("lock poisoned")
        return startup_state.StartupPhase.CONFIG_READY

    def _broken():
        raise KeyError("x")

    monkeypatch.setattr(startup_state, "get_phase", _phase)
    monkeypatch.setattr(core_config, "get_config", _broken)
    caplog.set_level(logging.CRITICAL, logger="gadnet.startup")
    assert _exit_code(boot) == 1
    assert "Cannot get startup phase: lock poisoned" in caplog.text


def test_no_storage_backend_is_fatal(boot, monkeypatch, capsys):
    monkeypatch.setattr(database, "is_db_initialized", lambda: False)
    assert _exit_code(boot) == 1
    assert "no storage backend available" in capsys.readouterr().err


def test_database_error_is_deferred_not_fatal(boot, monkeypatch, caplog):
    def _boom():
        raise ConnectionError("redis refused")

    monkeypatch.setattr(database, "get_db", _boom)
    caplog.set_level(logging.WARNING, logger="gadnet.startup")
    ns = boot.run()
    assert ns["app"] is boot.app
    assert "Database initialization deferred: redis refused" in caplog.text


def test_create_app_failure_exits(boot, monkeypatch):
    def _boom():
        raise RuntimeError("router import")

    monkeypatch.setattr(app_factory, "create_app", _boom)
    assert _exit_code(boot) == 1


def test_package_entry_point_delegates_to_main(m):
    import api.__main__ as entry

    assert entry.main is m.main
