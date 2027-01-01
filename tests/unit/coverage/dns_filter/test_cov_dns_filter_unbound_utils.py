import asyncio
import importlib
import json
import logging
from pathlib import Path
from threading import Event
from unittest.mock import AsyncMock

import pytest

from api.core.config import SYSTEM_CONFIG

uu = importlib.import_module("api.network.dns_filter.unbound_utils")
_ORIG_SETTLE = uu._reload_settle_seconds
_ORIG_WATCH = uu._reload_watch_paths


@pytest.fixture
def run(monkeypatch):
    mock = AsyncMock(return_value=(0, b"", b""))
    monkeypatch.setattr(uu, "run_command_with_timeout", mock)
    return mock


def test_atomic_write_sync_moves_and_cleans_up(tmp_path, monkeypatch):
    moved = []

    def _move(src, dst):
        moved.append((src, dst))
        Path(src).replace(dst)

    monkeypatch.setattr(uu, "priv_move", _move)
    monkeypatch.setattr(uu, "priv_chmod", lambda mode, path: None)
    monkeypatch.setattr(uu, "_ATOMIC_WRITE_SPOOL_DIR", str(tmp_path))
    target = tmp_path / "out" / "x.conf"
    uu._atomic_write_sync(target, "hello")
    assert target.read_text() == "hello" and moved

    def _fail(src, dst):
        raise PermissionError("doas")

    monkeypatch.setattr(uu, "priv_move", _fail)
    with pytest.raises(PermissionError):
        uu._atomic_write_sync(tmp_path / "y.conf", "data")
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".y_")]


async def test_atomic_write_skips_identical(tmp_path, monkeypatch):
    commits = []
    monkeypatch.setattr(uu, "schedule_lbu_commit_debounced", commits.append)
    monkeypatch.setattr(
        uu, "_atomic_write_sync", lambda p, c: Path(p).write_text(c, newline="\n")
    )
    target = tmp_path / "a.conf"
    assert await uu.atomic_write(target, "# Updated: 1\nx\n") is True
    assert await uu.atomic_write(target, "# Updated: 2\nx\n") is False
    assert await uu.atomic_write(target, "y\n", commit=False) is True
    assert commits == ["DNS config write"]


async def test_cancelled_atomic_write_drains_worker(tmp_path, monkeypatch):
    started = asyncio.Event()
    allow_write = Event()
    loop = asyncio.get_running_loop()
    target = tmp_path / "listener.conf"

    def write(path, content):
        loop.call_soon_threadsafe(started.set)
        assert allow_write.wait(2)
        path.write_text(content)

    monkeypatch.setattr(uu, "_atomic_write_sync", write)
    task = asyncio.create_task(uu.atomic_write(target, "draft", commit=False))
    try:
        await asyncio.wait_for(started.wait(), timeout=2)
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
    finally:
        allow_write.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert target.read_text() == "draft"


def test_config_digest_normalises():
    a = "# Updated: 2026\n 1790000000 ; serial (timestamp)\nrule\r\n"
    b = b"# Updated: 2027\n 1790000099 ; serial (timestamp)\nrule\n"
    assert uu.config_digest(a) == uu.config_digest(b)
    assert uu.config_digest("x") != uu.config_digest("y")
    assert uu.holds_same_config(Path("does/not/exist"), "x") is False


@pytest.mark.parametrize("configured, expected", [(10, 10), (-5, 0), (30, 19)])
def test_checkconf_yields_priority_without_skipping_validation(
    monkeypatch, configured, expected
):
    monkeypatch.setitem(SYSTEM_CONFIG, "UNBOUND_CHECKCONF_NICE", str(configured))
    assert uu.checkconf_command("/c.conf") == [
        "nice",
        "-n",
        str(expected),
        "doas",
        "/opt/gadnet/scripts/security/gadnet-priv.sh",
        "unbound-checkconf",
        "/c.conf",
    ]


async def test_validate_unbound_config(run):
    assert await uu.validate_unbound_config("/c.conf") == (True, "")
    run.return_value = (1, b"", b"syntax error\n")
    assert await uu.validate_unbound_config() == (False, "syntax error")
    run.return_value = (2, b"", b"")
    assert await uu.validate_unbound_config() == (
        False,
        "unbound-checkconf exited with code 2",
    )
    run.side_effect = OSError("no doas")
    ok, msg = await uu.validate_unbound_config()
    assert not ok and "invocation error" in msg


async def test_flush_helpers(run):
    assert await uu.flush_dnsmasq_cache() is True
    run.return_value = (1, b"", b"no process")
    assert await uu.flush_dnsmasq_cache() is False
    run.side_effect = OSError
    assert await uu.flush_dnsmasq_cache() is False
    run.side_effect = None
    run.return_value = (0, b"", b"")
    assert await uu.flush_unbound_domains(["a.example", "b.example"]) == {
        "a.example": True,
        "b.example": True,
    }
    subs = [c.args[0][3] for c in run.await_args_list[-4:]]
    assert subs == ["flush", "flush_negative", "flush", "flush_negative"]
    run.return_value = (1, b"", b"")
    assert await uu.flush_unbound_domain("a.example") is False
    run.side_effect = OSError
    assert await uu.flush_unbound_domain("a.example") is False


def test_settle_and_watch_paths(monkeypatch):
    monkeypatch.setitem(SYSTEM_CONFIG, "UNBOUND_RELOAD_SETTLE_MS", "250")
    assert _ORIG_SETTLE() == 0.25
    monkeypatch.setitem(SYSTEM_CONFIG, "UNBOUND_RELOAD_SETTLE_MS", "-5")
    assert _ORIG_SETTLE() == 0.0
    monkeypatch.setitem(SYSTEM_CONFIG, "UNBOUND_RELOAD_SETTLE_MS", "abc")
    assert _ORIG_SETTLE() == 0.3
    monkeypatch.setitem(SYSTEM_CONFIG, "UNBOUND_CONF", "/u.conf")
    monkeypatch.setitem(SYSTEM_CONFIG, "UNBOUND_CONF_DIR", "/u.d")
    monkeypatch.setitem(SYSTEM_CONFIG, "UNBOUND_RPZ_DIR", "/rpz")
    files, dirs = _ORIG_WATCH()
    assert files == [Path("/u.conf")] and dirs == [Path("/u.d"), Path("/rpz")]


def test_fingerprint_and_state(monkeypatch, tmp_path):
    conf = tmp_path / "unbound.conf"
    conf_dir = tmp_path / "conf.d"
    conf_dir.mkdir()
    monkeypatch.setattr(uu, "_reload_watch_paths", lambda: ([conf], [conf_dir]))
    assert uu._config_fingerprint_sync() is not None
    monkeypatch.setattr(
        uu, "_reload_watch_paths", lambda: ([tmp_path / "x"], [tmp_path / "y"])
    )
    assert uu._config_fingerprint_sync() is None
    monkeypatch.setattr(uu, "_reload_watch_paths", lambda: ([conf], [conf_dir]))
    conf.write_text("server:")
    (conf_dir / "a.conf").write_text("a")
    first = uu._config_fingerprint_sync()
    (conf_dir / "b.conf").write_text("b")
    assert uu._config_fingerprint_sync() != first

    monkeypatch.setitem(SYSTEM_CONFIG, "GADNET_RUN_DIR", str(tmp_path))
    pidfile = tmp_path / "unbound.pid"
    monkeypatch.setenv("UNBOUND_PIDFILE", str(pidfile))
    assert uu._unbound_pid() is None
    pidfile.write_text("123\n")
    assert uu._unbound_pid() == "123"
    monkeypatch.setattr(uu, "_reload_fingerprint", None)
    assert uu._loaded_fingerprint_sync() is None
    uu._remember_fingerprint_sync("abc")
    state = json.loads((tmp_path / "unbound-reload.state").read_text())
    assert state == {"pid": "123", "fingerprint": "abc"}
    assert uu._loaded_fingerprint_sync() == "abc"
    pidfile.write_text("999")
    assert uu._loaded_fingerprint_sync() is None
    uu._remember_fingerprint_sync(None)
    assert not (tmp_path / "unbound-reload.state").exists()
    monkeypatch.setitem(SYSTEM_CONFIG, "GADNET_RUN_DIR", str(tmp_path / "no" / "dir"))
    uu._remember_fingerprint_sync("x")
    monkeypatch.setattr(uu, "_reload_fingerprint", "mem")
    assert uu._loaded_fingerprint_sync() == "mem"


async def test_reload_needed_and_if_changed(monkeypatch, tmp_path):
    monkeypatch.setattr(uu, "_config_fingerprint_sync", lambda: "fp1")
    monkeypatch.setattr(uu, "_loaded_fingerprint_sync", lambda: "fp1")
    remembered = []
    monkeypatch.setattr(uu, "_remember_fingerprint_sync", remembered.append)
    now = AsyncMock(return_value=True)
    monkeypatch.setattr(uu, "_reload_unbound_now", now)
    assert await uu.reload_needed() is False
    assert await uu._reload_if_changed(False) is True
    now.assert_not_awaited()
    assert await uu._reload_if_changed(True) is True
    assert remembered == ["fp1"]
    now.return_value = False
    assert await uu._reload_if_changed(True) is False
    assert remembered[-1] is None
    monkeypatch.setattr(uu, "_config_fingerprint_sync", lambda: None)
    assert await uu.reload_needed() is True


async def test_reload_unbound_joins_pending(monkeypatch):
    monkeypatch.setattr(uu, "_reload_settle_seconds", lambda: 0.05)
    gate = asyncio.Event()
    calls = []

    async def _changed(force):
        calls.append(force)
        await gate.wait()
        return True

    monkeypatch.setattr(uu, "_reload_if_changed", _changed)
    first = asyncio.create_task(uu.reload_unbound())
    await asyncio.sleep(0)
    second = asyncio.create_task(uu.reload_unbound(force=True))
    await asyncio.sleep(0.1)
    gate.set()
    assert await first is True and await second is True
    assert calls == [True]


async def test_reload_unbound_propagates_errors(monkeypatch):
    async def _boom(force):
        raise RuntimeError("reload crashed")

    monkeypatch.setattr(uu, "_reload_if_changed", _boom)
    with pytest.raises(RuntimeError):
        await uu.reload_unbound()
    assert uu._pending_reload is None


async def test_reload_now_paths(run, monkeypatch, tmp_path):
    files = {}

    def _path(p):
        s = str(p).replace("\\", "/")
        if s.startswith("/etc/unbound/unbound_control"):
            return files.setdefault(s, tmp_path / Path(s).name)
        return Path(p)

    monkeypatch.setattr(uu, "Path", _path)
    monkeypatch.setattr(
        uu, "validate_unbound_config", AsyncMock(return_value=(False, "bad"))
    )
    assert await uu._reload_unbound_now() is False
    monkeypatch.setattr(
        uu, "validate_unbound_config", AsyncMock(return_value=(True, ""))
    )
    assert await uu._reload_unbound_now() is True
    assert run.await_args.args[0][1] == "/sbin/rc-service"
    (tmp_path / "unbound_control.pem").write_text("pem")
    (tmp_path / "unbound_control.key").write_text("key")
    run.reset_mock()
    assert await uu._reload_unbound_now() is True
    assert run.await_args.args[0][2:] == ["unbound-control", "reload"]
    run.side_effect = [(1, b"", b"ctl err"), (1, b"", b"rc err")]
    assert await uu._reload_unbound_now() is False
    run.side_effect = [OSError("ctl"), OSError("rc")]
    assert await uu._reload_unbound_now() is False


async def test_reload_resolver(run, monkeypatch):
    monkeypatch.setitem(SYSTEM_CONFIG, "UNBOUND_RESOLVER_CONF", "/r.conf")
    assert uu.resolver_conf_path() == "/r.conf"
    val = AsyncMock(return_value=(True, ""))
    monkeypatch.setattr(uu, "validate_unbound_config", val)
    assert await uu.reload_unbound_resolver() is True
    assert run.await_args.args[0][:5] == [
        "doas",
        "/opt/gadnet/scripts/security/gadnet-priv.sh",
        "unbound-control",
        "-c",
        "/r.conf",
    ]
    run.side_effect = [(1, b"", b"x"), (0, b"", b"")]
    assert await uu.reload_unbound_resolver() is True
    run.side_effect = [OSError("x"), (1, b"", b"y")]
    assert await uu.reload_unbound_resolver() is False
    run.side_effect = [OSError("x"), OSError("y")]
    assert await uu.reload_unbound_resolver() is False
    val.return_value = (False, "bad")
    assert await uu.reload_unbound_resolver() is False


def test_diag_logger_configuration(monkeypatch, tmp_path):
    diag = logging.getLogger("gadnet.dns_filter.unbound_diag")
    monkeypatch.setattr(diag, "handlers", [])
    monkeypatch.setattr(uu, "_unbound_diag_logger", None)
    monkeypatch.setenv("UNBOUND_RELOAD_LOG_MAX_MB", "bad")
    monkeypatch.setenv("UNBOUND_RELOAD_LOG_BACKUPS", "bad")
    monkeypatch.setenv("GADNET_PERSISTENT_LOGS", str(tmp_path / "sd"))

    def _path(p):
        s = str(p).replace("\\", "/")
        if s.startswith("/var/log/gadnet"):
            return tmp_path / "ram"
        return Path(p)

    monkeypatch.setattr(uu, "Path", _path)
    lf = importlib.import_module("api.infrastructure.logging.logger_factory")
    monkeypatch.delattr(lf, "SDCardFlushHandler", raising=False)
    logger = uu._get_unbound_diag_logger()
    try:
        assert logger is diag and logger.propagate is False
        handler = diag.handlers[0]
        assert isinstance(handler, logging.handlers.RotatingFileHandler)
        assert handler.maxBytes == 5 * 1024 * 1024 and handler.backupCount == 3
        assert uu._get_unbound_diag_logger() is logger
    finally:
        for h in diag.handlers:
            h.close()


def test_diag_logger_falls_back_to_stream(monkeypatch):
    diag = logging.getLogger("gadnet.dns_filter.unbound_diag")
    monkeypatch.setattr(diag, "handlers", [])
    monkeypatch.setattr(uu, "_unbound_diag_logger", None)

    class _Broken:
        def __init__(self, p):
            raise OSError("read-only")

    monkeypatch.setattr(uu, "Path", _Broken)
    uu._get_unbound_diag_logger()
    assert type(diag.handlers[0]) is logging.StreamHandler
