from __future__ import annotations

import asyncio
import json
import logging
import types

import pytest

from api.core import lifespan_context as lc_mod
from api.core import process_bootstrap as pb
from api.core.db_utils import optimistic_lock as ol

class WatchClient:

    def __init__(self, value=None, exec_results=None):
        self.value = value
        self.exec_results = list(exec_results or [])
        self.writes: list = []
        self.fail_get: list[BaseException] = []

    def pipeline(self, transaction=True):
        assert transaction
        client = self

        class Pipe:
            async def __aenter__(self):
                self.key = None
                return self

            async def __aexit__(self, *exc):
                return False

            async def watch(self, key):
                self.key = key

            async def get(self, key):
                assert key == self.key
                if client.fail_get:
                    raise client.fail_get.pop(0)
                return client.value

            def multi(self):
                assert self.key is not None

            def set(self, key, value):
                assert key == self.key
                self.staged = (key, value)

            async def execute(self):
                result = client.exec_results.pop(0) if client.exec_results else [True]
                if result is not None:
                    client.writes.append(self.staged)
                return result

        return Pipe()


class FallbackDb:
    def __init__(self, data=None, with_lock=True):
        self.data = dict(data or {})
        self.with_lock = with_lock
        self.lock_used = 0

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value):
        self.data[key] = value
        return True

    def __getattr__(self, name):
        if name == "_get_operation_lock" and self.__dict__.get("with_lock"):
            outer = self

            class _Lock:
                async def __aenter__(self_inner):
                    outer.lock_used += 1

                async def __aexit__(self_inner, *a):
                    return False

            return lambda: _Lock()
        raise AttributeError(name)


async def test_atomic_list_add_plain_redis():
    client = WatchClient(value=json.dumps({"tags": ["a"]}))
    ok, items, err = await ol.atomic_list_add(
        client, "dev:1", "tags", "b", timestamp_field="updated_at", base_delay=0
    )
    assert (ok, items, err) == (True, ["a", "b"], None)
    key, raw = client.writes[0]
    stored = json.loads(raw)
    assert key == "dev:1" and stored["tags"] == ["a", "b"] and "updated_at" in stored
    ok, items, err = await ol.atomic_list_add(client, "dev:1", "tags", "a")
    assert ok is False and err == "Item already exists in tags"


async def test_atomic_list_remove_and_default():
    client = WatchClient(value=None)
    ok, items, err = await ol.atomic_list_remove(client, "dev:2", "tags", "x")
    assert (ok, err) == (False, "Item not found in tags")
    client = WatchClient(value=json.dumps({"tags": ["x", "y"]}))
    ok, items, err = await ol.atomic_list_remove(
        client, "dev:2", "tags", "x", timestamp_field="ts"
    )
    assert (ok, items) == (True, ["y"])
    client = WatchClient(value=None)
    ok, items, _ = await ol.atomic_list_add(
        client, "dev:3", "tags", "z", default_data={"mac": "m"}
    )
    assert json.loads(client.writes[0][1]) == {"mac": "m", "tags": ["z"]}


async def test_concurrent_modification_retries(monkeypatch):
    async def no_sleep(*a):
        return None

    monkeypatch.setattr(ol.asyncio, "sleep", no_sleep)
    client = WatchClient(value=None, exec_results=[None, [True]])
    ok, items, _ = await ol.atomic_list_add(client, "k", "l", 1)
    assert ok is True and len(client.writes) == 1
    client = WatchClient(value=None, exec_results=[None, None])
    res = await ol.atomic_list_add(client, "k", "l", 1, max_attempts=2)
    assert res == (False, None, "Operation failed: maximum retries (2) exceeded")


async def test_watch_error_and_generic_error(monkeypatch):
    async def no_sleep(*a):
        return None

    monkeypatch.setattr(ol.asyncio, "sleep", no_sleep)
    client = WatchClient(value=None)
    client.fail_get = [RuntimeError("Watched variable MODIFIED")]
    ok, *_ = await ol.atomic_list_add(client, "k", "l", 1)
    assert ok is True
    client = WatchClient(value=None)
    client.fail_get = [RuntimeError("boom"), RuntimeError("boom")]
    res = await ol.atomic_list_add(client, "k", "l", 1, max_attempts=2)
    assert res[0] is False and "after 2 attempts" in res[2]


async def test_encrypted_value_uses_db_fallback():
    client = WatchClient(value="not-json-ciphertext")
    fb = FallbackDb({"k": {"l": [1]}})
    ok, items, _ = await ol.atomic_list_add(client, "k", "l", 2, db_fallback=fb)
    assert ok is True and fb.data["k"] == {"l": [1, 2]} and fb.lock_used == 1
    assert client.writes == []
    fb2 = FallbackDb({}, with_lock=False)
    client = WatchClient(value="still-not-json")
    ok, items, _ = await ol.atomic_list_add(
        client, "k", "l", 3, default_data={"l": []}, db_fallback=fb2
    )
    assert fb2.data["k"] == {"l": [3]}
    client = WatchClient(value="garbage")
    ok, items, _ = await ol.atomic_list_add(client, "k", "l", 4)
    assert ok is True and json.loads(client.writes[0][1]) == {"l": [4]}


async def test_no_redis_paths():
    res = await ol.with_optimistic_lock(None, "k", lambda d: None)
    assert res == (False, None, "Redis client not available")

    class LockDb(FallbackDb):
        pass

    db = LockDb({"k": {"l": ["a"]}})
    ok, items, _ = await ol.atomic_list_add(None, "k", "l", "b", db_fallback=db)
    assert ok is True and db.data["k"] == {"l": ["a", "b"]}
    ok, items, err = await ol.atomic_list_add(None, "k", "l", "b", db_fallback=db)
    assert ok is False and db.data["k"] == {"l": ["a", "b"]}


def test_optimistic_lock_error_fields():
    inner = ValueError("x")
    err = ol.OptimisticLockError("failed", attempts=3, last_error=inner)
    assert (str(err), err.attempts, err.last_error) == ("failed", 3, inner)


class Service:
    def __init__(self, async_stop=True, fail=False):
        self.stopped = 0
        self.async_stop = async_stop
        self.fail = fail

    def stop(self):
        if self.fail:
            raise RuntimeError("stop failed")
        self.stopped += 1
        if self.async_stop:

            async def _done():
                return None

            return _done()
        return None

    stop_monitoring = stop


@pytest.fixture
def quiet_shutdown(monkeypatch):
    from api.infrastructure.logging import audit_logger
    from api.infrastructure.system import lbu_debounce

    calls = []

    async def flush_audit(timeout=5.0):
        calls.append("audit")
        return True

    async def flush_lbu(reason=""):
        calls.append(("lbu", reason))

    monkeypatch.setattr(audit_logger, "flush_audit_queue", flush_audit)
    monkeypatch.setattr(lbu_debounce, "flush_lbu_commit_now", flush_lbu)
    return calls


async def test_lifespan_cleanup_stops_everything(monkeypatch, quiet_shutdown):
    async def forever():
        await asyncio.sleep(3600)

    async def finished():
        return None

    route_task = asyncio.create_task(forever())
    registry = {route_task}
    import api.infrastructure.tasks as bg

    known = {
        m: set()
        for m in (
            "api.admin.routes.devices",
            "api.admin.routes.wifi",
            "api.admin.routes.dns_filter",
            "api.admin.setup",
            "api.registration.certificate.core_routes",
            "api.network.infrastructure.dhcp_events",
            "api.cache.invalidation",
            "api.network.dns_filter.manager",
            "api.network.dns_filter.category_manager",
        )
    }
    known["test.module"] = registry
    known["test.alias"] = registry
    monkeypatch.setattr(bg, "iter_bg_registries", lambda: list(known.items()))

    backups = []
    db = types.SimpleNamespace(backup_to_file=_recorder(backups))
    svc = Service()
    sync_svc = Service(async_stop=False)
    broken = Service(fail=True)
    ctx = lc_mod.LifespanContext(
        db=db,
        advanced_cache=svc,
        session_manager=sync_svc,
        network_monitor=broken,
        fifo_task=asyncio.create_task(forever()),
        crl_refresh_task=asyncio.create_task(finished()),
        web_side_job_tasks=[asyncio.create_task(forever())],
    )
    from api.network.tls_fingerprint import capture

    stopped = []

    async def capture_stop():
        stopped.append(True)

    monkeypatch.setattr(capture.tls_capture_backend, "stop", capture_stop)
    ctx.sni_capture_active = True
    assert ctx.is_ready() is True
    await ctx.cleanup()
    assert route_task.cancelled()
    assert ctx.fifo_task.cancelled() and ctx.web_side_job_tasks[0].cancelled()
    assert svc.stopped == 1 and sync_svc.stopped == 1
    assert backups == [True] and stopped == [True]
    assert ctx.sni_capture_active is False
    assert quiet_shutdown == ["audit", ("lbu", "shutdown")]


def _recorder(sink):
    async def _backup(*, archive_if_due):
        sink.append(archive_if_due)
        return True

    return _backup


async def test_lifespan_cleanup_tolerates_failures(monkeypatch):
    import api.infrastructure.tasks as bg
    from api.infrastructure.logging import audit_logger
    from api.infrastructure.system import lbu_debounce

    async def boom(*a, **kw):
        raise RuntimeError("down")

    monkeypatch.setattr(audit_logger, "flush_audit_queue", boom)
    monkeypatch.setattr(lbu_debounce, "flush_lbu_commit_now", boom)
    imported = []

    def fake_import(name):
        imported.append(name)
        if name.endswith("devices"):
            raise ImportError("x")
        return types.SimpleNamespace(_BACKGROUND_TASKS=set())

    monkeypatch.setattr(bg, "iter_bg_registries", list)
    import importlib

    monkeypatch.setattr(importlib, "import_module", fake_import)

    async def raises_later():
        raise ValueError("task failed")

    failing = asyncio.create_task(raises_later())
    await asyncio.sleep(0)
    ctx = lc_mod.LifespanContext(db=types.SimpleNamespace(backup_to_file=boom))
    ctx.dhcp_decline_task = failing
    await ctx.cleanup()
    assert "api.admin.routes.devices" in imported
    assert ctx.is_ready() is False


async def test_cancel_route_tasks_reports_errors(monkeypatch):
    import api.infrastructure.tasks as bg

    async def explode():
        await asyncio.sleep(0)
        raise ValueError("bad")

    task = asyncio.create_task(explode())
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    known = {"m": {task}}
    for m in (
        "api.admin.routes.devices",
        "api.admin.routes.wifi",
        "api.admin.routes.dns_filter",
        "api.admin.setup",
        "api.registration.certificate.core_routes",
        "api.network.infrastructure.dhcp_events",
        "api.cache.invalidation",
        "api.network.dns_filter.manager",
        "api.network.dns_filter.category_manager",
    ):
        known[m] = set()
    monkeypatch.setattr(bg, "iter_bg_registries", lambda: list(known.items()))
    ctx = lc_mod.LifespanContext()
    await ctx._cancel_route_background_tasks()
    assert task.done() and isinstance(task.exception(), ValueError)


def test_bootstrap_environment_ready_process(monkeypatch):
    from api.core import database, process_identity

    monkeypatch.setattr(process_identity, "_explicit_role", None)
    monkeypatch.setattr(database, "_db_instance", database._db_instance)
    sentinel = object()
    monkeypatch.setattr(database, "get_db", lambda: sentinel)
    import sys

    monkeypatch.setattr(sys, "path", list(sys.path))
    pb.bootstrap_environment("gadnet-worker", logging.getLogger("t"))
    assert process_identity.get_process_role() == "gadnet-worker"
    assert database._db_instance is sentinel


def test_bootstrap_environment_from_scratch(monkeypatch):
    import sys

    from api.core import config as cfgmod
    from api.core import database, process_identity
    from api.core import startup_state as ss
    from api.infrastructure.configuration import env_initializer

    monkeypatch.setattr(process_identity, "_explicit_role", None)
    monkeypatch.setattr(ss, "_startup_state_manager", ss.StartupStateManager())
    monkeypatch.setattr(database, "_db_instance", database._db_instance)
    monkeypatch.setattr(database, "get_db", lambda: "db-instance")
    monkeypatch.setattr(cfgmod, "config", cfgmod.config, raising=False)
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setattr(env_initializer, "initialize_secure_environment", lambda: True)
    pb.bootstrap_environment("gadnet-enforcer", logging.getLogger("t"))
    assert ss.get_phase() == ss.StartupPhase.CONFIG_READY
    assert cfgmod.config is cfgmod.get_config()
    assert database._db_instance == "db-instance"


def test_bootstrap_environment_missing_secrets(monkeypatch):
    import sys

    from api.core import process_identity
    from api.core import startup_state as ss
    from api.infrastructure.configuration import env_initializer

    monkeypatch.setattr(process_identity, "_explicit_role", None)
    monkeypatch.setattr(ss, "_startup_state_manager", ss.StartupStateManager())
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setattr(env_initializer, "initialize_secure_environment", lambda: False)
    with pytest.raises(SystemExit) as info:
        pb.bootstrap_environment("gadnet-worker", logging.getLogger("t"))
    assert info.value.code == 1


def test_metrics_server_lifecycle(monkeypatch):
    from api.core import config as cfgmod

    log = logging.getLogger("t")
    monkeypatch.setattr(cfgmod, "SYSTEM_CONFIG", {"M_PORT": "0"})
    assert (
        pb.start_metrics_server(
            "w", log, port_key="M_PORT", addr_key="M_ADDR", default_port=9
        )
        is None
    )
    import prometheus_client

    started = []

    def fake_start(port, addr, registry):
        started.append((port, addr))
        return ("server", "thread")

    monkeypatch.setattr(prometheus_client, "start_http_server", fake_start)
    monkeypatch.setattr(
        cfgmod, "SYSTEM_CONFIG", {"M_PORT": "9101", "M_ADDR": "0.0.0.0"}
    )
    handle = pb.start_metrics_server(
        "w", log, port_key="M_PORT", addr_key="M_ADDR", default_port=9
    )
    assert handle == ("server", "thread") and started == [(9101, "0.0.0.0")]

    def fail_start(*a, **kw):
        raise OSError("in use")

    monkeypatch.setattr(prometheus_client, "start_http_server", fail_start)
    assert (
        pb.start_metrics_server(
            "w", log, port_key="M_PORT", addr_key="M_ADDR", default_port=9
        )
        is None
    )

    def broken_value(*a, **kw):
        raise ValueError("x")

    monkeypatch.setattr(cfgmod, "_get_system_value", broken_value)
    assert (
        pb.start_metrics_server(
            "w", log, port_key="M_PORT", addr_key="M_ADDR", default_port=0
        )
        is None
    )


def test_stop_metrics_server():
    log = logging.getLogger("t")
    stopped = []
    server = types.SimpleNamespace(shutdown=lambda: stopped.append(1))
    pb.stop_metrics_server("w", log, None)
    pb.stop_metrics_server("w", log, (server, "thread"))
    pb.stop_metrics_server("w", log, server)

    def boom():
        raise RuntimeError("x")

    pb.stop_metrics_server("w", log, types.SimpleNamespace(shutdown=boom))
    assert stopped == [1, 1]


async def test_install_stop_event():
    event = pb.install_stop_event()
    assert isinstance(event, asyncio.Event) and not event.is_set()
