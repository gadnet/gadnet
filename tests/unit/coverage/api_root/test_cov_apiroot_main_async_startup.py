from __future__ import annotations

import asyncio
import types

import pytest
from _cov_api_root_helpers import import_main

import api.startup as startup_pkg
from api.certificates import household_cert, mtls_mode
from api.core import admin_state


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    return import_main(tmp_path_factory.mktemp("main_import"))


class _Certs:
    def __init__(self, tmp_path, *, result=True, exc=None, create=("cert", "key")):
        self.cert_path = str(tmp_path / "server.pem")
        self.key_path = str(tmp_path / "server.key")
        self.result, self.exc, self.create = result, exc, create
        self.calls = 0

    async def handle_certificate_fallback(self):
        self.calls += 1
        if self.exc:
            raise self.exc
        if "cert" in self.create:
            open(self.cert_path, "w").close()
        if "key" in self.create:
            open(self.key_path, "w").close()
        return self.result


@pytest.fixture
def env(m, monkeypatch, tmp_path):
    st = types.SimpleNamespace()
    st.certs = _Certs(tmp_path)
    monkeypatch.setattr(m, "certificate_manager", st.certs)
    monkeypatch.setattr(m, "config", types.SimpleNamespace(debug_mode=False))
    st.persisted = []

    async def _persist():
        st.persisted.append(1)

    monkeypatch.setattr(m, "_persist_certs_to_lbu", _persist)

    st.household = "unchanged"

    async def _household():
        if isinstance(st.household, Exception):
            raise st.household
        return st.household

    monkeypatch.setattr(
        household_cert, "ensure_household_server_certificate", _household
    )

    st.services = {"success": True, "redis": {}, "file_backend": {}, "errors": []}
    st.wait_kwargs = None

    async def _wait(**kw):
        st.wait_kwargs = kw
        if isinstance(st.services, Exception):
            raise st.services
        return st.services

    monkeypatch.setattr(startup_pkg, "wait_for_critical_services", _wait)

    st.setup_ap = (False, True)
    st.setup_kwargs = None

    async def _setup(**kw):
        st.setup_kwargs = kw
        if isinstance(st.setup_ap, Exception):
            raise st.setup_ap
        return st.setup_ap

    monkeypatch.setattr(startup_pkg, "check_and_start_setup_ap", _setup)

    st.decisions = []
    st.mtls = mtls_mode.MtlsDecision(True, "auto:certificate")

    async def _resolve(db, debug):
        if isinstance(st.mtls, Exception):
            raise st.mtls
        return st.mtls

    monkeypatch.setattr(mtls_mode, "resolve_mtls_mode", _resolve)
    monkeypatch.setattr(mtls_mode, "set_decision", st.decisions.append)

    st.admin_flag = True
    st.recorded = []

    async def _probe():
        if isinstance(st.admin_flag, Exception):
            raise st.admin_flag
        return st.admin_flag

    monkeypatch.setattr(admin_state, "probe_admin_flag", _probe)
    monkeypatch.setattr(
        admin_state, "record_admin_at_process_start", st.recorded.append
    )
    return st


async def test_happy_path_returns_tuple_and_records_decisions(m, env):
    result = await m.async_startup()

    assert result == (True, env.services, False, True)
    assert env.wait_kwargs == {"max_wait_seconds": 60}
    assert env.setup_kwargs == {"skip_pin_rotation": True}
    assert env.decisions == [env.mtls]
    assert env.recorded == [True]
    assert env.persisted == [1]


async def test_boot_dependencies_keep_order_on_one_event_loop(m, env, monkeypatch):
    calls = []
    active = set()
    loops = set()

    def trace(original, label):
        async def run(*args, **kwargs):
            assert not active
            active.add(label)
            calls.append(label)
            loops.add(asyncio.get_running_loop())
            try:
                await asyncio.sleep(0)
                return await original(*args, **kwargs)
            finally:
                active.remove(label)

        return run

    targets = [
        (env.certs, "handle_certificate_fallback", "certificate"),
        (household_cert, "ensure_household_server_certificate", "household"),
        (m, "_persist_certs_to_lbu", "persist"),
        (startup_pkg, "wait_for_critical_services", "storage"),
        (startup_pkg, "check_and_start_setup_ap", "setup_ap"),
        (mtls_mode, "resolve_mtls_mode", "mtls"),
        (admin_state, "probe_admin_flag", "admin_state"),
    ]
    for target, name, label in targets:
        monkeypatch.setattr(target, name, trace(getattr(target, name), label))

    await m.async_startup()

    assert calls == [label for _, _, label in targets]
    assert loops == {asyncio.get_running_loop()}
    assert not active


async def test_preexisting_certs_are_not_recommitted(m, env):
    open(env.certs.cert_path, "w").close()
    open(env.certs.key_path, "w").close()

    await m.async_startup()

    assert env.persisted == []


async def test_preexisting_certs_but_new_household_cert_is_committed(m, env):
    open(env.certs.cert_path, "w").close()
    open(env.certs.key_path, "w").close()
    env.household = "issued"

    await m.async_startup()

    assert env.persisted == [1]


async def test_household_cert_failure_does_not_block_startup(m, env):
    env.household = RuntimeError("ca locked")
    cert_ok, *_ = await m.async_startup()
    assert cert_ok is True


@pytest.mark.parametrize("missing", ["cert", "key"])
async def test_reported_success_but_file_missing_exits(m, env, missing):
    env.certs.create = ("key",) if missing == "cert" else ("cert",)
    with pytest.raises(SystemExit) as info:
        await m.async_startup()
    assert info.value.code == 1


async def test_cert_unavailable_production_exits(m, env):
    env.certs.result = False
    with pytest.raises(SystemExit):
        await m.async_startup()


async def test_cert_unavailable_debug_continues(m, env, monkeypatch):
    env.certs.result = False
    monkeypatch.setattr(m, "config", types.SimpleNamespace(debug_mode=True))
    cert_ok, services, *_ = await m.async_startup()
    assert cert_ok is False
    assert services["success"] is True
    assert env.persisted == []


@pytest.mark.parametrize("exc", [TimeoutError(), RuntimeError("openssl")])
async def test_cert_step_errors_exit_in_production(m, env, exc):
    env.certs.exc = exc
    with pytest.raises(SystemExit):
        await m.async_startup()


@pytest.mark.parametrize("exc", [TimeoutError(), RuntimeError("openssl")])
async def test_cert_step_errors_continue_in_debug(m, env, monkeypatch, exc):
    env.certs.exc = exc
    monkeypatch.setattr(m, "config", types.SimpleNamespace(debug_mode=True))
    cert_ok, *_ = await m.async_startup()
    assert cert_ok is False
    assert env.recorded == [True]


@pytest.mark.parametrize(("redis_ready", "files_ready"), [(False, True), (True, False)])
async def test_degraded_storage_defers_setup_ap(m, env, redis_ready, files_ready):
    env.services = {
        "success": False,
        "redis": {"available": redis_ready},
        "file_backend": {"available": files_ready},
        "errors": ["storage"],
    }
    env.setup_ap = (True, False)
    _, services, started, admin = await m.async_startup()
    assert services is env.services
    assert (started, admin) == (False, False)
    assert env.setup_kwargs is None
    assert env.decisions == [env.mtls]
    assert env.recorded == [True]


async def test_unexpected_services_timeout_fails_closed_without_a_retry(
    m, env, monkeypatch
):
    from api.core import database

    file_probes = []

    async def file_health():
        file_probes.append(True)
        return {"available": True}

    monkeypatch.setattr(
        database, "db", types.SimpleNamespace(_check_file_health=file_health)
    )
    env.services = TimeoutError()
    _, services, *_ = await m.async_startup()

    assert services["success"] is False
    assert services["redis"] == {"status": "error", "available": False}
    assert services["file_backend"] == {"status": "error", "available": False}
    assert services["errors"] == ["TimeoutError"]
    assert env.setup_kwargs is None
    assert file_probes == []
    with pytest.raises(SystemExit) as failure:
        m._require_startup_storage(services)
    assert failure.value.code == 1


async def test_services_error_builds_error_result(m, env):
    env.services = RuntimeError("redis auth")
    _, services, *_ = await m.async_startup()
    assert services["success"] is False
    assert services["file_backend"]["available"] is False
    assert services["errors"] == ["redis auth"]


@pytest.mark.parametrize(
    "value", [(True, False), TimeoutError(), RuntimeError("hostapd")]
)
async def test_setup_ap_outcomes(m, env, value):
    env.setup_ap = value
    _, _, started, admin = await m.async_startup()
    if isinstance(value, tuple):
        assert (started, admin) == value
    else:
        assert (started, admin) == (False, False)
        assert env.decisions == [env.mtls]


async def test_mtls_resolution_failure_falls_back_to_cert_none(m, env):
    env.mtls = RuntimeError("redis")
    await m.async_startup()
    assert env.decisions == [mtls_mode.MtlsDecision(False, "auto:error")]


async def test_admin_probe_failure_is_not_recorded(m, env):
    env.admin_flag = RuntimeError("redis")
    result = await m.async_startup()
    assert env.recorded == []
    assert result[0] is True


async def test_unknown_admin_flag_is_recorded_as_none(m, env):
    env.admin_flag = None
    await m.async_startup()
    assert env.recorded == [None]
