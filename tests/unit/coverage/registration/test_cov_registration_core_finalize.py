from __future__ import annotations

import asyncio
import os
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_registration_helpers import (
    FakeDb,
    audit_mock,
    install_db,
    json_body,
    make_request,
)
from fastapi import HTTPException

from api.registration.certificate import core_routes as cr
from api.registration.certificate import tls_probe

ADMIN_ROW = {
    "uuid": "uuid-admin-1",
    "username": "chief",
    "full_name": "Chief",
    "email": "chief@example.com",
    "hashed_password": "x",
    "roles": ["admin"],
}


class _OsPath:
    def __init__(self, tmp_path, script_exists):
        self._tmp = tmp_path
        self._script_exists = script_exists

    def exists(self, path):
        if str(path).endswith("gadnet-restart.sh"):
            return self._script_exists
        if str(path) == "/var/log/gadnet":
            return True
        return os.path.exists(path)

    def join(self, *parts):
        if parts and parts[0] == "/var/log/gadnet":
            return str(self._tmp / parts[-1])
        return os.path.join(*parts)


class _OsProxy:

    def __init__(self, tmp_path, *, script_exists=True, executable=True):
        self.path = _OsPath(tmp_path, script_exists)
        self._executable = executable
        self.environ = os.environ
        self.X_OK = os.X_OK

    def access(self, _path, _mode):
        return self._executable

    def makedirs(self, *_a, **_k):
        return None

    def getpid(self):
        return os.getpid()


@pytest.fixture
def env(monkeypatch, tmp_path):
    from api.admin import setup as admin_setup
    from api.auth import tokens
    from api.certificates import network as cert_network
    from api.startup import restart_audit

    fake = install_db(monkeypatch, FakeDb(users={"chief": dict(ADMIN_ROW)}))
    audit = audit_mock()
    monkeypatch.setattr(cr, "audit_logger", audit)
    monkeypatch.setattr("api.infrastructure.logging.audit_logger.audit_logger", audit)
    complete = AsyncMock()
    monkeypatch.setattr(
        admin_setup.setup_manager, "complete_initial_admin_setup", complete
    )
    create_tokens = AsyncMock(
        return_value=SimpleNamespace(access_token="boot-token", refresh_token=None)
    )
    monkeypatch.setattr(tokens.token_manager, "create_tokens", create_tokens)
    monkeypatch.setattr(
        cert_network.cert_ip_binding_manager,
        "get_identifiers_for_ip",
        AsyncMock(return_value={"certificate_serial": "777"}),
    )
    monkeypatch.setattr(tls_probe, "stop_tls_probe", AsyncMock(return_value=True))
    emit = AsyncMock()
    monkeypatch.setattr(restart_audit, "emit_restart_started", emit)
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: True)

    popen = MagicMock(return_value=SimpleNamespace(pid=4321))
    monkeypatch.setattr(cr, "subprocess", SimpleNamespace(Popen=popen, STDOUT=-2))
    monkeypatch.setattr(
        cr, "shutil", SimpleNamespace(which=lambda name: f"/usr/bin/{name}")
    )
    monkeypatch.setattr(cr, "os", _OsProxy(tmp_path))
    return SimpleNamespace(
        db=fake,
        audit=audit,
        complete=complete,
        create_tokens=create_tokens,
        cert_network=cert_network,
        emit=emit,
        popen=popen,
        tmp=tmp_path,
        tokens=tokens,
    )


def _events(env):
    return [
        c.kwargs["event_type"] for c in env.audit.log_security_event.await_args_list
    ]


@pytest.mark.asyncio
async def test_finalize_unauthenticated_is_403_with_reason(env):
    with pytest.raises(HTTPException) as exc:
        await cr.finalize_setup(make_request())
    assert exc.value.status_code == 403
    call = env.audit.log_security_event.await_args.kwargs
    assert call["event_type"] == "finalize_setup_unauthenticated"
    assert call["severity"] == "warning"
    assert call["details"]["reason"] == "no_proof_present"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload,severity,reason",
    [
        (None, "critical", "jwt_decode_failed"),
        ({"roles": ["admin"]}, "high", "jwt_missing_sub"),
        ({"sub": "uuid-admin-1", "roles": ["user"]}, "high", "jwt_not_admin"),
    ],
)
async def test_finalize_bad_cookie_reasons(env, monkeypatch, payload, severity, reason):
    monkeypatch.setattr(
        env.tokens.token_manager, "validate_token", AsyncMock(return_value=payload)
    )
    with pytest.raises(HTTPException):
        await cr.finalize_setup(make_request(cookies={"gadnet_access_token": "t"}))
    call = env.audit.log_security_event.await_args.kwargs
    assert (call["severity"], call["details"]["reason"]) == (severity, reason)
    assert call["details"]["token_present"] is True


@pytest.mark.asyncio
async def test_finalize_success_spawns_restart_and_sets_cookie(env, monkeypatch):
    from api.registration.certificate._helpers import token_utils

    order = []

    async def complete(*args, **kwargs):
        order.append("complete")

    async def create_tokens(*args, **kwargs):
        order.append("token")
        return env.create_tokens.return_value

    def spawn(*args, **kwargs):
        order.append("spawn")
        return env.popen.return_value

    original_cookie = token_utils.set_auth_cookie

    def set_cookie(*args, **kwargs):
        order.append("cookie")
        return original_cookie(*args, **kwargs)

    env.complete.side_effect = complete
    env.create_tokens.side_effect = create_tokens
    env.popen.side_effect = spawn
    monkeypatch.setattr(token_utils, "set_auth_cookie", set_cookie)
    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}
    response = await cr.finalize_setup(make_request())
    body = json_body(response)
    assert response.status_code == 200
    assert body["restart_initiated"] is True and body["restart_process_pid"] == 4321
    assert "gadnet_access_token=boot-token" in response.headers["set-cookie"]
    assert order == ["complete", "token", "spawn", "cookie"]
    cmd = env.popen.call_args.args[0]
    assert cmd == [
        "/usr/bin/doas",
        "/usr/bin/setsid",
        "-f",
        "/opt/gadnet/scripts/service/gadnet-restart.sh",
        "3",
    ]
    env.complete.assert_awaited_once_with("chief", client_ip="192.168.5.20")
    assert env.db.store["restart:in_progress"] == str(os.getpid())
    assert (
        "Restart initiated from finalize-setup" in (env.tmp / "restart.log").read_text()
    )
    assert _events(env) == ["admin_bootstrap_token_issued", "finalize_setup_initiated"]
    claims = env.create_tokens.await_args.kwargs["extra_claims"]
    assert claims["certificate_serial"] == "777"
    env.emit.assert_awaited_once()


@pytest.mark.asyncio
async def test_finalize_via_jwt_cookie(env, monkeypatch):
    monkeypatch.setattr(
        env.tokens.token_manager,
        "validate_token",
        AsyncMock(return_value={"sub": "uuid-admin-1", "roles": ["admin"]}),
    )
    response = await cr.finalize_setup(
        make_request(cookies={"gadnet_access_token": "tok"})
    )
    assert json_body(response)["success"] is True
    env.complete.assert_awaited_once()


@pytest.mark.asyncio
async def test_finalize_duplicates_answer_restart_initiated(env):
    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}
    env.db.store["restart:heartbeat"] = {"ts": 1}
    body = json_body(await cr.finalize_setup(make_request()))
    assert body["restart_initiated"] is True and body["restart_process_pid"] is None
    env.popen.assert_not_called()

    del env.db.store["restart:heartbeat"]
    env.db.store["restart:in_progress"] = "999"
    body = json_body(await cr.finalize_setup(make_request()))
    assert body["restart_initiated"] is True and body["restart_process_pid"] is None
    assert env.db.store["restart:in_progress"] == "999"
    assert "finalize_setup_duplicate_rejected" in _events(env)


@pytest.mark.asyncio
async def test_finalize_spawn_failure_releases_lock(env, monkeypatch):
    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}
    monkeypatch.setattr(cr, "os", _OsProxy(env.tmp, script_exists=False))
    monkeypatch.setattr(cr, "shutil", SimpleNamespace(which=lambda _n: None))
    response = await cr.finalize_setup(make_request())
    body = json_body(response)
    assert response.status_code == 500
    assert body["restart_initiated"] is False
    assert any("doas command not found" in e for e in body["errors"])
    assert any("Restart script not found" in e for e in body["errors"])
    assert "restart:in_progress" not in env.db.store
    assert _events(env)[-1] == "finalize_setup_failed"


@pytest.mark.asyncio
async def test_finalize_script_not_executable_and_popen_error(env, monkeypatch):
    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}
    monkeypatch.setattr(cr, "os", _OsProxy(env.tmp, executable=False))
    body = json_body(await cr.finalize_setup(make_request()))
    assert any("not executable" in e for e in body["errors"])

    monkeypatch.setattr(cr, "os", _OsProxy(env.tmp))
    env.popen.side_effect = OSError("exec format error")
    body = json_body(await cr.finalize_setup(make_request()))
    assert body["errors"] == ["exec format error"]


@pytest.mark.asyncio
async def test_finalize_exception_is_500_and_releases_lock(env):
    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}
    env.complete.side_effect = RuntimeError("flag write failed")
    response = await cr.finalize_setup(make_request())
    assert response.status_code == 500
    assert "restart:in_progress" not in env.db.store


@pytest.mark.asyncio
async def test_finalize_refused_without_keystore_proof(env, monkeypatch):
    from api.auth.services import admin_authenticator

    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}
    env.db.users["chief"]["certificate_serial"] = "1234567890"
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: False)
    monkeypatch.setattr(
        admin_authenticator,
        "admin_authenticator_kind",
        AsyncMock(return_value="certificate"),
    )
    response = await cr.finalize_setup(make_request())
    assert response.status_code == 409
    assert json_body(response)["error"] == "certificate_not_verified"
    assert "restart:in_progress" not in env.db.store
    assert _events(env) == ["finalize_setup_certificate_not_verified"]

    env.db.store[tls_probe.keystore_verified_key("1234567890")] = {"ok": 1}
    assert await cr._certificate_serial_missing_keystore_proof("chief") is None


@pytest.mark.asyncio
async def test_finalize_gate_lookup_failure_refuses(env, monkeypatch):
    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}
    monkeypatch.setattr(
        cr,
        "_certificate_serial_missing_keystore_proof",
        AsyncMock(side_effect=RuntimeError("redis")),
    )
    response = await cr.finalize_setup(make_request())
    assert response.status_code == 409


@pytest.mark.asyncio
async def test_keystore_gate_ignores_passkey_and_missing_rows(env, monkeypatch):
    from api.auth.services import admin_authenticator

    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: False)
    assert await cr._certificate_serial_missing_keystore_proof("nobody") is None
    monkeypatch.setattr(
        admin_authenticator,
        "admin_authenticator_kind",
        AsyncMock(return_value="passkey"),
    )
    assert await cr._certificate_serial_missing_keystore_proof("chief") is None
    admin_authenticator.admin_authenticator_kind.return_value = "certificate"
    assert await cr._certificate_serial_missing_keystore_proof("chief") is None


@pytest.mark.asyncio
async def test_bootstrap_token_paths(env):
    token = await cr._issue_admin_bootstrap_token("chief", "10.0.0.1", make_request())
    assert token == "boot-token"
    assert _events(env) == ["admin_bootstrap_token_issued"]

    assert (
        await cr._issue_admin_bootstrap_token("ghost", "10.0.0.1", make_request())
        is None
    )
    assert env.audit.log_security_event.await_args.kwargs["details"] == {
        "reason": "user_not_found"
    }

    env.cert_network.cert_ip_binding_manager.get_identifiers_for_ip.side_effect = (
        RuntimeError("x")
    )
    env.create_tokens.side_effect = RuntimeError("signing key missing")
    assert (
        await cr._issue_admin_bootstrap_token("chief", "10.0.0.1", make_request())
        is None
    )
    last = env.audit.log_security_event.await_args.kwargs
    assert last["severity"] == "critical" and last["details"]["reason"] == "exception"


@pytest.mark.asyncio
async def test_username_from_access_cookie_variants(env, monkeypatch):
    validate = AsyncMock(side_effect=RuntimeError("bad sig"))
    monkeypatch.setattr(env.tokens.token_manager, "validate_token", validate)
    assert await cr._username_from_access_cookie(make_request()) == (None, "absent")
    req = make_request(cookies={"gadnet_access_token": "t"})
    assert await cr._username_from_access_cookie(req) == (None, "decode_failed")

    validate.side_effect = None
    validate.return_value = {"sub": "unknown-uuid", "roles": ["admin"]}
    assert await cr._username_from_access_cookie(req) == (None, "missing_sub")

    validate.return_value = {
        "sub": "unknown-uuid",
        "username": "claimed",
        "roles": ["admin"],
    }
    assert await cr._username_from_access_cookie(req) == ("claimed", None)

    env.db.get_user_safe = AsyncMock(side_effect=RuntimeError("db"))
    assert await cr._username_from_access_cookie(req) == ("claimed", None)


@pytest.mark.asyncio
async def test_resolve_setup_username(env, monkeypatch):
    monkeypatch.setattr(
        cr, "_username_from_access_cookie", AsyncMock(side_effect=RuntimeError("x"))
    )
    assert await cr._resolve_setup_username(make_request(), "1.2.3.4") is None
    env.db.store["setup_verified_key:1.2.3.4"] = {"username": "chief"}
    assert await cr._resolve_setup_username(make_request(), "1.2.3.4") == "chief"
    env.db.fail_get.add("setup_verified_key:1.2.3.4")
    assert await cr._resolve_setup_username(make_request(), "1.2.3.4") is None

    cr._username_from_access_cookie.side_effect = None
    cr._username_from_access_cookie.return_value = ("jwtuser", None)
    assert await cr._resolve_setup_username(make_request(), "1.2.3.4") == "jwtuser"


@pytest.fixture
def retry_env(env, monkeypatch):
    from api.admin import _bg_tasks
    from api.network import setup_ap_manager
    from api.network.wireless import setup_ap

    spawned = MagicMock()
    monkeypatch.setattr(setup_ap, "db", env.db)
    monkeypatch.setattr(_bg_tasks, "spawn_bg", spawned)
    monkeypatch.setattr(
        setup_ap_manager, "_create_zones_background", MagicMock(return_value="coro")
    )
    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}
    env.spawned = spawned
    return env


@pytest.mark.asyncio
async def test_retry_zones_unauthenticated(retry_env):
    del retry_env.db.store["setup_verified_key:192.168.5.20"]
    with pytest.raises(HTTPException) as exc:
        await cr.retry_zones(make_request())
    assert exc.value.status_code == 403
    assert _events(retry_env) == ["retry_zones_unauthenticated"]


@pytest.mark.asyncio
async def test_retry_zones_nothing_to_retry(retry_env):
    with pytest.raises(HTTPException) as exc:
        await cr.retry_zones(make_request())
    assert exc.value.status_code == 409

    retry_env.db.store["setup:zones_ready"] = True
    body = json_body(await cr.retry_zones(make_request()))
    assert body["success"] is True and body["retry_initiated"] is False
    retry_env.spawned.assert_not_called()


@pytest.mark.asyncio
async def test_retry_zones_spawns_and_dedupes(retry_env):
    retry_env.db.store["setup:zones_failed"] = {"error": "x"}
    body = json_body(await cr.retry_zones(make_request()))
    assert body["retry_initiated"] is True
    assert retry_env.db.store["setup:zones_failed"] == {"error": "x"}
    owner = retry_env.db.store["setup:zones_creating"]
    call = retry_env.spawned.call_args
    assert call.args == ("coro", "retry_zones_background")
    assert "zones_retry_initiated" in _events(retry_env)

    body = json_body(await cr.retry_zones(make_request()))
    assert body["message"] == "Retry already in progress, please wait."
    assert retry_env.spawned.call_count == 1
    assert retry_env.db.store["setup:zones_creating"] == owner


@pytest.mark.asyncio
async def test_retry_zones_spawn_failure_releases_lock(retry_env):
    retry_env.db.store["setup:zones_failed"] = {"error": "x"}
    retry_env.spawned.side_effect = RuntimeError("loop closed")
    response = await cr.retry_zones(make_request())
    assert response.status_code == 500
    assert "setup:zones_creating" not in retry_env.db.store
    assert retry_env.db.store["setup:zones_failed"] == {"error": "x"}
    assert "zones_retry_failed" in _events(retry_env)


@pytest.mark.asyncio
async def test_spawned_restart_survives_audit_error_and_retry(env):
    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}

    async def audit(**kwargs):
        if kwargs["event_type"] == "finalize_setup_initiated":
            raise RuntimeError("audit store unavailable")

    env.audit.log_security_event.side_effect = audit
    response = await cr.finalize_setup(make_request())
    assert response.status_code == 200
    assert json_body(response)["restart_process_pid"] == 4321
    assert env.db.store["restart:in_progress"] == str(os.getpid())
    retry = await cr.finalize_setup(make_request())
    assert json_body(retry)["restart_initiated"] is True
    assert json_body(retry)["restart_process_pid"] is None
    env.popen.assert_called_once()
    env.complete.assert_awaited_once()


@pytest.mark.asyncio
async def test_cancellation_after_spawn_keeps_restart_lock(env):
    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}

    async def audit(**kwargs):
        if kwargs["event_type"] == "finalize_setup_initiated":
            raise asyncio.CancelledError()

    env.audit.log_security_event.side_effect = audit
    with pytest.raises(asyncio.CancelledError):
        await cr.finalize_setup(make_request())
    env.popen.assert_called_once()
    assert env.db.store["restart:in_progress"] == str(os.getpid())


@pytest.mark.asyncio
async def test_failed_spawn_preserves_failure_response_when_audit_fails(env):
    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}
    env.popen.side_effect = OSError("cannot execute restart")

    async def audit(**kwargs):
        if kwargs["event_type"] == "finalize_setup_failed":
            raise RuntimeError("audit store unavailable")

    env.audit.log_security_event.side_effect = audit
    response = await cr.finalize_setup(make_request())
    assert response.status_code == 500
    assert json_body(response)["restart_initiated"] is False
    assert json_body(response)["errors"] == ["cannot execute restart"]
    assert "restart:in_progress" not in env.db.store


@pytest.mark.asyncio
async def test_cancellation_before_spawn_releases_restart_lock(env):
    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}
    env.complete.side_effect = asyncio.CancelledError()
    with pytest.raises(asyncio.CancelledError):
        await cr.finalize_setup(make_request())
    env.popen.assert_not_called()
    assert "restart:in_progress" not in env.db.store


@pytest.mark.asyncio
async def test_pending_spawn_audit_does_not_allow_second_restart(env):
    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}
    audit_started = asyncio.Event()
    release_audit = asyncio.Event()

    async def audit(**kwargs):
        if kwargs["event_type"] == "finalize_setup_initiated":
            audit_started.set()
            await release_audit.wait()

    env.audit.log_security_event.side_effect = audit
    first = asyncio.create_task(cr.finalize_setup(make_request()))
    try:
        await asyncio.wait_for(audit_started.wait(), 5)
        retry = await asyncio.wait_for(cr.finalize_setup(make_request()), 5)
        assert json_body(retry)["restart_process_pid"] is None
        env.popen.assert_called_once()
        env.complete.assert_awaited_once()
        assert env.db.store["restart:in_progress"] == str(os.getpid())
        release_audit.set()
        assert (
            json_body(await asyncio.wait_for(first, 5))["restart_process_pid"] == 4321
        )
    finally:
        release_audit.set()
        if not first.done():
            first.cancel()
        await asyncio.gather(first, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("authenticated", [False, True])
async def test_metrics_import_failure_does_not_override_finalize_result(
    env, monkeypatch, authenticated
):
    import sys

    monkeypatch.setitem(sys.modules, "api.monitoring.metrics", None)
    if authenticated:
        env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}
        response = await cr.finalize_setup(make_request())
        assert response.status_code == 200
        assert json_body(response)["restart_process_pid"] == 4321
        assert env.db.store["restart:in_progress"] == str(os.getpid())
    else:
        with pytest.raises(HTTPException) as error:
            await cr.finalize_setup(make_request())
        assert error.value.status_code == 403
        env.popen.assert_not_called()
        assert "restart:in_progress" not in env.db.store


@pytest.mark.asyncio
async def test_restart_spawn_runs_outside_api_event_loop(env, monkeypatch):
    import threading
    from contextvars import ContextVar

    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}
    api_thread = threading.get_ident()
    spawn_threads = []
    marker = ContextVar("test_finalize_spawn_context", default=None)
    token = marker.set("request-correlation-context")
    captured_context = []

    def spawn(correlation_id):
        spawn_threads.append(threading.get_ident())
        captured_context.append(marker.get())
        return 4321, None

    monkeypatch.setattr(cr, "_spawn_finalize_restart", spawn)
    try:
        response = await cr.finalize_setup(make_request())
    finally:
        marker.reset(token)
    assert response.status_code == 200
    assert len(spawn_threads) == 1
    assert spawn_threads[0] != api_thread
    assert captured_context == ["request-correlation-context"]


@pytest.mark.asyncio
@pytest.mark.parametrize("restart_pid", [4321, None])
async def test_cancelled_spawn_drains_before_deciding_lock_ownership(
    env, monkeypatch, restart_pid
):
    import threading

    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}
    api_thread = threading.get_ident()
    loop = asyncio.get_running_loop()
    spawn_entered = asyncio.Event()
    release_spawn = threading.Event()
    calls = []

    def spawn(correlation_id):
        assert threading.get_ident() != api_thread
        calls.append(correlation_id)
        loop.call_soon_threadsafe(spawn_entered.set)
        if not release_spawn.wait(5):
            raise RuntimeError("test spawn release timed out")
        return restart_pid, None if restart_pid else ["spawn refused"]

    monkeypatch.setattr(cr, "_spawn_finalize_restart", spawn)
    first = asyncio.create_task(cr.finalize_setup(make_request()))
    try:
        await asyncio.wait_for(spawn_entered.wait(), 5)
        first.cancel()
        await asyncio.sleep(0)
        first.cancel()
        await asyncio.sleep(0)
        assert not first.done()
        assert env.db.store["restart:in_progress"] == str(os.getpid())
        retry = await asyncio.wait_for(cr.finalize_setup(make_request()), 5)
        assert json_body(retry)["restart_process_pid"] is None
        assert len(calls) == 1
        release_spawn.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(first, 5)
        assert ("restart:in_progress" in env.db.store) is (restart_pid is not None)
    finally:
        release_spawn.set()
        if not first.done():
            first.cancel()
        await asyncio.gather(first, return_exceptions=True)


@pytest.mark.asyncio
async def test_log_close_failure_after_popen_preserves_spawned_restart(
    env, monkeypatch
):
    from contextlib import contextmanager

    from api.admin.routes import system_control

    env.db.store["setup_verified_key:192.168.5.20"] = {"username": "chief"}
    original_open = system_control.open_restart_log
    closed = []

    @contextmanager
    def open_with_late_error(path):
        with original_open(path) as handle:
            yield handle
        closed.append(path)
        if len(closed) == 2:
            raise OSError("restart log close failed")

    monkeypatch.setattr(system_control, "open_restart_log", open_with_late_error)
    response = await cr.finalize_setup(make_request())
    assert response.status_code == 200
    assert json_body(response)["restart_process_pid"] == 4321
    assert env.db.store["restart:in_progress"] == str(os.getpid())
    env.popen.assert_called_once()
    assert env.audit.log_security_event.await_args.kwargs["details"][
        "spawn_errors"
    ] == ["restart log close failed"]
