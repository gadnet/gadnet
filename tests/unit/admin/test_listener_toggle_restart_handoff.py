from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from api.admin.routes import certificates as certs_routes
from api.admin.routes import pqc_status, system_control
from api.core import config as config_mod
from api.core.exceptions import HTTPInternalError, HTTPValidationError
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

REPO = Path(__file__).resolve().parents[3]


class _Recorder:

    def __init__(self) -> None:
        self.events: list[tuple[str, object]] = []

    async def log_security_event(self, **kwargs) -> None:
        self.events.append(("audit", kwargs["event_type"]))


class _Limiter:
    async def check_rate_limit(self, **_kwargs):
        return RateLimitStatus.ALLOWED, {}


def _user():
    return SimpleNamespace(username="admin")


def _route_status(router, path: str) -> int:
    return next(r for r in router.routes if r.path.endswith(path)).status_code


def test_both_toggles_are_declared_202():
    assert _route_status(pqc_status.pqc_status_router, "/pqc/listener/toggle") == 202
    assert _route_status(certs_routes.certificates_router, "/mtls/toggle") == 202


@pytest.fixture
def pq_env(monkeypatch, tmp_path):
    rec = _Recorder()
    override = tmp_path / "pq_listener_enabled"
    monkeypatch.setattr(pqc_status, "audit_logger", rec)
    monkeypatch.setattr(pqc_status, "redis_rate_limiter", _Limiter())
    monkeypatch.setattr(pqc_status, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(
        config_mod, "_get_pq_listener_override_path", lambda: str(override)
    )
    monkeypatch.setattr(config_mod, "_resolve_pq_listener_enabled", lambda: False)

    async def schedule(reason):
        rec.events.append(("restart", reason))

    monkeypatch.setattr(system_control, "schedule_detached_app_restart", schedule)
    return rec, override


@pytest.mark.asyncio
async def test_pq_enable_writes_audit_before_handing_off_the_restart(
    pq_env, monkeypatch
):
    rec, override = pq_env
    from api.certificates import ssl_manager

    monkeypatch.setattr(ssl_manager, "probe_configured_pq_listener", lambda: None)

    result = await pqc_status.toggle_pq_listener(current_user=_user())

    assert rec.events == [
        ("audit", "pq_listener_toggled"),
        ("restart", "pq_listener_toggle"),
    ]
    assert override.read_text() == "1"
    assert result["data"]["restart_scheduled"] is True
    assert result["data"]["restart_status_url"] == system_control.RESTART_STATUS_URL


@pytest.mark.asyncio
async def test_pq_enable_is_refused_when_the_chain_does_not_build(pq_env, monkeypatch):
    rec, override = pq_env
    from api.certificates import ssl_manager

    monkeypatch.setattr(
        ssl_manager,
        "probe_configured_pq_listener",
        lambda: "ML-DSA-65 leaf could not be loaded: [SSL] PEM lib",
    )

    with pytest.raises(HTTPValidationError) as exc:
        await pqc_status.toggle_pq_listener(current_user=_user())

    assert "PEM lib" in str(exc.value.detail)
    assert not override.exists()
    assert rec.events == []


@pytest.mark.asyncio
async def test_pq_toggle_rolls_back_when_the_restart_cannot_start(pq_env, monkeypatch):
    rec, override = pq_env
    from api.certificates import ssl_manager

    monkeypatch.setattr(ssl_manager, "probe_configured_pq_listener", lambda: None)

    async def failing(reason):
        rec.events.append(("restart", reason))
        return "Restart script not found"

    monkeypatch.setattr(system_control, "schedule_detached_app_restart", failing)

    with pytest.raises(HTTPInternalError):
        await pqc_status.toggle_pq_listener(current_user=_user())

    assert override.read_text() == "0"
    assert ("audit", "pq_listener_toggle_rollback") in rec.events


@pytest.mark.asyncio
async def test_mtls_disable_writes_audit_before_handing_off_the_restart(
    monkeypatch, tmp_path
):
    rec = _Recorder()
    flag = tmp_path / "mtls_enabled"
    flag.write_text("1")
    monkeypatch.setattr(certs_routes, "audit_logger", rec)
    monkeypatch.setattr(certs_routes, "redis_rate_limiter", _Limiter())
    monkeypatch.setattr(certs_routes, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(certs_routes, "_get_mtls_config_path", lambda: flag)

    async def schedule(reason):
        rec.events.append(("restart", reason))

    monkeypatch.setattr(system_control, "schedule_detached_app_restart", schedule)

    result = await certs_routes.toggle_mtls(current_user=_user())

    assert rec.events == [("audit", "mtls_toggled"), ("restart", "mtls_toggle")]
    assert flag.read_text() == "0"
    assert result["data"]["restart_scheduled"] is True


def test_detached_restart_uses_the_existing_setsid_permit(monkeypatch):
    captured = {}

    class _Popen:
        def __init__(self, cmd, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            self.pid = 4242

    monkeypatch.setattr(system_control.subprocess, "Popen", _Popen)
    monkeypatch.setattr(system_control.os.path, "exists", lambda p: True)
    monkeypatch.setattr(system_control.os, "access", lambda p, m: True)
    monkeypatch.setattr(system_control.os, "makedirs", lambda *a, **k: None)
    monkeypatch.setattr(system_control.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr("builtins.open", lambda *a, **k: _NullFile())

    pid, err = system_control._spawn_app_restart()

    assert err is None and pid == 4242
    cmd = captured["cmd"]
    assert cmd[0] == "/usr/bin/doas"
    assert cmd[1:] == [
        "/usr/bin/setsid",
        "-f",
        "/opt/gadnet/scripts/service/gadnet-restart.sh",
        "3",
    ]
    assert captured["kwargs"]["start_new_session"] is True
    permit = (
        "cmd /usr/bin/setsid args -f /opt/gadnet/scripts/service/gadnet-restart.sh 3"
    )
    doas_conf = (REPO / "scripts" / "deployment" / "doas.conf").read_text(
        encoding="utf-8"
    )
    assert permit in doas_conf


class _NullFile:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def write(self, *_a):
        return 0

    def fileno(self):
        return 1


@pytest.mark.asyncio
async def test_schedule_drains_the_audit_queue_before_spawning(monkeypatch):
    order: list[str] = []

    async def flush(timeout=5.0):
        order.append("flush")
        return True

    def spawn():
        order.append("spawn")
        return 99, None

    monkeypatch.setattr(system_control, "IS_WINDOWS", False)
    monkeypatch.setattr(system_control, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(
        "api.infrastructure.logging.audit_logger.flush_audit_queue", flush
    )
    monkeypatch.setattr(system_control, "_spawn_app_restart", spawn)

    assert await system_control.schedule_detached_app_restart("test") is None
    assert order == ["flush", "spawn"]


def test_root_owned_restart_log_does_not_refuse_the_restart(monkeypatch):
    captured = {}

    class _Popen:
        def __init__(self, cmd, **kwargs):
            captured["stdout"] = kwargs["stdout"]
            self.pid = 4243

    real_open = open

    def _open(path, *a, **k):
        if path == "/var/log/gadnet/restart.log":
            raise PermissionError(13, "Permission denied")
        return real_open(path, *a, **k)

    monkeypatch.setattr(system_control.subprocess, "Popen", _Popen)
    monkeypatch.setattr(system_control.os.path, "exists", lambda p: True)
    monkeypatch.setattr(system_control.os, "access", lambda p, m: True)
    monkeypatch.setattr(system_control.os, "makedirs", lambda *a, **k: None)
    monkeypatch.setattr(system_control.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr("builtins.open", _open)

    pid, err = system_control._spawn_app_restart()

    assert err is None and pid == 4243
    assert captured["stdout"].name == system_control.os.devnull
