from __future__ import annotations

import asyncio
import datetime as dt
import pathlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_certificates_helpers import (  # noqa: F401
    FakeDb,
    cov_audit,
    cov_ca,
    cov_ready_ca,
)

from api.certificates import manager as cm
from api.certificates import rotation as rot


@pytest.fixture
def env(tmp_path, monkeypatch, cov_ready_ca):
    db = FakeDb()
    monkeypatch.setattr(rot, "db", db)
    monkeypatch.setattr(cm, "db", db)
    mgr = cm.CertificateManager()
    monkeypatch.setattr(rot, "certificate_manager", mgr)
    sec = SimpleNamespace(
        SERVER_CERT_PATH=str(Path(mgr.cert_path).resolve()),
        SERVER_KEY_PATH=str(Path(mgr.key_path).resolve()),
        CERT_BACKUP_DIR=str(tmp_path / "backups"),
        CERT_MAX_BACKUPS=2,
        CERT_CHECK_INTERVAL=0,
    )
    monkeypatch.setattr(rot, "get_config", lambda: SimpleNamespace(security=sec))
    ca_dir = cov_ready_ca.ca_dir.resolve()

    def remap(*parts):
        if parts and str(parts[0]) == "/etc/gadnet/ca":
            return pathlib.Path(ca_dir, *parts[1:])
        return pathlib.Path(*parts)

    monkeypatch.setattr(rot, "Path", remap)
    manager = rot.CertificateRotationManager()
    return SimpleNamespace(rot=manager, cert=mgr, db=db, sec=sec, ca=cov_ready_ca)


async def test_rotation_succeeds_with_real_ca(env):
    result = await env.rot.rotate_certificates()
    assert result["success"] is True


async def test_rotation_rolls_back_when_chain_gate_rejects(env, monkeypatch):
    await env.cert._generate_ca_signed_server_certificate()
    original = Path(env.cert.cert_path).read_bytes()
    monkeypatch.setattr(rot, "router_hostname", lambda: "not-router.lan")
    result = await env.rot.rotate_certificates()
    assert result == {
        "success": False,
        "error": "Chain validation failed for newly generated certificate",
    }
    assert Path(env.cert.cert_path).read_bytes() == original
    assert env.rot._is_rotating is False


async def test_rotation_success_path_with_chain_gate_passing(env, monkeypatch):
    await env.cert._generate_ca_signed_server_certificate()
    monkeypatch.setattr(env.rot, "_chain_verify_new_cert", AsyncMock(return_value=True))
    result = await env.rot.rotate_certificates()
    assert result["success"] is True
    assert Path(result["backup_path"], "server.crt").exists()
    events = [k for k in env.db.store if k.startswith("cert_rotation:")]
    assert len(events) == 1
    assert env.db.store[events[0]]["reason"] == "scheduled_rotation"


async def test_rotation_generation_failure_restores(env, monkeypatch):
    await env.cert._generate_ca_signed_server_certificate()
    original = Path(env.cert.cert_path).read_bytes()
    restore = AsyncMock(return_value=True)
    monkeypatch.setattr(env.rot, "_restore_from_backup", restore)
    monkeypatch.setattr(
        env.cert,
        "_generate_ca_signed_server_certificate",
        AsyncMock(return_value=False),
    )
    result = await env.rot.rotate_certificates()
    assert result["success"] is False and "generation failed" in result["error"]
    restore.assert_awaited_once()
    assert Path(env.cert.cert_path).read_bytes() == original


async def test_first_rotation_failure_reports_real_reason(env, monkeypatch):
    monkeypatch.setattr(env.rot, "_chain_verify_new_cert", AsyncMock(return_value=True))
    monkeypatch.setattr(
        env.cert,
        "_validate_existing_certificate",
        AsyncMock(return_value={"valid": False, "error": "bad"}),
    )
    result = await env.rot.rotate_certificates()
    assert result["error"] == "New certificate validation failed: bad"


async def test_rotation_validation_failure_and_errors(env, monkeypatch):
    await env.cert._generate_ca_signed_server_certificate()
    monkeypatch.setattr(env.rot, "_chain_verify_new_cert", AsyncMock(return_value=True))
    monkeypatch.setattr(
        env.cert,
        "_validate_existing_certificate",
        AsyncMock(return_value={"valid": False, "error": "bad"}),
    )
    result = await env.rot.rotate_certificates()
    assert result == {
        "success": False,
        "error": "New certificate validation failed: bad",
    }
    monkeypatch.setattr(
        env.cert,
        "_validate_existing_certificate",
        AsyncMock(side_effect=RuntimeError("boom")),
    )
    result = await env.rot.rotate_certificates()
    assert result == {"success": False, "error": "boom"}
    env.rot._is_rotating = True
    busy = await env.rot.rotate_certificates()
    assert "already in progress" in busy["error"]


async def test_chain_verify_missing_files(env, monkeypatch):
    assert await env.rot._chain_verify_new_cert() is False
    await env.cert._generate_ca_signed_server_certificate()
    env.ca.intermediate_ca_cert.unlink()
    assert await env.rot._chain_verify_new_cert() is False
    Path(env.sec.SERVER_CERT_PATH).write_text("junk")
    assert await env.rot._chain_verify_new_cert() is False


async def test_check_rotation_needed(env, monkeypatch):
    info = AsyncMock(return_value=None)
    monkeypatch.setattr(env.cert, "get_certificate_info", info)
    assert await env.rot._check_rotation_needed() is True
    info.return_value = {}
    assert await env.rot._check_rotation_needed() is True
    soon = (dt.datetime.now(dt.UTC) + dt.timedelta(days=5)).isoformat()
    info.return_value = {"not_valid_after": soon}
    assert await env.rot._check_rotation_needed() is True
    later = (dt.datetime.now(dt.UTC) + dt.timedelta(days=90)).isoformat()
    info.return_value = {"not_valid_after": later.replace("+00:00", "Z")}
    assert await env.rot._check_rotation_needed() is False
    info.return_value = {"not_valid_after": "garbage"}
    assert await env.rot._check_rotation_needed() is False


async def test_backup_restore_cleanup(env, tmp_path):
    assert (await env.rot._backup_current_certificates())["message"] == (
        "No certificates to backup"
    )
    assert await env.rot._restore_from_backup(str(tmp_path / "none")) is False
    for name in ("20260101_000000", "20260102_000000", "20260103_000000"):
        (env.rot.backup_dir / name).mkdir(parents=True)
    await env.rot._cleanup_old_backups()
    remaining = sorted(p.name for p in env.rot.backup_dir.iterdir())
    assert remaining == ["20260102_000000", "20260103_000000"]

    await env.cert._generate_ca_signed_server_certificate()
    backup = await env.rot._backup_current_certificates()
    assert backup["success"] is True
    Path(env.sec.SERVER_CERT_PATH).write_text("overwritten")
    assert await env.rot._restore_from_backup(backup["backup_path"]) is True
    assert "BEGIN CERTIFICATE" in Path(env.sec.SERVER_CERT_PATH).read_text()

    env.sec.SERVER_CERT_PATH = str(tmp_path / "missing-dir" / "x" / "server.pem")
    assert await env.rot._restore_from_backup(backup["backup_path"]) is False


async def test_backup_error_and_log_failure(env, monkeypatch):
    await env.cert._generate_ca_signed_server_certificate()
    monkeypatch.setattr(
        env.cert, "get_certificate_info", AsyncMock(side_effect=RuntimeError("x"))
    )
    out = await env.rot._backup_current_certificates()
    assert out == {"success": False, "error": "x"}

    async def broken(*a, **k):
        raise RuntimeError("redis")

    monkeypatch.setattr(env.db, "set", broken)
    await env.rot._log_rotation_event({"a": 1})
    assert not any(k.startswith("cert_rotation:") for k in env.db.store)


async def test_cleanup_handles_missing_dir(env, tmp_path):
    env.rot.backup_dir = tmp_path / "gone"
    await env.rot._cleanup_old_backups()
    assert not (tmp_path / "gone").exists()


async def test_start_stop_and_monitor(env, monkeypatch):
    calls = []

    async def check():
        calls.append("check")
        if len(calls) == 1:
            return True
        if len(calls) == 2:
            raise RuntimeError("transient")
        raise asyncio.CancelledError()

    monkeypatch.setattr(env.rot, "_check_rotation_needed", check)
    rotate = AsyncMock(return_value={"success": True})
    monkeypatch.setattr(env.rot, "rotate_certificates", rotate)
    real_sleep = asyncio.sleep

    async def fast_sleep(delay):
        await real_sleep(0)

    monkeypatch.setattr(rot.asyncio, "sleep", fast_sleep)
    await env.rot._rotation_monitor()
    assert calls == ["check", "check", "check"]
    rotate.assert_awaited_once()

    env.rot._is_rotating = True
    counter = {"n": 0}

    async def sleep_then_cancel(delay):
        counter["n"] += 1
        if counter["n"] > 2:
            raise asyncio.CancelledError()
        await real_sleep(0)

    monkeypatch.setattr(rot.asyncio, "sleep", sleep_then_cancel)
    await env.rot._rotation_monitor()
    assert counter["n"] == 3 and len(calls) == 3
    env.rot._is_rotating = False

    monkeypatch.setattr(rot.asyncio, "sleep", real_sleep)
    env.rot.rotation_check_interval = 3600
    await env.rot.start()
    task = env.rot._rotation_task
    assert task is not None
    await env.rot.start()
    assert env.rot._rotation_task is task
    await env.rot.stop()
    assert env.rot._rotation_task is None and task.cancelled()
    env.rot.rotation_enabled = False
    await env.rot.start()
    assert env.rot._rotation_task is None
