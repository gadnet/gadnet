from __future__ import annotations

import asyncio
import io
import json
import subprocess
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.routes import maintenance


@pytest.fixture
def manual_backup(monkeypatch):
    monkeypatch.setattr(maintenance, "IS_WINDOWS", False)
    monkeypatch.setattr(maintenance, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(maintenance, "_backup_task", None)
    monkeypatch.setattr(maintenance, "_backup_error", None)
    monkeypatch.setattr(maintenance.audit_logger, "log_security_event", AsyncMock())


@pytest.mark.asyncio
async def test_manual_backup_runs_once_and_publishes_new_result(
    manual_backup, monkeypatch, tmp_path
):
    gate = asyncio.Event()
    _conf(monkeypatch, {"BACKUP_STATUS_DIR": str(tmp_path)})
    (tmp_path / "nightly.json").write_text('{"at":1,"ok":false}')

    async def run(*args, **kwargs):
        assert args[1] == [
            "doas",
            "/opt/gadnet/scripts/security/gadnet-priv.sh",
            "nightly_backup",
        ]
        await gate.wait()
        (tmp_path / "nightly.json").write_text('{"at":2,"ok":true}')
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(maintenance.asyncio, "to_thread", run)
    user = SimpleNamespace(username="admin")
    assert await maintenance.run_nightly_backup(user) == {"running": True}
    assert maintenance._backups()["running"] is True
    assert maintenance._backups()["nightly"]["ok"] is False
    with pytest.raises(maintenance.HTTPException) as error:
        await maintenance.run_nightly_backup(user)
    assert error.value.status_code == 409
    gate.set()
    await maintenance._backup_task
    assert maintenance._backups()["running"] is False
    assert maintenance._backups()["nightly"]["ok"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "outcome", [1, 75, OSError(), subprocess.TimeoutExpired("doas", 1810)]
)
async def test_manual_backup_failure_keeps_failed_status(
    manual_backup, monkeypatch, tmp_path, outcome
):
    _conf(monkeypatch, {"BACKUP_STATUS_DIR": str(tmp_path)})
    (tmp_path / "nightly.json").write_text('{"at":1,"ok":false}')

    async def run(*args, **kwargs):
        if isinstance(outcome, Exception):
            raise outcome
        return SimpleNamespace(returncode=outcome)

    monkeypatch.setattr(maintenance.asyncio, "to_thread", run)
    await maintenance.run_nightly_backup(SimpleNamespace(username="admin"))
    await maintenance._backup_task
    assert maintenance._backups()["nightly"] == {"at": 1, "ok": False}
    assert maintenance._backups()["run_error"]
    assert maintenance._backups()["running"] is False


@pytest.mark.asyncio
async def test_manual_backup_refuses_development_host(manual_backup, monkeypatch):
    monkeypatch.setattr(maintenance, "IS_DEVELOPMENT", True)
    with pytest.raises(maintenance.HTTPException) as error:
        await maintenance.run_nightly_backup(SimpleNamespace(username="admin"))
    assert error.value.status_code == 503
    assert maintenance._backup_task is None


def test_manual_backup_requires_admin_and_csrf():
    route = next(
        r
        for r in maintenance.maintenance_router.routes
        if r.path.endswith("/backup/run")
    )
    dependencies = {dep.call for dep in route.dependant.dependencies}
    assert maintenance.require_admin in dependencies
    assert maintenance.verify_csrf_token_state_changing in dependencies


def _conf(monkeypatch, values):
    monkeypatch.setattr(
        maintenance,
        "_get_system_value",
        lambda key, default=None, *_a: values.get(key, default),
    )


@pytest.mark.parametrize(
    "script",
    [
        "/opt/gadnet/scripts/deployment/maintenance/gadnet-backup.sh",
        "/opt/gadnet/scripts/maintenance/gadnet-backup.sh",
    ],
)
def test_backup_progress_is_shared_between_api_workers(
    manual_backup, monkeypatch, tmp_path, script
):
    _conf(monkeypatch, {"BACKUP_STATUS_DIR": str(tmp_path)})
    progress = {
        "running": True,
        "pid": 1234,
        "boot_id": "current-boot",
        "phase": "database",
        "completed": 4,
        "total": 8,
    }
    (tmp_path / "nightly-progress.json").write_text(json.dumps(progress))
    real_open = open

    def read(path, *args, **kwargs):
        if path == "/proc/sys/kernel/random/boot_id":
            return io.StringIO("current-boot\n")
        if path == "/proc/1234/cmdline":
            return io.BytesIO(b"/bin/bash\0" + script.encode() + b"\0--all\0")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", read)
    block = maintenance._backups()
    assert block["running"] is True
    assert block["progress"]["phase"] == "database"
    assert block["run_error"] is None


def test_interrupted_backup_does_not_hide_behind_old_success(
    manual_backup, monkeypatch, tmp_path
):
    _conf(monkeypatch, {"BACKUP_STATUS_DIR": str(tmp_path)})
    (tmp_path / "nightly.json").write_text('{"at":1,"ok":true}')
    (tmp_path / "nightly-progress.json").write_text(
        json.dumps(
            {
                "running": True,
                "pid": -1,
                "boot_id": "previous-boot",
                "phase": "database",
            }
        )
    )
    block = maintenance._backups()
    assert block["running"] is False
    assert block["run_error"]
    assert block["progress"] is None
    assert block["nightly"]["ok"] is True
    monkeypatch.setattr(
        maintenance, "_backup_task", SimpleNamespace(done=lambda: False)
    )
    block = maintenance._backups()
    assert block["running"] is True
    assert block["progress"] is None


def test_service_guard_reads_state_and_last_reboots(monkeypatch, tmp_path):
    state = tmp_path / "guard.json"
    state.write_text(
        json.dumps(
            {
                "checked_at": 5,
                "reboot": "blocked_interval",
                "services": {"redis": {"state": "started", "action": "none"}},
            }
        ),
        encoding="utf-8",
    )
    log = tmp_path / "reboots"
    log.write_text(
        "² bad\n100 redis\n1234567890123 bad\n200 gadnet\n", encoding="utf-8"
    )
    _conf(
        monkeypatch,
        {"SERVICE_GUARD_STATE_PATH": str(state), "SERVICE_GUARD_REBOOT_LOG": str(log)},
    )
    block = maintenance._service_guard()
    assert block["available"] is True
    assert block["services"]["redis"]["state"] == "started"
    assert block["reboot_state"] == "blocked_interval"
    assert block["reboot_log_available"] is True
    assert block["reboots"] == [
        {"at": 100, "services": ["redis"]},
        {"at": 200, "services": ["gadnet"]},
    ]


def test_service_guard_missing_state_is_unavailable(monkeypatch, tmp_path):
    _conf(
        monkeypatch,
        {
            "SERVICE_GUARD_STATE_PATH": str(tmp_path / "none.json"),
            "SERVICE_GUARD_REBOOT_LOG": str(tmp_path / "none"),
        },
    )
    block = maintenance._service_guard()
    assert block["available"] is False and block["services"] == {}
    assert block["reboot_state"] is None
    assert block["reboot_log_available"] is False


def test_backups_block(monkeypatch, tmp_path):
    (tmp_path / "nightly.json").write_text(
        '{"at":1,"ok":true,"detail":"x"}', encoding="utf-8"
    )
    _conf(monkeypatch, {"BACKUP_STATUS_DIR": str(tmp_path)})
    block = maintenance._backups()
    assert block["available"] is True
    assert block["nightly"]["ok"] is True
    assert block["restore_test"] is None


@pytest.mark.asyncio
async def test_endpoint_never_fails_as_a_whole(monkeypatch):
    def boom():
        raise RuntimeError("no source")

    async def boom_async():
        raise RuntimeError("no source")

    monkeypatch.setattr(maintenance, "_hardware", boom_async)
    monkeypatch.setattr(maintenance, "_persistence", lambda: {"available": False})

    async def no_db():
        return {"available": False}

    monkeypatch.setattr(maintenance, "_database", no_db)
    result = await maintenance.maintenance_status()
    assert result.hardware == {"available": False}
    assert result.database == {"available": False}
    assert "services" in result.service_guard


def test_route_is_mounted_behind_the_admin_gate():
    from api.admin.api import admin_api_router
    from api.core.route_inventory import route_paths

    paths = route_paths(admin_api_router)
    assert "/admin/api/maintenance/status" in paths


def _proc(tmp_path, pid: int, argv: list[str]) -> None:
    d = tmp_path / "proc" / str(pid)
    d.mkdir(parents=True)
    (d / "cmdline").write_bytes(b"\x00".join(a.encode() for a in argv) + b"\x00")


@pytest.fixture
def fake_watchdog(tmp_path, monkeypatch):
    device = tmp_path / "watchdog"
    device.write_text("", encoding="ascii")
    monkeypatch.setattr(maintenance, "_WATCHDOG_DEVICE", str(device))
    monkeypatch.setattr(
        maintenance, "_PROC_CMDLINE_GLOB", str(tmp_path / "proc" / "*" / "cmdline")
    )
    _conf(monkeypatch, {"WATCHDOG_ENABLED": "true", "WATCHDOG_TIMEOUT_SEC": 15})
    return device


def test_watchdog_absent_device(tmp_path, monkeypatch):
    monkeypatch.setattr(maintenance, "_WATCHDOG_DEVICE", str(tmp_path / "none"))
    _conf(monkeypatch, {"WATCHDOG_ENABLED": "false"})
    assert maintenance._watchdog() == {
        "available": False,
        "enabled": False,
        "armed": False,
    }


def test_watchdog_armed_by_the_busybox_feeder(tmp_path, fake_watchdog):
    _proc(tmp_path, 10, ["/sbin/init"])
    _proc(tmp_path, 42, ["busybox", "watchdog", "-F", "-T", "15", "/dev/watchdog"])
    assert maintenance._watchdog() == {
        "available": True,
        "enabled": True,
        "armed": True,
        "timeout_sec": 15,
    }


def test_watchdog_armed_by_a_standalone_daemon(tmp_path, fake_watchdog):
    _proc(tmp_path, 7, ["/usr/sbin/watchdog", "-F"])
    assert maintenance._watchdog()["armed"] is True


def test_watchdog_present_but_not_fed(tmp_path, fake_watchdog):
    _proc(tmp_path, 10, ["/sbin/init"])
    _proc(tmp_path, 11, ["grep", "x", "watchdog"])
    assert maintenance._watchdog()["armed"] is False


def test_watchdog_skips_an_unreadable_process(tmp_path, fake_watchdog):
    (tmp_path / "proc" / "99" / "cmdline").mkdir(parents=True)
    _proc(tmp_path, 100, ["/sbin/init"])
    assert maintenance._watchdog()["armed"] is False


@pytest.mark.asyncio
async def test_hardware_block_available_with_a_reading(monkeypatch):
    from api.monitoring import hardware_health

    async def throttle():
        return hardware_health.decode_throttled(0x50000)

    monkeypatch.setattr(hardware_health, "read_cpu_temperature", lambda: 61.5)
    monkeypatch.setattr(hardware_health, "read_throttled", throttle)
    monkeypatch.setattr(hardware_health, "temperature_thresholds", lambda: (75, 82))
    block = await maintenance._hardware()
    assert block["available"] is True
    assert block["temperature_c"] == 61.5
    assert block["temperature_warn_c"] == 75
    assert block["throttle"]["since_boot"] == ["under_voltage", "throttled"]


@pytest.mark.asyncio
async def test_hardware_block_unavailable_off_a_pi(monkeypatch):
    from api.monitoring import hardware_health

    async def none():
        return None

    monkeypatch.setattr(hardware_health, "read_cpu_temperature", lambda: None)
    monkeypatch.setattr(hardware_health, "read_throttled", none)
    block = await maintenance._hardware()
    assert block["available"] is False
    assert block["throttle"] is None


class _Redis:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail

    async def info(self, section: str):
        if self.fail:
            raise ConnectionError("down")
        if section == "memory":
            return {
                "used_memory": 50 * 1024 * 1024,
                "maxmemory": 200 * 1024 * 1024,
                "maxmemory_policy": "allkeys-lru",
            }
        return {"evicted_keys": 3}


def _db_with(monkeypatch, client):
    from types import SimpleNamespace

    from api.core import database

    monkeypatch.setattr(
        database,
        "get_db",
        lambda: SimpleNamespace(redis_backend=SimpleNamespace(client=client)),
    )


@pytest.mark.asyncio
async def test_database_block_reports_memory(monkeypatch):
    _db_with(monkeypatch, _Redis())
    _conf(monkeypatch, {"REDIS_MEMORY_ALERT_PERCENT": 85.0})
    block = await maintenance._database()
    assert block["available"] is True
    assert block["percent"] == 25.0
    assert block["evicted_keys"] == 3
    assert block["policy"] == "allkeys-lru"
    assert block["alert_percent"] == 85.0


@pytest.mark.asyncio
async def test_database_block_without_a_client(monkeypatch):
    _db_with(monkeypatch, None)
    assert await maintenance._database() == {"available": False}


@pytest.mark.asyncio
async def test_database_block_when_redis_fails(monkeypatch):
    _db_with(monkeypatch, _Redis(fail=True))
    assert await maintenance._database() == {"available": False}


def _write_cert(path, days: int, *, post_quantum: bool = False) -> int:
    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa
    from cryptography.x509.oid import NameOID

    try:
        key = (
            mldsa.MLDSA65PrivateKey.generate()
            if post_quantum
            else ec.generate_private_key(ec.SECP256R1())
        )
    except UnsupportedAlgorithm:
        if post_quantum:
            pytest.skip("This cryptography build does not support ML-DSA-65")
        raise
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gadnet.lan")])
    now = datetime.now(UTC).replace(microsecond=0)
    not_after = now + timedelta(days=days)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(not_after)
        .sign(key, None if post_quantum else hashes.SHA256())
    )
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return int(not_after.timestamp())


def test_certificates_block(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from api.certificates import household_cert, manager

    server = tmp_path / "server.pem"
    expected = _write_cert(server, 30)
    household = tmp_path / "household.pem"
    household.write_text("not a certificate", encoding="ascii")
    monkeypatch.setattr(
        manager, "certificate_manager", SimpleNamespace(cert_path=str(server))
    )
    monkeypatch.setattr(
        household_cert, "household_cert_paths", lambda: (str(household), "k")
    )
    block = maintenance.listener_certificate_status()
    assert block["available"] is True
    assert block["expires"] == {"server": expected, "household": None}


def test_cert_expiry_of_a_missing_file(tmp_path):
    assert maintenance._cert_expiry(str(tmp_path / "missing.pem")) is None


def test_internal_ca_expiry_reads_the_configured_certificate_files(
    tmp_path, monkeypatch
):
    from api.certificates import internal_ca

    root = tmp_path / "root.pem"
    intermediate = tmp_path / "intermediate.pem"
    root_expiry = _write_cert(root, 90)
    monkeypatch.setattr(
        internal_ca,
        "get_internal_ca_manager",
        lambda: SimpleNamespace(root_ca_cert=root, intermediate_ca_cert=intermediate),
    )
    assert maintenance.internal_ca_expiry() == {
        "root": root_expiry,
        "intermediate": None,
    }

    intermediate_expiry = _write_cert(intermediate, 30)
    assert maintenance.internal_ca_expiry() == {
        "root": root_expiry,
        "intermediate": intermediate_expiry,
    }


def test_pq_certificate_expiry_reads_mldsa_files_on_demand(tmp_path, monkeypatch):
    from api.certificates import internal_ca

    root = tmp_path / "pq-root.pem"
    intermediate = tmp_path / "pq-intermediate.pem"
    server = tmp_path / "pq-server.pem"
    root.write_text("invalid certificate", encoding="ascii")
    intermediate_expiry = _write_cert(intermediate, 60, post_quantum=True)
    server_expiry = _write_cert(server, 20, post_quantum=True)
    with server.open("ab") as bundle:
        bundle.write(intermediate.read_bytes())
    monkeypatch.setattr(
        internal_ca,
        "get_internal_ca_manager",
        lambda: SimpleNamespace(
            pq_root_ca_cert=root,
            pq_intermediate_ca_cert=intermediate,
            pq_server_cert=server,
        ),
    )
    assert maintenance.pq_certificate_expiry() == {
        "root": None,
        "intermediate": intermediate_expiry,
        "server": server_expiry,
    }

    renewed_expiry = _write_cert(server, 30, post_quantum=True)
    assert maintenance.pq_certificate_expiry()["server"] == renewed_expiry


@pytest.mark.parametrize(
    ("files", "matches"),
    [
        ("same_path", True),
        ("reformatted_copy", True),
        ("old_root", False),
        ("missing_download", None),
        ("corrupt_signing_root", None),
    ],
)
def test_setup_portal_download_matches_the_current_signing_root(
    tmp_path, monkeypatch, files, matches
):
    from api.certificates import internal_ca
    from api.network.captive_portal import http_app

    signing = tmp_path / "signing.pem"
    portal = tmp_path / "portal.pem"
    _write_cert(signing, 90)
    if files == "same_path":
        portal = signing
    elif files == "reformatted_copy":
        portal.write_bytes(signing.read_bytes().replace(b"\n", b"\r\n"))
    elif files == "old_root":
        _write_cert(portal, 90)
    elif files == "corrupt_signing_root":
        portal.write_bytes(signing.read_bytes())
        signing.write_bytes(b"invalid PEM")

    monkeypatch.setattr(http_app, "CA_PATH", portal)
    monkeypatch.setattr(
        internal_ca,
        "get_internal_ca_manager",
        lambda: SimpleNamespace(root_ca_cert=signing),
    )
    assert maintenance.captive_portal_root_matches_signing_ca() is matches


def test_persistence_reports_the_last_commit(tmp_path, monkeypatch):
    import os
    import socket

    media = tmp_path / "media" / "mmcblk0p1"
    media.mkdir(parents=True)
    ovl = media / f"{socket.gethostname()}.apkovl.tar.gz"
    ovl.write_bytes(b"x")
    os.utime(ovl, (1_700_000_000, 1_700_000_000))
    monkeypatch.setattr(maintenance, "_MEDIA_ROOT", str(tmp_path / "media"))
    _conf(monkeypatch, {"LBU_PERIODIC_COMMIT_HOURS": 6})
    assert maintenance._persistence() == {
        "available": True,
        "last_commit": 1_700_000_000,
        "periodic_hours": 6,
    }


def test_persistence_without_an_overlay(tmp_path, monkeypatch):
    monkeypatch.setattr(maintenance, "_MEDIA_ROOT", str(tmp_path / "empty"))
    assert maintenance._persistence() == {"available": False}


def test_persistence_when_the_overlay_vanishes(tmp_path, monkeypatch):
    monkeypatch.setattr(
        maintenance.glob, "glob", lambda _pattern: [str(tmp_path / "gone.tar.gz")]
    )
    assert maintenance._persistence() == {"available": False}


@pytest.mark.asyncio
async def test_persistence_reads_metadata_on_root_only_boot_media(monkeypatch):
    from api.infrastructure.system import privileged

    read_mtime = AsyncMock(return_value=1_700_000_000)
    monkeypatch.setattr(maintenance, "_persistence", lambda: {"available": False})
    monkeypatch.setattr(privileged, "priv_boot_archive_mtime_async", read_mtime)
    _conf(monkeypatch, {"LBU_PERIODIC_COMMIT_HOURS": 8})

    assert await maintenance.read_persistence_status() == {
        "available": True,
        "last_commit": 1_700_000_000,
        "periodic_hours": 8,
    }
    read_mtime.assert_awaited_once()


@pytest.mark.asyncio
async def test_endpoint_assembles_every_block(monkeypatch):
    monkeypatch.setattr(maintenance, "_service_guard", lambda: {"available": True})
    monkeypatch.setattr(maintenance, "_watchdog", lambda: {"available": True})
    monkeypatch.setattr(maintenance, "_backups", lambda: {"available": False})
    monkeypatch.setattr(
        maintenance, "listener_certificate_status", lambda: {"available": True}
    )
    monkeypatch.setattr(maintenance, "_persistence", lambda: {"available": True})

    async def hw():
        return {"available": True, "temperature_c": 50.0}

    async def db():
        return {"available": True, "percent": 10.0}

    monkeypatch.setattr(maintenance, "_hardware", hw)
    monkeypatch.setattr(maintenance, "_database", db)
    result = await maintenance.maintenance_status()
    assert result.generated_at > 0
    assert result.hardware["temperature_c"] == 50.0
    assert result.database["percent"] == 10.0
    assert result.backups == {"available": False}


def test_endpoint_refuses_a_caller_without_a_session():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from api.admin.api import admin_api_router

    app = FastAPI()
    app.include_router(admin_api_router)
    response = TestClient(app).get("/admin/api/maintenance/status")
    assert response.status_code in (401, 403)
