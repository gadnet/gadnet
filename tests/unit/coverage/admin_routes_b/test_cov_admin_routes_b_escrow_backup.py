from __future__ import annotations

import hashlib
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_admin_routes_b_helpers import admin_user, patch_audit
from fastapi import HTTPException
from fastapi.responses import Response
from pydantic import ValidationError

import api.admin.routes.backup_config as bc
import api.admin.routes.escrow as es
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus


class FakeProc:
    def __init__(self, rc, payload=b""):
        self.returncode = rc
        self.payload = payload
        self.stdin_seen = None

    async def communicate(self, input=None):
        self.stdin_seen = input
        return self.payload, b"gpg: ok"


@pytest.fixture
def esc(monkeypatch, tmp_path):
    flag = tmp_path / "lib" / "escrow-completed"
    monkeypatch.setattr(es, "_ESCROW_FLAG", flag)
    receipt_db = SimpleNamespace(
        get=AsyncMock(return_value=None), set=AsyncMock(return_value=True)
    )
    monkeypatch.setattr(es, "db", receipt_db)
    audit = patch_audit(monkeypatch, es)
    statuses: list = []

    async def check(identifier, max_requests, window_seconds):
        return statuses.pop(0) if statuses else (RateLimitStatus.ALLOWED, {})

    monkeypatch.setattr(es.redis_rate_limiter, "check_rate_limit", check)
    procs: list = []
    argv_seen: list = []

    async def exec_(*argv, **kwargs):
        argv_seen.append(argv)
        return procs.pop(0)

    monkeypatch.setattr(es.asyncio, "create_subprocess_exec", exec_)
    return SimpleNamespace(
        flag=flag,
        audit=audit,
        statuses=statuses,
        procs=procs,
        argv=argv_seen,
        u=admin_user(),
        mp=monkeypatch,
        receipt_db=receipt_db,
    )


async def test_escrow_status(esc):
    out = await es.escrow_status(current_user=esc.u)
    assert (out["escrowed"], out["completed_at"]) == (False, None)
    assert out["finding"] == "BACKUP-CRIT-02"
    esc.flag.parent.mkdir(parents=True)
    esc.flag.write_text("2026-10-01T00:00:00+00:00\n")
    out = await es.escrow_status(current_user=esc.u)
    assert out["completed_at"] == "2026-10-01T00:00:00+00:00"
    assert out["finding"] == "RESOLVED"
    esc.flag.write_text("   ")
    assert es._read_escrow_flag() is None


def test_passphrase_minimum():
    with pytest.raises(ValidationError):
        es._GenerateRequest(passphrase="short")


async def test_generate_refused_in_development(esc):
    esc.mp.setattr(es, "IS_WINDOWS", True)
    with pytest.raises(HTTPException) as exc:
        await es.escrow_generate(
            body=es._GenerateRequest(passphrase="x" * 12),
            current_user=esc.u,
            _csrf=None,
        )
    assert exc.value.status_code == 400


async def test_generate_on_device(esc):
    esc.mp.setattr(es, "IS_WINDOWS", False)
    esc.mp.setattr(es, "IS_DEVELOPMENT", False)
    proc = FakeProc(0, payload=b"gpg-bundle")
    esc.procs.append(proc)
    resp = await es.escrow_generate(
        body=es._GenerateRequest(passphrase="correct horse battery"),
        current_user=esc.u,
        _csrf=None,
    )
    assert isinstance(resp, Response)
    assert resp.media_type == "application/pgp-encrypted"
    assert resp.headers["cache-control"] == "no-store, max-age=0"
    assert proc.stdin_seen == b"correct horse battery\n"
    assert esc.argv[0] == ("doas", es._ESCROW_SCRIPT, "--output", "-")
    ev = esc.audit.events("log_security_event")[0]
    assert ev["details"]["bundle_size_bytes"] == len(b"gpg-bundle")
    assert "correct horse" not in str(ev)
    assert resp.body == b"gpg-bundle"
    esc.receipt_db.set.assert_awaited_once_with(
        es._BUNDLE_CONFIRM_PREFIX + hashlib.sha256(resp.body).hexdigest(),
        esc.u.username,
        expire=es._BUNDLE_CONFIRM_TTL,
    )

    esc.procs.append(FakeProc(2))
    with pytest.raises(HTTPException) as exc:
        await es.escrow_generate(
            body=es._GenerateRequest(passphrase="y" * 12),
            current_user=esc.u,
            _csrf=None,
        )
    assert exc.value.status_code == 500
    assert esc.audit.events("log_security_event")[-1]["severity"] == "high"

    esc.statuses.append((RateLimitStatus.LIMITED, {"reset_at": time.time() + 60}))
    with pytest.raises(HTTPException) as exc:
        await es.escrow_generate(
            body=es._GenerateRequest(passphrase="y" * 12),
            current_user=esc.u,
            _csrf=None,
        )
    assert exc.value.status_code == 429


async def test_confirm_paths(esc):
    with pytest.raises(HTTPException) as exc:
        await es.escrow_confirm(
            body=es._ConfirmRequest(confirmed=False), current_user=esc.u, _csrf=None
        )
    assert exc.value.status_code == 400

    esc.mp.setattr(es, "IS_WINDOWS", True)
    with pytest.raises(HTTPException) as exc:
        await es.escrow_confirm(
            body=es._ConfirmRequest(confirmed=True), current_user=esc.u, _csrf=None
        )
    assert exc.value.status_code == 400
    digest = hashlib.sha256(b"gpg-bundle").hexdigest()
    request = es._ConfirmRequest(confirmed=True, bundle_sha256=digest)
    for owner in (None, "another-admin"):
        esc.receipt_db.get.return_value = owner
        with pytest.raises(HTTPException) as exc:
            await es.escrow_confirm(body=request, current_user=esc.u, _csrf=None)
        assert exc.value.status_code == 400
        assert not esc.flag.exists()
    esc.receipt_db.get.return_value = esc.u.username
    out = await es.escrow_confirm(body=request, current_user=esc.u, _csrf=None)
    assert out["escrowed"] is True and out["completed_at"]
    assert esc.audit.event_types() == ["backup_keys_escrowed"]

    esc.mp.setattr(es, "IS_WINDOWS", False)
    esc.mp.setattr(es, "IS_DEVELOPMENT", False)
    esc.procs.append(FakeProc(0))
    out = await es.escrow_confirm(body=request, current_user=esc.u, _csrf=None)
    assert esc.argv[-1] == ("doas", es._ESCROW_SCRIPT, "--confirm")
    esc.procs.append(FakeProc(1))
    with pytest.raises(HTTPException) as exc:
        await es.escrow_confirm(body=request, current_user=esc.u, _csrf=None)
    assert exc.value.status_code == 500


@pytest.fixture
def backup(monkeypatch, tmp_path):
    env_file = tmp_path / "config.env"
    monkeypatch.setattr(bc, "_CONFIG_ENV_PATH", env_file)
    audit = patch_audit(monkeypatch, bc)
    return SimpleNamespace(env_file=env_file, audit=audit, u=admin_user())


def test_destination_validation():
    assert (
        bc.BackupConfigureRequest(
            tier="ssh", destination="backup@nas.lan:/srv/gadnet"
        ).tier
        == "ssh"
    )
    assert (
        bc.BackupConfigureRequest(tier="s3", destination="b2:bucket/gadnet").tier
        == "s3"
    )
    for tier, dest in (("ssh", "nas.lan /srv"), ("s3", "no-colon")):
        with pytest.raises(ValidationError):
            bc.BackupConfigureRequest(tier=tier, destination=dest)


async def test_configure_and_status(backup):
    out = await bc.backup_destination_status()
    assert out == {
        "ssh_configured": False,
        "s3_configured": False,
        "any_configured": False,
    }
    req = bc.BackupConfigureRequest(
        tier="ssh", destination="backup@nas.lan:/srv/gadnet"
    )
    out = await bc.configure_backup_destination(req, current_user=backup.u, _csrf=None)
    assert out["changed"] == "false"

    backup.env_file.write_text('REDIS_PASSWORD="x"\nAUDIT_BACKUP_S3_REMOTE=""\n')
    out = await bc.configure_backup_destination(req, current_user=backup.u, _csrf=None)
    assert out["changed"] == "true"
    assert (
        'AUDIT_BACKUP_DESTINATION="backup@nas.lan:/srv/gadnet"'
        in backup.env_file.read_text()
    )
    out = await bc.configure_backup_destination(req, current_user=backup.u, _csrf=None)
    assert out["changed"] == "false"
    s3 = bc.BackupConfigureRequest(tier="s3", destination="b2:bucket/gadnet")
    out = await bc.configure_backup_destination(s3, current_user=backup.u, _csrf=None)
    assert out["env_var"] == "AUDIT_BACKUP_S3_REMOTE"
    assert backup.env_file.read_text().count("AUDIT_BACKUP_S3_REMOTE=") == 1
    ev = backup.audit.events("log_security_event")[-1]
    assert ev["details"]["destination_tail"] == "bucket/gadnet"[-12:]

    status = await bc.backup_destination_status()
    assert status == {
        "ssh_configured": True,
        "s3_configured": True,
        "any_configured": True,
    }


@pytest.mark.parametrize(
    "question",
    [
        "Czy mam skonfigurowaną kopię poza routerem?",
        "Is SSH backup configured?",
        "Are offsite backup destinations configured?",
    ],
)
def test_backup_config_questions_choose_read_only_status(question):
    from api.admin.voice.assistant_session import is_critical_request
    from api.admin.voice.command_intent import quick_plan_request

    assert quick_plan_request(question, "admin").operation == "get_backup_destinations"
    assert not is_critical_request(question)


async def test_backup_config_read_tracks_both_sources_and_never_exposes_values(
    backup, tmp_path, monkeypatch
):
    from api.admin.voice.status_reads import read_status

    jobs = tmp_path / "system.conf"
    monkeypatch.setattr(bc, "_SYSTEM_CONF_PATH", jobs)
    backup.env_file.write_text(
        'AUDIT_BACKUP_DESTINATION="backup@panel.example:/private"\n'
        'AUDIT_BACKUP_S3_REMOTE="panel:private-s3"\n'
    )
    jobs.write_text(
        'export AUDIT_BACKUP_DESTINATION=""\n'
        'export AUDIT_BACKUP_S3_REMOTE="actual:private-s3" # comment\n'
    )
    report = await read_status("get_backup_destinations", "pl")
    assert report.success
    assert report.details["destinations"] == {
        "ssh": {
            "scheduled_configured": False,
            "panel_configured": True,
            "destinations_match": None,
        },
        "s3": {
            "scheduled_configured": True,
            "panel_configured": True,
            "destinations_match": False,
        },
    }
    assert "różni się" in report.message and "private" not in report.model_dump_json()

    jobs.write_text(
        'AUDIT_BACKUP_DESTINATION="backup@panel.example:/private"\n'
        'AUDIT_BACKUP_S3_REMOTE="$ANOTHER_VARIABLE"\n'
    )
    updated = await read_status("get_backup_destinations", "en")
    assert updated.details["destinations"]["ssh"]["destinations_match"] is True
    assert updated.details["destinations"]["s3"]["scheduled_configured"] is None
    assert "status unavailable" in updated.message


async def test_unreadable_scheduled_configuration_is_not_treated_as_disabled(
    tmp_path, monkeypatch
):
    from api.admin.voice.status_reads import read_status

    monkeypatch.setattr(bc, "_SYSTEM_CONF_PATH", tmp_path / "missing-system.conf")
    monkeypatch.setattr(bc, "_CONFIG_ENV_PATH", tmp_path / "missing-config.env")
    scheduled = await read_status("get_offsite_backup_status", "en")
    assert not scheduled.success
    assert scheduled.details["destinations"]["ssh"] == {"configured": None}
    settings = await read_status("get_backup_destinations", "pl")
    assert settings.details["destinations"]["s3"]["panel_configured"] is False
    assert settings.details["destinations"]["s3"]["scheduled_configured"] is None


async def test_configure_write_failure(backup, monkeypatch):
    backup.env_file.write_text("A=1\n")

    async def broken(env_var, value):
        raise OSError("read-only")

    monkeypatch.setattr(bc, "_write_backup_config_to_env", broken)
    req = bc.BackupConfigureRequest(tier="ssh", destination="nas:/srv")
    with pytest.raises(HTTPException) as exc:
        await bc.configure_backup_destination(req, current_user=backup.u, _csrf=None)
    assert exc.value.status_code == 500
