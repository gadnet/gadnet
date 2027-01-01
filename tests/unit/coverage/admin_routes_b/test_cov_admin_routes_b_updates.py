from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_admin_routes_b_helpers import admin_user, module, patch_audit
from fastapi import HTTPException

import api.admin.routes.updates as up
from api.updates import installed_assessment, state
from api.updates.models import UpdatePhase


@pytest.fixture
def env(monkeypatch, tmp_path):
    cfg = SimpleNamespace(
        STAGING_DIR=str(tmp_path / "staging"),
        SITE_URL="",
        MANIFEST_URL="https://updates.example/manifest.json",
        CHANNEL="stable",
        ENABLED=True,
        KEYSET_DIR=str(tmp_path / "keys"),
        PUBKEY_PATH=str(tmp_path / "anchor.pem"),
    )
    (tmp_path / "staging").mkdir()
    monkeypatch.setattr(up, "get_config", lambda: SimpleNamespace(updates=cfg))
    audit = patch_audit(monkeypatch, up)
    checker = module("api.updates.checker")
    broadcasts = []

    async def broadcast(phase, **kw):
        broadcasts.append((phase, kw))

    monkeypatch.setattr(checker, "broadcast_state_changed", broadcast)
    applier = up.applier
    calls = {"preflight": "0.2.0", "spawn": "corr-1", "rollback": "0.1.0"}

    def preflight(staging):
        if isinstance(calls["preflight"], Exception):
            raise calls["preflight"]
        return calls["preflight"]

    def spawn(staging, track):
        if isinstance(calls["spawn"], Exception):
            raise calls["spawn"]
        return calls["spawn"]

    def preflight_rollback(staging):
        if isinstance(calls["rollback"], Exception):
            raise calls["rollback"]
        return calls["rollback"]

    monkeypatch.setattr(applier, "preflight", preflight)
    monkeypatch.setattr(applier, "spawn", spawn)
    monkeypatch.setattr(applier, "preflight_rollback", preflight_rollback)
    return SimpleNamespace(
        cfg=cfg,
        audit=audit,
        broadcasts=broadcasts,
        calls=calls,
        staging=cfg.STAGING_DIR,
        u=admin_user(),
        mp=monkeypatch,
    )


def test_release_page_url(env):
    assert up._release_page_url(None) is None
    assert (
        up._release_page_url("0.1.36")
        == "https://updates.example/releases/stable/0.1.36"
    )
    env.cfg.SITE_URL = "https://site.example/"
    assert (
        up._release_page_url("0.1.36") == "https://site.example/releases/stable/0.1.36"
    )
    env.cfg.SITE_URL = ""
    env.cfg.MANIFEST_URL = "not a url"
    assert up._release_page_url("0.1.36") is None


def test_load_report_variants(env):
    path = up.Path(env.staging) / up.CVE_REPORT_FILENAME
    assert (
        installed_assessment.load_running_report(env.staging, up.BACKEND_VERSION)
        is None
    )
    path.write_text("{broken")
    assert (
        installed_assessment.load_running_report(env.staging, up.BACKEND_VERSION)
        is None
    )
    report = {
        "schema": 1,
        "generated": "2026-10-01T00:00:00Z",
        "version": "0.0.1",
        "vulnerabilities": {},
    }
    path.write_text(json.dumps(report))
    assert (
        installed_assessment.load_running_report(env.staging, up.BACKEND_VERSION)
        is None
    )
    report["version"] = up.BACKEND_VERSION
    path.write_text(json.dumps(report))
    assert (
        installed_assessment.load_running_report(
            env.staging, up.BACKEND_VERSION
        ).version
        == up.BACKEND_VERSION
    )


def test_report_age_and_max_age(env):
    config_mod = module("api.core.config")
    env.mp.setattr(config_mod, "_get_system_value", lambda k, d=None: "zero")
    assert (
        installed_assessment.report_max_age_days()
        == installed_assessment.REPORT_MAX_AGE_DAYS_DEFAULT
    )
    env.mp.setattr(config_mod, "_get_system_value", lambda k, d=None: "0")
    assert installed_assessment.report_max_age_days() == 1
    assert installed_assessment.report_age_days(None, datetime.now(UTC)) is None
    naive = SimpleNamespace(generated=datetime(2026, 1, 1))
    assert (
        installed_assessment.report_age_days(naive, datetime(2026, 1, 11, tzinfo=UTC))
        == 10
    )


async def test_host_versions_uses_backend_when_platform_versions_are_missing(env):
    collector = module("api.monitoring.system_info")
    env.mp.setattr(
        collector,
        "system_info_collector",
        SimpleNamespace(get_versions=AsyncMock(return_value={})),
    )
    out = await up._host_versions()
    assert (out.alpine, out.kernel, out.backend) == (None, None, up.BACKEND_VERSION)


def test_package_reboot_pending(env):
    def st(**kw):
        return state.UpdateState(**kw)

    assert up._package_reboot_pending(st()) is False
    assert (
        up._package_reboot_pending(
            st(apk_reboot_required=True, apk_last_run_at="garbage")
        )
        is True
    )
    future = (datetime.now(UTC) + timedelta(days=1)).replace(tzinfo=None).isoformat()
    assert (
        up._package_reboot_pending(st(apk_reboot_required=True, apk_last_run_at=future))
        is True
    )
    past = (datetime.now(UTC) - timedelta(days=3650)).isoformat()
    assert (
        up._package_reboot_pending(st(apk_reboot_required=True, apk_last_run_at=past))
        is False
    )
    psutil = pytest.importorskip("psutil")

    def no_boot():
        raise OSError("no /proc")

    env.mp.setattr(psutil, "boot_time", no_boot)
    assert (
        up._package_reboot_pending(st(apk_reboot_required=True, apk_last_run_at=past))
        is True
    )


def test_package_attention():
    assert up._package_needs_attention(None) is False
    assert up._package_needs_attention("ok") is False
    assert up._package_needs_attention("rolled_back") is True
    assert up._package_needs_attention("brand_new_word") is True


async def test_check_for_updates(env):
    checker = module("api.updates.checker")
    result = {"value": "Up to date"}

    async def run(triggered_by):
        if isinstance(result["value"], Exception):
            raise result["value"]
        return result["value"]

    env.mp.setattr(checker, "run_update_check", run)
    out = await up.check_for_updates(current_user=env.u, _csrf=True)
    assert out.message == "Up to date"
    result["value"] = RuntimeError("tls")
    with pytest.raises(HTTPException) as exc:
        await up.check_for_updates(current_user=env.u, _csrf=True)
    assert exc.value.status_code == 500
    env.cfg.ENABLED = False
    with pytest.raises(HTTPException) as exc:
        await up.check_for_updates(current_user=env.u, _csrf=True)
    assert exc.value.status_code == 400


async def test_rollback(env):
    out = await up.rollback_update(current_user=env.u, _csrf=True)
    assert out.correlation_id == "corr-1"
    assert state.load(env.staging).target_version == "0.1.0"
    env.calls["spawn"] = up.applier.ApplyRefused("lock held")
    with pytest.raises(HTTPException) as exc:
        await up.rollback_update(current_user=env.u, _csrf=True)
    assert exc.value.status_code == 500
    assert state.load(env.staging).phase == UpdatePhase.IDLE.value
    env.calls["rollback"] = up.applier.ApplyRefused("no rollback tree")
    with pytest.raises(HTTPException) as exc:
        await up.rollback_update(current_user=env.u, _csrf=True)
    assert exc.value.status_code == 400


async def test_apply(env):
    out = await up.apply_update(current_user=env.u, _csrf=True)
    assert out.correlation_id == "corr-1"
    assert env.broadcasts[-1][0] == UpdatePhase.SCHEDULED.value
    assert env.audit.event_types()[-1] == "update_apply_requested"
    env.calls["spawn"] = up.applier.ApplyRefused("disk full")
    with pytest.raises(HTTPException) as exc:
        await up.apply_update(current_user=env.u, _csrf=True)
    assert exc.value.status_code == 500
    assert state.load(env.staging).phase == UpdatePhase.PENDING_APPROVAL.value
    env.calls["preflight"] = up.applier.ApplyRefused("not verified")
    with pytest.raises(HTTPException) as exc:
        await up.apply_update(current_user=env.u, _csrf=True)
    assert exc.value.status_code == 400


async def test_schedule_and_cancel(env):
    out = await up.schedule_update(
        up.ScheduleRequest(at=None), current_user=env.u, _csrf=True
    )
    assert "maintenance window" in out.message
    assert state.load(env.staging).phase == UpdatePhase.SCHEDULED.value
    out = await up.cancel_scheduled_update(current_user=env.u, _csrf=True)
    assert out.success is True
    with pytest.raises(HTTPException) as exc:
        await up.cancel_scheduled_update(current_user=env.u, _csrf=True)
    assert exc.value.status_code == 400

    at = datetime.now(UTC) + timedelta(hours=2)
    out = await up.schedule_update(
        up.ScheduleRequest(at=at), current_user=env.u, _csrf=True
    )
    assert out.message == "The update is scheduled."
    saved = state.load(env.staging)
    assert (saved.phase, saved.scheduled_target) == (
        UpdatePhase.PENDING_APPROVAL.value,
        "0.2.0",
    )
    for bad in (
        datetime.now() + timedelta(hours=1),
        datetime.now(UTC) - timedelta(hours=1),
        datetime.now(UTC) + timedelta(days=8),
    ):
        with pytest.raises(HTTPException) as exc:
            await up.schedule_update(
                up.ScheduleRequest(at=bad), current_user=env.u, _csrf=True
            )
        assert exc.value.status_code == 400

    state.set_phase(env.staging, UpdatePhase.RESTARTING)
    with pytest.raises(HTTPException) as exc:
        await up.cancel_scheduled_update(current_user=env.u, _csrf=True)
    assert exc.value.status_code == 400
    env.calls["preflight"] = up.applier.ApplyRefused("running")
    with pytest.raises(HTTPException) as exc:
        await up.schedule_update(
            up.ScheduleRequest(at=None), current_user=env.u, _csrf=True
        )
    assert exc.value.status_code == 400


async def test_reject_and_confirm_without_offer(env):
    with pytest.raises(HTTPException) as exc:
        await up.reject_update_key(current_user=env.u, _csrf=True)
    assert exc.value.status_code == 400
    with pytest.raises(HTTPException) as exc:
        await up.confirm_update_key(
            up.ConfirmKeyRequest(fingerprint="ab"), current_user=env.u, _csrf=True
        )
    assert exc.value.status_code == 400


async def test_confirm_refuses_malformed_or_foreign_offer(env):
    fp = b"\x01" * 32
    offer = SimpleNamespace(
        fingerprints=[fp], payload=b"{}", signature=b"", sequence=3, source_url="u"
    )
    keyset = up.keyset
    env.mp.setattr(keyset, "load_pending_offer", lambda d, **kwargs: offer)
    env.mp.setattr(keyset, "parse_fingerprint", lambda s: fp)
    env.mp.setattr(keyset, "parse_keyset", lambda payload: (None, "missing keys"))
    with pytest.raises(HTTPException) as exc:
        await up.confirm_update_key(
            up.ConfirmKeyRequest(fingerprint="x"), current_user=env.u, _csrf=True
        )
    assert "malformed" in str(exc.value.detail)
    env.mp.setattr(
        keyset, "parse_keyset", lambda payload: (SimpleNamespace(sequence=4), None)
    )
    env.mp.setattr(keyset, "entry_by_fingerprint", lambda ks, f: None)
    with pytest.raises(HTTPException) as exc:
        await up.confirm_update_key(
            up.ConfirmKeyRequest(fingerprint="x"), current_user=env.u, _csrf=True
        )
    assert "not in the offered set" in str(exc.value.detail)
