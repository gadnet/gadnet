from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from api.auth.services import admin_alerts
from api.infrastructure.notifications import alert_watch


class _Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def __call__(self, alert_id: str, **kwargs: Any) -> int:
        self.calls.append((alert_id, kwargs))
        return 1


class _KV:
    def __init__(self) -> None:
        self.store: dict[str, Any] = {}

    async def get(self, key: str) -> Any:
        return self.store.get(key)

    async def set(self, key: str, value: Any, **_kw: Any) -> bool:
        self.store[key] = value
        return True


@pytest.mark.asyncio
async def test_admin_sign_in_is_announced(monkeypatch):
    sent = _Recorder()
    monkeypatch.setattr(admin_alerts, "notify_admin_alert", sent)
    await admin_alerts.announce_admin_sign_in(
        {"username": "boss", "roles": ["admin"]},
        client_ip="192.0.2.10",
        method="the certificate and PIN",
        new_address=True,
    )
    assert [c[0] for c in sent.calls] == ["admin_login"]
    body = sent.calls[0][1]["body"]
    assert "boss" in body and "192.0.2.10" in body and "not bound" in body


@pytest.mark.asyncio
async def test_member_sign_in_is_not_an_admin_alert(monkeypatch):
    sent = _Recorder()
    monkeypatch.setattr(admin_alerts, "notify_admin_alert", sent)
    member = SimpleNamespace(username="kid", roles=["user"])
    await admin_alerts.announce_admin_sign_in(
        member, client_ip="192.0.2.11", method="a passkey"
    )
    assert sent.calls == []


def _patch_state(monkeypatch, state: SimpleNamespace) -> None:
    from api.core import config
    from api.updates import state as update_state

    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(updates=SimpleNamespace(STAGING_DIR="/nowhere")),
    )
    monkeypatch.setattr(update_state, "load", lambda _dir: state)


def _state(**kw: Any) -> SimpleNamespace:
    base = {
        "phase": "idle",
        "last_apply_at": None,
        "target_version": None,
        "previous_version": None,
        "last_error": None,
        "apk_last_run_at": None,
        "apk_last_result": None,
        "apk_last_error": None,
    }
    base.update(kw)
    return SimpleNamespace(**base)


@pytest.mark.asyncio
async def test_first_watch_only_records_what_is_on_disk(monkeypatch):
    sent = _Recorder()
    monkeypatch.setattr(alert_watch, "notify_admin_alert", sent)
    _patch_state(
        monkeypatch,
        _state(phase="rolled_back", last_apply_at="2026-10-01T00:00:00Z"),
    )
    await alert_watch._watch_update_outcome(_KV())
    assert sent.calls == []


@pytest.mark.asyncio
async def test_one_install_is_one_push_across_committed_and_idle(monkeypatch):
    sent = _Recorder()
    monkeypatch.setattr(alert_watch, "notify_admin_alert", sent)
    db = _KV()
    _patch_state(monkeypatch, _state(phase="idle", last_apply_at="t0"))
    await alert_watch._watch_update_outcome(db)

    for phase in ("committed", "idle", "idle"):
        _patch_state(
            monkeypatch,
            _state(phase=phase, last_apply_at="t1", target_version="0.1.28"),
        )
        await alert_watch._watch_update_outcome(db)

    assert [c[0] for c in sent.calls] == ["update_result"]
    assert "0.1.28" in sent.calls[0][1]["body"]


@pytest.mark.asyncio
async def test_rollback_after_install_attempt_is_announced(monkeypatch):
    sent = _Recorder()
    monkeypatch.setattr(alert_watch, "notify_admin_alert", sent)
    db = _KV()
    _patch_state(monkeypatch, _state(phase="idle", last_apply_at="t0"))
    await alert_watch._watch_update_outcome(db)
    _patch_state(
        monkeypatch,
        _state(
            phase="rolled_back",
            last_apply_at="t1",
            target_version="0.1.28",
            previous_version="0.1.27",
        ),
    )
    await alert_watch._watch_update_outcome(db)
    assert len(sent.calls) == 1
    assert sent.calls[0][1]["title"] == "Update rolled back"
    assert sent.calls[0][1]["severity"] == "high"


@pytest.mark.asyncio
async def test_failed_package_run_is_announced_once(monkeypatch):
    sent = _Recorder()
    monkeypatch.setattr(alert_watch, "notify_admin_alert", sent)
    db = _KV()
    _patch_state(monkeypatch, _state(apk_last_run_at="r0", apk_last_result="ok"))
    await alert_watch._watch_update_outcome(db)
    failed = _state(apk_last_run_at="r1", apk_last_result="upgrade_failed")
    _patch_state(monkeypatch, failed)
    await alert_watch._watch_update_outcome(db)
    await alert_watch._watch_update_outcome(db)
    assert len(sent.calls) == 1


@pytest.mark.asyncio
async def test_failopen_and_recovery_are_one_push_each(monkeypatch, tmp_path):
    from api.core import config

    marker = tmp_path / "dns-front-failopen"
    monkeypatch.setattr(
        config, "_get_system_value", lambda key, default=None, *a, **k: str(marker)
    )
    sent = _Recorder()
    monkeypatch.setattr(alert_watch, "notify_admin_alert", sent)
    db = _KV()

    await alert_watch._watch_dns_failopen(db)
    marker.write_text("")
    await alert_watch._watch_dns_failopen(db)
    await alert_watch._watch_dns_failopen(db)
    marker.unlink()
    await alert_watch._watch_dns_failopen(db)

    assert [c[1]["title"] for c in sent.calls] == [
        "DNS filtering suspended",
        "DNS filtering restored",
    ]


@pytest.mark.asyncio
async def test_fraud_alert_switched_off_still_warns_the_source_device(monkeypatch):
    from api.detection import fraud_analyzer
    from api.infrastructure.notifications import alert_catalog

    monkeypatch.setattr(
        alert_catalog, "_read_switches", lambda: {"ADMIN_ALERT_FRAUD_ALERT": "off"}
    )
    seen: dict[str, Any] = {}

    async def fake_notify_targets(_db, *, predicate, **_kw):
        seen["admin"] = predicate({"user_uuid": "admin-uuid"})
        seen["source"] = predicate({"client_ip": "192.0.2.50"})
        return 1

    async def fake_admins(_db):
        return frozenset({"admin-uuid"})

    from api.core import config

    audit = SimpleNamespace(log_security_event=_Recorder())
    monkeypatch.setattr(fraud_analyzer, "notify_targets", fake_notify_targets)
    monkeypatch.setattr(fraud_analyzer, "active_admin_uuids", fake_admins)
    monkeypatch.setattr(fraud_analyzer, "audit_logger", audit)
    monkeypatch.setattr(config, "get_faq_page_path", lambda: "/faq")

    analyzer = fraud_analyzer.FraudAnalyzer.__new__(fraud_analyzer.FraudAnalyzer)
    rule = SimpleNamespace(
        rule_id="r1",
        name="Bank",
        description="",
        trigger_domain="bank.example",
        help_topic=None,
    )
    await analyzer._send_webpush("192.0.2.50", rule)
    assert seen == {"admin": False, "source": True}


@pytest.mark.asyncio
async def test_first_event_after_a_quiet_start_is_announced(monkeypatch):
    sent = _Recorder()
    monkeypatch.setattr(alert_watch, "notify_admin_alert", sent)
    db = _KV()
    _patch_state(monkeypatch, _state())
    await alert_watch._watch_update_outcome(db)
    assert sent.calls == []
    _patch_state(
        monkeypatch,
        _state(
            phase="rolled_back",
            last_apply_at="t1",
            apk_last_run_at="t1",
            apk_last_result="rollback_failed",
        ),
    )
    await alert_watch._watch_update_outcome(db)
    await alert_watch._watch_update_outcome(db)
    assert [c[1]["title"] for c in sent.calls] == [
        "Update rolled back",
        "System package update problem",
    ]
