from __future__ import annotations

import json
import time
from typing import Any

import pytest

from api.infrastructure.notifications import alert_watch
from api.infrastructure.notifications.alert_catalog import ALERTS_BY_ID
from api.monitoring import hardware_health, redis_memory

def test_decode_splits_now_and_since_boot():
    state = hardware_health.decode_throttled(0x50005)
    assert state.now == ["under_voltage", "throttled"]
    assert state.since_boot == ["under_voltage", "throttled"]


def test_decode_history_only():
    state = hardware_health.decode_throttled(0x80000)
    assert state.now == []
    assert state.since_boot == ["soft_temp_limit"]


@pytest.mark.parametrize(
    ("text", "word"),
    [("throttled=0x50005\n", 0x50005), ("50005", 0x50005), ("0x0", 0)],
)
def test_parse_word_accepts_vcgencmd_and_sysfs(text, word):
    assert hardware_health._parse_word(text) == word


def test_no_source_off_a_pi_means_no_alert():
    assert hardware_health.hardware_alerts(None, None) == []


def test_temperature_levels(monkeypatch):
    monkeypatch.setattr(hardware_health, "temperature_thresholds", lambda: (75, 82))
    assert hardware_health.hardware_alerts(60.0, None) == []
    warn = hardware_health.hardware_alerts(78.0, None)
    assert [(a["type"], a["severity"]) for a in warn] == [
        ("high_temperature", "warning")
    ]
    crit = hardware_health.hardware_alerts(83.0, None)
    assert crit[0]["severity"] == "critical"


def test_under_voltage_is_critical_and_separate_from_throttling(monkeypatch):
    monkeypatch.setattr(hardware_health, "temperature_thresholds", lambda: (75, 82))
    alerts = hardware_health.hardware_alerts(
        50.0, hardware_health.decode_throttled(0x5)
    )
    assert [(a["type"], a["severity"]) for a in alerts] == [
        ("under_voltage", "critical"),
        ("throttled", "warning"),
    ]


def test_new_alerts_are_in_the_catalogue():
    for alert_id in (
        "hardware_health",
        "service_health",
        "backup_health",
        "redis_memory",
    ):
        assert alert_id in ALERTS_BY_ID
        assert ALERTS_BY_ID[alert_id].group == "system"


def test_memory_threshold_and_eviction():
    snap = {"percent": 90.0, "evicted_keys": 12}
    found = redis_memory.memory_findings(snap, previous_evicted=10, threshold=85)
    assert len(found) == 2 and "2 key(s) dropped" in found[1]
    assert (
        redis_memory.memory_findings(
            {"percent": 40.0, "evicted_keys": 12}, previous_evicted=12, threshold=85
        )
        == []
    )


def test_first_tick_never_reads_old_evictions_as_new():
    assert (
        redis_memory.memory_findings(
            {"percent": None, "evicted_keys": 500}, previous_evicted=None, threshold=85
        )
        == []
    )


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


def _conf(monkeypatch, values: dict[str, str]) -> None:
    from api.core import config

    monkeypatch.setattr(
        config,
        "_get_system_value",
        lambda key, default=None, *_a: values.get(key, default),
    )


def _guard_state(path, services: dict[str, dict[str, Any]]) -> None:
    path.write_text(json.dumps({"services": services}), encoding="utf-8")


@pytest.mark.asyncio
async def test_guard_restart_is_announced_once(monkeypatch, tmp_path):
    state = tmp_path / "guard.json"
    _conf(
        monkeypatch,
        {
            "SERVICE_GUARD_STATE_PATH": str(state),
            "SERVICE_GUARD_REBOOT_LOG": str(tmp_path / "none"),
        },
    )
    sent = _Recorder()
    monkeypatch.setattr(alert_watch, "notify_admin_alert", sent)
    db = _KV()

    _guard_state(
        state, {"redis": {"state": "started", "action": "none", "last_restart": 0}}
    )
    await alert_watch._watch_service_guard(db)
    _guard_state(
        state,
        {"redis": {"state": "crashed", "action": "restarted", "last_restart": 100}},
    )
    await alert_watch._watch_service_guard(db)
    await alert_watch._watch_service_guard(db)
    assert [c[1]["title"] for c in sent.calls] == ["Router service redis restarted"]


@pytest.mark.asyncio
async def test_guard_down_then_recovered(monkeypatch, tmp_path):
    state = tmp_path / "guard.json"
    _conf(
        monkeypatch,
        {
            "SERVICE_GUARD_STATE_PATH": str(state),
            "SERVICE_GUARD_REBOOT_LOG": str(tmp_path / "none"),
        },
    )
    sent = _Recorder()
    monkeypatch.setattr(alert_watch, "notify_admin_alert", sent)
    db = _KV()
    _guard_state(state, {"gadnet": {"action": "none", "last_restart": 5}})
    await alert_watch._watch_service_guard(db)
    _guard_state(state, {"gadnet": {"action": "gave_up", "last_restart": 5}})
    await alert_watch._watch_service_guard(db)
    _guard_state(state, {"gadnet": {"action": "none", "last_restart": 5}})
    await alert_watch._watch_service_guard(db)
    assert [c[1]["severity"] for c in sent.calls] == ["high", "medium"]
    assert "down" in sent.calls[0][1]["title"]
    assert "recovered" in sent.calls[1][1]["title"]


@pytest.mark.asyncio
async def test_escalation_reboot_is_announced(monkeypatch, tmp_path):
    log = tmp_path / "reboots"
    _conf(
        monkeypatch,
        {
            "SERVICE_GUARD_STATE_PATH": str(tmp_path / "missing.json"),
            "SERVICE_GUARD_REBOOT_LOG": str(log),
        },
    )
    sent = _Recorder()
    monkeypatch.setattr(alert_watch, "notify_admin_alert", sent)
    db = _KV()
    log.write_text("1000 redis\n", encoding="utf-8")
    await alert_watch._watch_service_guard(db)
    log.write_text("1000 redis\n2000 gadnet\n", encoding="utf-8")
    await alert_watch._watch_service_guard(db)
    assert len(sent.calls) == 1
    assert "gadnet" in sent.calls[0][1]["body"]
    assert sent.calls[0][1]["title"] == "Router restarted itself"


@pytest.mark.asyncio
async def test_escalation_reboot_still_ahead_is_announced_before_it(
    monkeypatch, tmp_path
):
    log = tmp_path / "reboots"
    state = tmp_path / "guard.json"
    _conf(
        monkeypatch,
        {"SERVICE_GUARD_STATE_PATH": str(state), "SERVICE_GUARD_REBOOT_LOG": str(log)},
    )
    sent = _Recorder()
    monkeypatch.setattr(alert_watch, "notify_admin_alert", sent)
    db = _KV()
    log.write_text("1000 redis\n", encoding="utf-8")
    await alert_watch._watch_service_guard(db)
    log.write_text("1000 redis\n2000 gadnet\n", encoding="utf-8")
    state.write_text(
        json.dumps({"reboot": "rebooting", "escalate": "gadnet", "services": {}}),
        encoding="utf-8",
    )
    await alert_watch._watch_service_guard(db)
    await alert_watch._watch_service_guard(db)
    assert [c[1]["title"] for c in sent.calls] == ["Router is restarting now"]
    assert "is restarting the router" in sent.calls[0][1]["body"]


@pytest.mark.asyncio
async def test_backup_failure_and_recovery(monkeypatch, tmp_path):
    _conf(monkeypatch, {"BACKUP_STATUS_DIR": str(tmp_path)})
    sent = _Recorder()
    monkeypatch.setattr(alert_watch, "notify_admin_alert", sent)
    db = _KV()
    result = tmp_path / "restore-test.json"

    result.write_text('{"at":1,"ok":true,"detail":""}', encoding="utf-8")
    await alert_watch._watch_backup_status(db)
    result.write_text(
        '{"at":2,"ok":false,"detail":"rclone copy failed"}', encoding="utf-8"
    )
    await alert_watch._watch_backup_status(db)
    await alert_watch._watch_backup_status(db)
    result.write_text('{"at":3,"ok":true,"detail":""}', encoding="utf-8")
    await alert_watch._watch_backup_status(db)

    assert [c[0] for c in sent.calls] == ["backup_health", "backup_health"]
    assert "rclone copy failed" in sent.calls[0][1]["body"]
    assert sent.calls[1][1]["severity"] == "medium"


@pytest.mark.asyncio
async def test_backup_failing_from_the_first_night_is_announced(monkeypatch, tmp_path):
    _conf(monkeypatch, {"BACKUP_STATUS_DIR": str(tmp_path)})
    sent = _Recorder()
    monkeypatch.setattr(alert_watch, "notify_admin_alert", sent)
    db = _KV()
    for night in range(3):
        (tmp_path / "nightly.json").write_text(
            json.dumps({"at": night, "ok": False, "detail": "disk full"}),
            encoding="utf-8",
        )
        await alert_watch._watch_backup_status(db)
    assert [c[1]["title"] for c in sent.calls] == ["The nightly backup failed"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("job", "hours_since_success", "announced"),
    [
        ("offsite-ssh", None, True),
        ("offsite-ssh", 5, True),
        ("offsite-ssh", 1, False),
        ("offsite-s3", 24, True),
    ],
)
async def test_failed_offsite_copy_is_announced(
    monkeypatch, tmp_path, job, hours_since_success, announced
):
    db, sent = _KV(), _Recorder()
    _conf(monkeypatch, {"BACKUP_STATUS_DIR": str(tmp_path)})
    monkeypatch.setattr(alert_watch, "notify_admin_alert", sent)
    now = time.time()
    if hours_since_success is not None:
        (tmp_path / f"{job}-success.json").write_text(
            json.dumps({"at": now - hours_since_success * 3600, "ok": True})
        )
    (tmp_path / f"{job}.json").write_text(json.dumps({"at": now, "ok": False}))
    for _ in range(3):
        await alert_watch._watch_backup_status(db)
    assert len(sent.calls) == int(announced)
    (tmp_path / f"{job}.json").write_text(json.dumps({"at": now + 60, "ok": True}))
    await alert_watch._watch_backup_status(db)
    assert len(sent.calls) == 2 * int(announced)


@pytest.mark.asyncio
async def test_first_reboot_and_first_down_service_are_announced(monkeypatch, tmp_path):
    log, state = tmp_path / "reboots", tmp_path / "guard.json"
    _conf(
        monkeypatch,
        {"SERVICE_GUARD_STATE_PATH": str(state), "SERVICE_GUARD_REBOOT_LOG": str(log)},
    )
    sent = _Recorder()
    monkeypatch.setattr(alert_watch, "notify_admin_alert", sent)
    db = _KV()
    await alert_watch._watch_service_guard(db)
    assert sent.calls == []
    log.write_text("1000 redis\n", encoding="utf-8")
    _guard_state(state, {"redis": {"action": "gave_up", "last_restart": 5}})
    await alert_watch._watch_service_guard(db)
    await alert_watch._watch_service_guard(db)
    assert [c[1]["title"] for c in sent.calls] == [
        "Router service redis is down",
        "Router restarted itself",
    ]
