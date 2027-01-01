from __future__ import annotations

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from _cov_startup_misc_helpers import FakeAudit, FakeDB, install_audit

from api.startup import restart_audit as ra

FMT = "%Y-%m-%d %H:%M:%S"
OLD = "2020-01-01 10:00:00"
OLD_END = "2020-01-01 10:02:05"


def _line(ts: str, corr: str, msg: str) -> str:
    return f"[{ts}] [corr={corr}] {msg}"


@pytest.fixture
def db(monkeypatch):
    fake = FakeDB()
    monkeypatch.setattr(ra, "db", fake)
    return fake


@pytest.fixture
def audit(monkeypatch):
    return install_audit(monkeypatch, FakeAudit())


class _Metric:
    def __init__(self):
        self.calls = []

    def labels(self, **kw):
        self.calls.append(("labels", kw))
        return self

    def observe(self, v):
        self.calls.append(("observe", v))

    def inc(self):
        self.calls.append(("inc", None))


@pytest.fixture
def metrics(monkeypatch):
    from api.monitoring import metrics as m

    sec, tot = _Metric(), _Metric()
    monkeypatch.setattr(m, "transition_seconds", sec)
    monkeypatch.setattr(m, "transitions_total", tot)
    return sec, tot


async def test_emit_restart_started_records_spawn(audit):
    await ra.emit_restart_started(
        "c-1", username="admin", client_ip="10.0.0.2", restart_pid=42
    )
    assert audit.events == [
        {
            "event_type": "gadnet_restart_spawned",
            "severity": "medium",
            "username": "admin",
            "ip_address": "10.0.0.2",
            "details": {"correlation_id": "c-1", "restart_pid": 42},
        }
    ]


async def test_emit_restart_started_without_correlation_is_noop(audit):
    await ra.emit_restart_started(None, username="a", client_ip="x", restart_pid=1)
    assert audit.events == []


async def test_emit_restart_started_swallows_audit_failure(monkeypatch):
    install_audit(monkeypatch, FakeAudit(fail=RuntimeError("boom")))
    await ra.emit_restart_started("c", username="a", client_ip="x", restart_pid=None)


def test_tail_missing_file_is_empty(tmp_path):
    assert ra._tail_log_lines(tmp_path / "nope.log") == []


def test_tail_bounded_read_drops_truncated_first_line(tmp_path):
    p = tmp_path / "r.log"
    p.write_bytes(b"AAAAAAAAAA\nsecond\nthird\n")
    assert ra._tail_log_lines(p, max_bytes=10) == ["third"]
    assert ra._tail_log_lines(p) == ["AAAAAAAAAA", "second", "third"]


def test_tail_open_failure_is_empty(tmp_path, monkeypatch):
    p = tmp_path / "r.log"
    p.write_text("x\n")

    def boom(*a, **k):
        raise OSError("eio")

    monkeypatch.setattr(Path, "open", boom)
    assert ra._tail_log_lines(p) == []


def test_parse_outcomes():
    lines = [
        "garbage",
        _line(OLD, "a", "PHASE 1: stop"),
        _line(OLD, "b", "PHASE 1: other corr"),
        _line(OLD_END, "a", "RESTART COMPLETED SUCCESSFULLY"),
        _line(OLD_END, "a", "RESTART COMPLETED WITH ISSUES"),
        _line(OLD, "x", "ERROR: redis failed"),
    ]
    summaries = ra._summarize_restart_log(lines, set())
    assert summaries == {
        "a": ra._RestartLogSummary(OLD, OLD_END, 1, "completed"),
        "b": ra._RestartLogSummary(OLD, OLD, 1, None),
        "x": ra._RestartLogSummary(OLD, OLD, 0, "failed"),
    }
    assert ra._summarize_restart_log(lines, {"x", "z"}) == {"x": summaries["x"]}
    assert ra._summarize_restart_log([], {"z"}) == {}


def test_duration_and_age():
    assert ra._duration_seconds(OLD, OLD_END) == 125.0
    assert ra._duration_seconds(OLD_END, OLD) == 0.0
    assert ra._duration_seconds(None, OLD) is None
    assert ra._duration_seconds("bad", OLD) is None
    assert ra._seconds_since("bad") is None
    assert ra._seconds_since(OLD) > 1000
    future = (datetime.now(UTC) + timedelta(hours=1)).strftime(FMT)
    assert ra._seconds_since(future) == 0.0


async def test_replay_missing_or_empty_log_emits_nothing(tmp_path, db, audit):
    assert await ra.replay_restart_log_to_audit(str(tmp_path / "none.log")) == 0
    empty = tmp_path / "empty.log"
    empty.write_text("")
    assert await ra.replay_restart_log_to_audit(str(empty)) == 0
    noise = tmp_path / "noise.log"
    noise.write_text("no correlation here\n")
    assert await ra.replay_restart_log_to_audit(str(noise)) == 0
    assert audit.events == [] and db.sets == []


async def test_replay_emits_completed_failed_unresolved_and_dedupes(
    tmp_path, db, audit, metrics
):
    log = tmp_path / "restart.log"
    log.write_text(
        "\n".join(
            [
                _line(OLD, "ok", "PHASE 1: stopping"),
                _line(OLD, "ok", "PHASE 4: starting"),
                _line(OLD_END, "ok", "Restart completed successfully"),
                _line(OLD, "bad", "PHASE 1: stopping"),
                _line(OLD_END, "bad", "ERROR: gadnet did not start"),
                _line(OLD, "lost", "PHASE 1: stopping"),
            ]
        )
        + "\n"
    )
    n = await ra.replay_restart_log_to_audit(str(log))
    assert n == 3
    by_corr = {e["details"]["correlation_id"]: e for e in audit.events}
    assert by_corr["ok"]["event_type"] == "gadnet_restart_completed"
    assert by_corr["ok"]["severity"] == "medium"
    assert by_corr["ok"]["details"]["phase_count"] == 2
    assert by_corr["ok"]["details"]["duration_seconds"] == 125.0
    assert by_corr["bad"]["event_type"] == "gadnet_restart_failed"
    assert by_corr["bad"]["severity"] == "high"
    assert by_corr["lost"]["event_type"] == "gadnet_restart_unresolved"
    assert db.sets == [(ra._PROCESSED_KEY, ["bad", "lost", "ok"], 86400)]
    sec, tot = metrics
    assert ("labels", {"outcome": "success"}) in tot.calls
    assert ("labels", {"outcome": "restart_failed"}) in tot.calls
    assert ("observe", 125.0) in sec.calls

    audit.events.clear()
    assert await ra.replay_restart_log_to_audit(str(log)) == 0
    assert audit.events == []


async def test_replay_skips_in_progress_restart(tmp_path, db, audit):
    now = datetime.now(UTC).strftime(FMT)
    log = tmp_path / "restart.log"
    log.write_text(_line(now, "live", "PHASE 6: lifespan") + "\n")
    assert await ra.replay_restart_log_to_audit(str(log)) == 0
    assert audit.events == [] and db.sets == []


async def test_replay_explicit_ids_and_dict_dedupe(tmp_path, db, audit):
    log = tmp_path / "restart.log"
    log.write_text(
        _line(OLD, "a", "SERVICES_READY") + "\n" + _line(OLD, "b", "SERVICES_READY")
    )
    db.data[ra._PROCESSED_KEY] = {"a": 1}
    n = await ra.replay_restart_log_to_audit(
        str(log), correlation_ids=["a", "b", "absent"]
    )
    assert n == 1
    assert [e["details"]["correlation_id"] for e in audit.events] == ["b"]


async def test_replay_redis_failures_are_tolerated(tmp_path, db, audit):
    db.fail_get = True
    db.fail_set = True
    log = tmp_path / "restart.log"
    log.write_text(_line(OLD, "a", "SERVICES_READY") + "\n")
    assert await ra.replay_restart_log_to_audit(str(log)) == 1
    assert audit.types() == ["gadnet_restart_completed"]


async def test_replay_audit_failure_counts_nothing(tmp_path, db, monkeypatch):
    install_audit(monkeypatch, FakeAudit(fail=RuntimeError("down")))
    log = tmp_path / "restart.log"
    log.write_text(_line(OLD, "a", "SERVICES_READY") + "\n")
    assert await ra.replay_restart_log_to_audit(str(log)) == 0
    assert db.sets == []


async def test_replay_metric_failure_does_not_block_emission(
    tmp_path, db, audit, monkeypatch
):
    from api.monitoring import metrics as m

    class Broken:
        def labels(self, **kw):
            raise RuntimeError("registry")

    monkeypatch.setattr(m, "transition_seconds", Broken())
    log = tmp_path / "restart.log"
    log.write_text(_line(OLD, "a", "SERVICES_READY") + "\n")
    assert await ra.replay_restart_log_to_audit(str(log)) == 1


async def test_replay_audit_module_unavailable_returns_zero(tmp_path, db, monkeypatch):
    monkeypatch.setitem(sys.modules, "api.infrastructure.logging.audit_logger", None)
    log = tmp_path / "restart.log"
    log.write_text(_line(OLD, "a", "SERVICES_READY") + "\n")
    assert await ra.replay_restart_log_to_audit(str(log)) == 0
