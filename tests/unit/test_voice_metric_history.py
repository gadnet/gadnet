import json
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin.voice import assistant_actions, assistant_session, metric_history_status
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.dispatcher import ExecutionResult
from api.monitoring import metrics_history

_NOW = 1_798_000_000.0


@pytest.mark.parametrize(
    "question, metric, hours",
    [
        ("Jaka była temperatura CPU w ostatniej godzinie?", "cpu_temp", 1),
        ("What was the CPU temperature in the last hour?", "cpu_temp", 1),
        ("Średnie obciążenie procesora z ostatnich 6 godzin", "cpu_percent", 6),
        ("CPU load in the last 24h", "cpu_percent", 24),
        ("RAM usage history", "ram_percent", 1),
        ("Pokaż użycie RAM w ostatniej dobie", "ram_percent", 24),
        ("Trend zapytań DNS na sekundę", "dns_qps", 1),
        ("DNS blocks per minute for the last 6 hours", "dns_blocked_per_min", 6),
        ("Trend aktywnych alertów anomalii", "threats_blocked", 1),
        ("Failed sign-ins history", "failed_auth", 1),
    ],
)
def test_metric_history_selects_series_and_window(question, metric, hours):
    command = quick_plan_request(question, "admin")
    assert (command.operation, command.target, command.traffic_hours) == (
        "get_metric_history",
        metric,
        hours,
    )


def test_bare_temperature_question_uses_the_current_reader():
    command = quick_plan_request("What is the CPU temperature?", "admin")
    assert command.operation == "get_hardware_status"


@pytest.mark.parametrize(
    "language, question",
    [
        (
            "pl",
            "Temperatura CPU z ostatnich 6 godzin; Pokaż statystyki DNS w ostatniej godzinie",
        ),
        ("en", "CPU temperature in the last 6 hours; Show DNS stats for the last hour"),
    ],
)
async def test_compound_reads_dispatch_each_metric_and_duration(
    monkeypatch, language, question
):
    async def read(operation, selected_language, *, target, traffic_hours, **kwargs):
        assert selected_language == language
        return ExecutionResult(
            action=operation,
            success=True,
            message=operation,
            speech_text=operation,
            details={"target": target, "hours": traffic_hours},
        )

    monkeypatch.setattr(assistant_actions, "read_status", read)
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=Inventory())
    )
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())

    reply = await assistant_session.plan(
        None, question, uuid4(), None, SimpleNamespace(username="admin"), language
    )

    assert reply["success"] and not reply.get("requires_confirmation")
    assert [row["data"] for row in reply["details"]["results"]] == [
        {"target": "cpu_temp", "hours": 6},
        {"target": None, "hours": 1},
    ]


def _sample(seconds_ago, value):
    return json.dumps({"t": _NOW - seconds_ago, "v": value})


async def test_history_summarizes_original_samples_before_chart_downsampling(
    monkeypatch,
):
    entries = [_sample(15, 41), _sample(45, 80), _sample(75, 43), _sample(105, 40)]
    source = AsyncMock(return_value=entries)
    monkeypatch.setattr(metrics_history, "db", SimpleNamespace(zrevrangebyscore=source))
    monkeypatch.setattr(metrics_history, "time", SimpleNamespace(time=lambda: _NOW))
    monkeypatch.setattr(metrics_history, "_max_points", lambda: 1)

    chart = await metrics_history.series("cpu_temp", 3600)
    summary = await metrics_history.summarize_series("cpu_temp", 3600)

    assert len(chart) == 1
    assert summary["maximum"] == 80 and summary["minimum"] == 40
    assert (
        summary["average"] == 51 and summary["first"] == 40 and summary["latest"] == 41
    )
    assert summary["sample_count"] == 4 and summary["latest_sample_age_seconds"] == 15
    assert summary["partial"]
    assert not summary["sample_limit_reached"]
    assert source.await_args.args == ("metrics:hist:cpu_temp", _NOW - 3600, _NOW)


async def test_metric_history_clamps_retention_and_discards_invalid_samples(
    monkeypatch,
):
    source = AsyncMock(
        return_value=[_sample(15, 0), _sample(75, float("nan")), _sample(90, 12)]
    )
    monkeypatch.setattr(metrics_history, "db", SimpleNamespace(zrevrangebyscore=source))
    monkeypatch.setattr(metrics_history, "time", SimpleNamespace(time=lambda: _NOW))
    monkeypatch.setattr(metrics_history, "_window_seconds", lambda: 600)
    monkeypatch.setattr(metrics_history, "_MAX_READ_POINTS", 2)

    answer = await metric_history_status.metric_history_snapshot(
        "pl", target="ram_percent", hours=2
    )

    source.assert_awaited_once_with(
        "metrics:hist:ram_percent", _NOW - 600, _NOW, count=3
    )
    assert answer.success and answer.details["latest"] == 0
    assert answer.details["window_seconds"] == 600
    assert answer.details["requested_window_seconds"] == 7200
    assert answer.details["partial"] and answer.details["sample_limit_reached"]
    assert "krótszy okres" in answer.message and "tylko część" in answer.message


@pytest.mark.parametrize("effect", [[], OSError("Redis unavailable")])
async def test_metric_history_reports_unavailable_instead_of_zero(monkeypatch, effect):
    read = AsyncMock()
    if isinstance(effect, Exception):
        read.side_effect = effect
    else:
        read.return_value = effect
    monkeypatch.setattr(metrics_history, "db", SimpleNamespace(zrevrangebyscore=read))

    answer = await metric_history_status.metric_history_snapshot(
        "en", target="cpu_percent"
    )

    assert not answer.success
    assert not answer.details and "No samples" in answer.message
