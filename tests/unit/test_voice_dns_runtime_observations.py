import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.network.dns_filter import runtime_status, scheduler_tasks
from api.network.dns_filter.ech_observer import ech_observer
from api.network.tls_fingerprint import capture


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Kiedy odświeżą się listy DNS?", "get_dns_refresh_jobs"),
        ("Show DNS filter refresh jobs", "get_dns_refresh_jobs"),
        ("Pokaż obserwacje ECH", "get_dns_ech_observations"),
        ("Show ECH observations", "get_dns_ech_observations"),
        ("Pokaż sygnały C2 w DNS", "get_dns_c2_suspects"),
        ("Show DNS C2 suspects", "get_dns_c2_suspects"),
    ],
)
def test_monitoring_intents(prompt, operation):
    assert quick_plan_request(prompt, "admin").operation == operation


@pytest.mark.asyncio
async def test_runtime_jobs_distinguish_category_and_list_jobs(monkeypatch):
    now = datetime.now(UTC)
    jobs = [
        SimpleNamespace(
            id=f"{prefix}{i}",
            name=f"Test {i}",
            next_run_time=now + timedelta(minutes=i),
            trigger="interval",
        )
        for i, prefix in enumerate(
            [scheduler_tasks.JOB_ID_PREFIX, scheduler_tasks.CATEGORY_JOB_ID_PREFIX] * 4
        )
    ]
    job_provider = SimpleNamespace(state=1, get_jobs=lambda: jobs)
    monkeypatch.setattr(scheduler_tasks, "get_scheduler", lambda: job_provider)
    monkeypatch.setattr(scheduler_tasks, "APSCHEDULER_AVAILABLE", True)
    monkeypatch.setattr(runtime_status, "is_separate_enforcer_mode", lambda: False)
    result = await read_status("get_dns_refresh_jobs", "en")
    assert result.success and result.details["total"] == 8
    assert result.details["category_jobs"] == 4 and result.details["list_jobs"] == 4
    assert len(result.details["preview"]) == 5
    assert result.details["preview"][0]["next_run"] == now.isoformat()
    assert len(await scheduler_tasks.get_scheduled_jobs()) == 4
    job_provider.state = 2
    inactive = await read_status("get_dns_refresh_jobs", "en")
    assert not inactive.success and "unavailable" in inactive.message


@pytest.mark.asyncio
async def test_remote_monitor_data_requires_a_current_matching_enforcer_run(
    monkeypatch,
):
    monkeypatch.setattr(runtime_status, "is_separate_enforcer_mode", lambda: True)
    heartbeat = {"run_id": "current"}
    snapshot = {
        "version": 1,
        "run_id": "current",
        "observed_at": time.time(),
        "c2": {
            "monitor_running": True,
            "enabled": True,
            "retained": 0,
            "emitted": 0,
            "interval_patterns": 0,
            "subdomain_patterns": 0,
        },
    }
    read = AsyncMock(
        side_effect=[
            [heartbeat, snapshot],
            [heartbeat, {**snapshot, "run_id": "old"}],
            [heartbeat, {**snapshot, "observed_at": time.time() - 180}],
            [heartbeat, None],
        ]
    )
    monkeypatch.setattr(runtime_status.db, "mget_primary", read)
    ready = await read_status("get_dns_c2_suspects", "en")
    assert ready.success and ready.details["retained"] == 0
    assert ready.details["observed_at_unix"] == snapshot["observed_at"]
    for _ in range(3):
        unavailable = await read_status("get_dns_c2_suspects", "en")
        assert not unavailable.success and not unavailable.details


@pytest.mark.asyncio
async def test_summary_is_ephemeral_and_omits_raw_suspect_records(monkeypatch):
    from api.network.dns_filter.c2_beacon_detector import c2_beacon_detector

    monkeypatch.setattr(
        c2_beacon_detector,
        "list_recent",
        lambda limit: [
            {
                "kind": "count",
                "registered_domain": "private.example",
                "source_ip": "192.0.2.1",
            }
        ],
    )
    monkeypatch.setattr(runtime_status, "_refresh_jobs", AsyncMock(return_value=None))
    write = AsyncMock()
    monkeypatch.setattr(runtime_status.db, "set", write)
    await runtime_status.publish_dns_runtime_summary({"run_id": "current"}, 90)
    _, payload = write.await_args.args
    assert write.await_args.kwargs == {"expire": 90, "durable": False}
    assert payload["c2"]["subdomain_patterns"] == 1
    assert "private.example" not in str(payload) and "192.0.2.1" not in str(payload)


@pytest.mark.asyncio
async def test_ech_distinguishes_capture_inactivity_from_retained_observations(
    monkeypatch,
):
    monkeypatch.setattr(
        capture, "tls_capture_backend", SimpleNamespace(supervisor_running=False)
    )
    monkeypatch.setattr(
        ech_observer, "get_stats", lambda: {"observations_total": 3, "tracked_pairs": 2}
    )
    monkeypatch.setattr(
        ech_observer,
        "list_recent",
        lambda limit: [
            {
                "source_ip": "192.0.2.1",
                "destination_ip": "192.0.2.2",
                "last_seen_unix": 50.0,
            }
        ],
    )
    result = await read_status("get_dns_ech_observations", "en")
    assert result.success and not result.details["capture_running"]
    assert (
        result.details["observations_total"] == 3
        and result.details["last_retained_unix"] == 50
    )
    assert "No active" in result.message and "192.0.2" not in result.model_dump_json()
