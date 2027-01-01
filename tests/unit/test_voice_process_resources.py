from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import psutil
import pytest

from api.admin.voice import assistant_session, process_resources
from api.admin.voice.intent import quick_read_request
from api.admin.voice.status_reads import read_status


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Ile RAM używa gadnet-worker?", "gadnet-worker"),
        ("Ile pamięci RAM zajmuje API GADNET?", "gadnet"),
        ("How much memory does the gateway use?", None),
        ("Show RAM for gadnet-browser-gateway", "gadnet-browser-gateway"),
        ("How much RAM does gadnet-enforcer use?", "gadnet-enforcer"),
        ("Pokaż użycie RAM procesów GADNET", None),
        ("Show memory usage for GADNET processes", None),
    ],
)
def test_process_memory_intent(prompt, target):
    command = quick_read_request(prompt, "admin")
    if "the gateway" in prompt:
        assert command is None or command.operation != "get_gadnet_process_memory"
        return
    assert (command.operation, command.target) == ("get_gadnet_process_memory", target)


@pytest.fixture
def worker(monkeypatch, tmp_path):
    monkeypatch.setenv("GADNET_RUN_DIR", str(tmp_path))
    monkeypatch.delenv("GADNET_WORKER_PID_FILE", raising=False)
    monkeypatch.setattr(process_resources.os, "geteuid", lambda: 107)
    pid_file = tmp_path / "gadnet-worker.pid"
    pid_file.write_text("321\n", encoding="ascii")

    daemon = Mock(pid=409)
    daemon.cmdline.return_value = ["/opt/gadnet/venv/bin/python3", "-m", "api.worker"]
    daemon.uids.return_value = SimpleNamespace(effective=107)
    daemon.ppid.return_value = 321
    daemon.memory_info.return_value = SimpleNamespace(rss=12 * 1024**2)
    daemon.is_running.return_value = True
    supervisor = Mock(pid=321)
    supervisor.cmdline.return_value = ["/sbin/supervise-daemon", "gadnet-worker"]
    supervisor.uids.return_value = SimpleNamespace(effective=0)
    supervisor.children.return_value = [daemon]
    supervisor.is_running.return_value = True
    monkeypatch.setattr(psutil, "Process", Mock(return_value=supervisor))
    return pid_file, supervisor, daemon


def test_rss_uses_the_python_child_instead_of_the_supervisor(worker):
    pid_file, supervisor, _ = worker
    assert process_resources._service_rss("gadnet-worker") == 12 * 1024**2
    supervisor.memory_info.assert_not_called()
    pid_file.unlink()
    assert process_resources._service_rss("gadnet-worker") is None


@pytest.mark.parametrize(
    "reason",
    ["wrong_service", "wrong_uid", "pid_reused", "reparented", "replaced_pid_file"],
)
def test_rss_rejects_an_unverified_process(worker, reason):
    pid_file, supervisor, daemon = worker
    if reason == "wrong_service":
        supervisor.cmdline.return_value = ["/sbin/supervise-daemon", "gadnet-enforcer"]
    elif reason == "wrong_uid":
        daemon.uids.return_value = SimpleNamespace(effective=0)
    elif reason == "pid_reused":
        daemon.is_running.return_value = False
    elif reason == "reparented":
        daemon.ppid.return_value = 5
    else:

        def reassign_pid():
            pid_file.write_text("322\n", encoding="ascii")
            return SimpleNamespace(rss=12 * 1024**2)

        daemon.memory_info.side_effect = reassign_pid
    assert process_resources._service_rss("gadnet-worker") is None


@pytest.mark.asyncio
async def test_named_read_executes_without_the_model_or_inventory(worker, monkeypatch):
    monkeypatch.setattr(
        assistant_session,
        "load_inventory",
        AsyncMock(side_effect=AssertionError("unexpected inventory read")),
    )
    result = await assistant_session.plan(
        None,
        "Ile RAM używa gadnet-worker?",
        uuid4(),
        None,
        SimpleNamespace(username="admin"),
        "pl",
    )
    assert result["success"] and not result.get("requires_confirmation")
    assert result["details"]["results"][0]["data"]["processes"] == [
        {"service": "gadnet-worker", "rss_bytes": 12 * 1024**2}
    ]


@pytest.mark.asyncio
async def test_group_read_reports_each_service_and_marks_missing_data(worker):
    result = await read_status("get_gadnet_process_memory", "en")
    assert result.success
    assert result.details["basis"] == "linux_process_rss"
    assert result.details["processes"] == [
        {"service": "gadnet", "rss_bytes": None},
        {"service": "gadnet-worker", "rss_bytes": 12 * 1024**2},
        {"service": "gadnet-enforcer", "rss_bytes": None},
        {"service": "gadnet-browser-gateway", "rss_bytes": None},
    ]
    assert "Shared pages" in result.message
    assert "409" not in repr(result)


@pytest.mark.parametrize(
    "question",
    [
        "Czy router jest przeciążony?",
        "Pokaż aktualne obciążenie routera",
        "Czy routerowi zabrakło RAM?",
        "Is the router overloaded?",
        "Did the router run out of memory?",
        "Show OOM kills since boot",
    ],
)
def test_router_load_is_a_direct_read(question):
    command = quick_read_request(question, "admin")
    assert command.operation == "get_router_load_status"


def test_kernel_reader_uses_combined_cpu_and_counts_allocation_stall_zones(
    tmp_path, monkeypatch
):
    stat, vmstat = tmp_path / "stat", tmp_path / "vmstat"
    stat.write_text(
        "cpu 10 2 3 4 5 6 7 8 9 10\ncpu0 10 2 3 4\nprocs_running 2\nprocs_blocked 0\n"
    )
    vmstat.write_text("allocstall_dma 2\nallocstall_normal 3\noom_kill 0\n")
    monkeypatch.setattr(process_resources, "_PROC_STAT", stat)
    monkeypatch.setattr(process_resources, "_PROC_VMSTAT", vmstat)
    sample = process_resources._read_kernel_counters()
    assert sample.cpu_ticks == (10, 2, 3, 4, 5, 6, 7, 8)
    assert (
        sample.running,
        sample.blocked_io,
        sample.oom_kills,
        sample.allocation_stalls,
    ) == (2, 0, 0, 5)

    vmstat.write_text("allocstall 20\nallocstall_normal 3\noom_kill 0\noom_kill 9\n")
    sample = process_resources._read_kernel_counters()
    assert sample.allocation_stalls == 20
    assert sample.oom_kills is None


@pytest.mark.parametrize("language", ["pl", "en"])
@pytest.mark.asyncio
async def test_router_load_reports_only_measured_counters(monkeypatch, language):
    before = process_resources._KernelCounters((100, 0, 10, 50, 0, 0, 0, 0), 2, 1, 0, 3)
    after = process_resources._KernelCounters((105, 0, 13, 57, 4, 1, 0, 0), 8, 2, 0, 4)
    monkeypatch.setattr(
        process_resources, "_read_kernel_counters", Mock(side_effect=[before, after])
    )
    monkeypatch.setattr(process_resources, "_KERNEL_SAMPLE_SECONDS", 0)
    result = await read_status("get_router_load_status", language)
    assert result.success
    assert result.details["cpu_busy_percent"] == 45.0
    assert result.details["oom_kills_since_boot"] == 0
    assert result.details["allocation_stalls_in_sample"] == 1
    assert result.details["runnable_tasks"] == 8
    assert result.details["tasks_waiting_for_io"] == 2


@pytest.mark.asyncio
async def test_regressed_counters_and_missing_data_do_not_turn_into_zero(monkeypatch):
    before = process_resources._KernelCounters(
        (100, 0, 10, 51, 2, 0, 0, 0), None, None, None, 4
    )
    after = process_resources._KernelCounters(
        (101, 0, 11, 58, 1, 0, 0, 0), None, None, None, 3
    )
    monkeypatch.setattr(
        process_resources, "_read_kernel_counters", Mock(side_effect=[before, after])
    )
    monkeypatch.setattr(process_resources, "_KERNEL_SAMPLE_SECONDS", 0)
    result = await read_status("get_router_load_status", "en")
    assert not result.success
    assert result.details["cpu_busy_percent"] is None
    assert result.details["oom_kills_since_boot"] is None
    assert result.details["allocation_stalls_in_sample"] is None
