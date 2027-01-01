from unittest.mock import AsyncMock

import pytest

from api.admin.voice import loop_guard_history
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.infrastructure.logging.audit_logger import (
    AUDIT_INDEX_LOOP_GUARD,
    AUDIT_INDEX_SECURITY,
    LOOP_GUARD_EVENTS,
)


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Pokaż historię ochrony przed pętlami", None),
        ("Show loop guard history", None),
        ("Pokaż historię pętli na moście br-lan", "br-lan"),
        ("Show recent loop guard events on bridge br-lan", "br-lan"),
    ],
)
def test_loop_guard_history_intent(prompt, target):
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target) == ("get_loop_guard_history", target)


def _row(event_id, seconds, event_type, bridge="br-lan", **details):
    return (
        f"security_event:{event_id}",
        (1_700_000_000 + seconds) * 10**9,
        {
            "event_id": event_id,
            "event_type": event_type,
            "username": "private-user",
            "details": {
                "bridge": bridge,
                "macs": ["00:11:22:33:44:55"],
                "error": "private-error",
                **details,
            },
        },
    )


async def test_history_merges_indexes_and_filters_bridge(monkeypatch):
    release = _row(
        "a", 9, "network_loop_released", port="eth1", reason="hold expired", ok=False
    )
    blocked = _row(
        "b",
        6,
        "network_loop_blocked",
        port="eth1",
        hold_seconds=300,
        ports=["eth1", "eth2", "invalid value"],
    )
    legacy = _row("c", 1, "network_loop_detected", ports=["eth2", "eth2"])
    different = _row("d", 14, "network_loop_blocked", bridge="br-other", port="eth3")
    unrelated = _row("e", 13, "network_device_connected")
    stale = ("security_event:missing", 1_700_000_005 * 10**9, None)

    async def read(index, limit, *, now_ns, window_hours):
        assert window_hours == 168 and now_ns > 1_700_000_000 * 10**9
        if index == AUDIT_INDEX_LOOP_GUARD:
            assert limit == 64
            return True, [different, release, blocked]
        assert index == AUDIT_INDEX_SECURITY and limit == 192
        return False, [unrelated, release, blocked, stale, legacy]

    load = AsyncMock(side_effect=read)
    monkeypatch.setattr(loop_guard_history, "_indexed_audit_records", load)
    result = await read_status("get_loop_guard_history", "en", target="br-lan")
    assert result.success and result.details["scan_limited"]
    assert set(loop_guard_history._LABELS) == LOOP_GUARD_EVENTS
    log = result.details["events"]
    assert [row["event_type"] for row in log] == [
        "network_loop_released",
        "network_loop_blocked",
        "network_loop_detected",
    ]
    assert log[0]["release_succeeded"] is False
    assert log[1]["hold_seconds"] == 300 and log[1]["ports"] == ["eth1", "eth2"]
    assert log[2]["ports"] == ["eth2"]
    assert "Block release failed" in result.message and "partial" in result.message
    for value in ("private-", "00:11:22:33:44:55", "invalid value", "br-other"):
        assert value not in result.model_dump_json()
    assert load.await_count == 2
    assert (
        load.await_args_list[0].kwargs["now_ns"]
        == load.await_args_list[1].kwargs["now_ns"]
    )


async def test_history_distinguishes_empty_partial_and_unavailable(monkeypatch):
    read = AsyncMock(side_effect=[(True, []), (True, []), (True, []), None, None, None])
    monkeypatch.setattr(loop_guard_history, "_indexed_audit_records", read)
    op = "get_loop_guard_history"
    empty = await read_status(op, "pl")
    assert (
        empty.success
        and not empty.details["scan_limited"]
        and not empty.details["events"]
    )
    partial = await read_status(op, "pl")
    assert partial.success and partial.details["scan_limited"]
    unavailable = await read_status(op, "pl")
    assert not unavailable.success and "niedostępna" in unavailable.message
