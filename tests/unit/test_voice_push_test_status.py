from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin.voice import assistant_session, push_test_status
from api.admin.voice.intent import simple_read_request
from api.admin.voice.status_reads import read_status

_ADMIN_ID = "00000000-0000-4000-8000-000000000001"


def _request(username="admin"):
    return SimpleNamespace(
        state=SimpleNamespace(
            user_obj=SimpleNamespace(username=username, uuid=_ADMIN_ID)
        )
    )


def _record(event_id, username, details, *, outcome="sent", account_id=_ADMIN_ID):
    return (
        f"security_event:{event_id}",
        0.0,
        {
            "event_id": event_id,
            "event_type": f"admin_push_test_notification_{outcome}",
            "username": username,
            "user_uuid": account_id,
            "timestamp": "2026-12-03T11:50:00+00:00",
            "details": details,
        },
    )


@pytest.mark.parametrize(
    "prompt",
    ["Czy moje testowe powiadomienie dotarło?", "Did my test notification arrive?"],
)
def test_push_test_question_is_distinct_from_general_delivery(prompt):
    command = simple_read_request(prompt)
    assert command is not None and command.operation == "get_push_test_delivery"


async def test_latest_own_test_counts_receipts_and_hides_subscriptions(monkeypatch):
    own_job = "abcdefghijklmnop"
    audit = AsyncMock(
        return_value=(
            False,
            [
                _record(
                    "other",
                    "admin",
                    {"job_id": "qrstuvwxyz012345", "targets_count": 99},
                    account_id="00000000-0000-4000-8000-000000000002",
                ),
                _record(
                    "own",
                    "previous-admin-name",
                    {"job_id": own_job, "targets_count": 4, "native_enqueued": 2},
                ),
            ],
        )
    )
    query = AsyncMock(
        return_value=[
            {
                "results": [
                    {
                        "sub_key": "private-device-1",
                        "outcome": "displayed",
                        "status": None,
                    },
                    {
                        "sub_key": "private-device-1",
                        "outcome": "accepted",
                        "status": 201,
                    },
                    {
                        "sub_key": "private-device-2",
                        "outcome": "accepted",
                        "status": 201,
                    },
                    {
                        "sub_key": "private-device-3",
                        "outcome": "expired",
                        "status": 410,
                    },
                ]
            }
        ]
    )
    monkeypatch.setattr(push_test_status, "_indexed_audit_records", audit)
    monkeypatch.setattr(
        push_test_status, "get_db", lambda: SimpleNamespace(mget_primary=query)
    )

    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = _request()
    status = await assistant_session.plan(
        None,
        "Did my test notification arrive?",
        uuid4(),
        request,
        request.state.user_obj,
        "en",
    )

    assert status["success"]
    data = status["details"]["results"][0]["data"]
    assert data["state"] == "web_record"
    assert data["web"] == {
        "accepted": 1,
        "displayed": 1,
        "expired": 1,
        "failed": 0,
        "pending": 1,
        "enqueued": 4,
    }
    assert data["native_enqueued"] == 2
    assert "without display confirmation" in status["message"]
    assert "private-device" not in str(status) and own_job not in str(status)
    audit.assert_awaited_once_with("audit_index:security_event", 128, window_hours=24)
    query.assert_awaited_once_with([f"push_job:{own_job}"])


@pytest.mark.parametrize(
    ("row", "job", "state"),
    [
        (None, None, "no_test_in_sample"),
        (
            _record("own", "admin", {"targets_count": 0}, outcome="no_targets"),
            None,
            "no_targets",
        ),
        (
            _record("own", "admin", {"native_enqueued": 3, "targets_count": 3}),
            None,
            "native_only",
        ),
        (
            _record("own", "admin", {"job_id": "abcdefghijklmnop", "targets_count": 1}),
            None,
            "web_record_unavailable",
        ),
    ],
)
async def test_missing_job_and_native_queue_never_imply_display(
    monkeypatch, row, job, state
):
    audit = AsyncMock(return_value=(True, [] if row is None else [row]))
    query = AsyncMock(return_value=[job])
    monkeypatch.setattr(push_test_status, "_indexed_audit_records", audit)
    monkeypatch.setattr(
        push_test_status, "get_db", lambda: SimpleNamespace(mget_primary=query)
    )

    status = await read_status("get_push_test_delivery", "pl", request=_request())

    assert status.details["state"] == state
    assert "wyświetlono" not in status.message.lower()
    if state != "web_record_unavailable":
        query.assert_not_awaited()


async def test_identity_required_before_reading_any_test_history(monkeypatch):
    audit = AsyncMock()
    monkeypatch.setattr(push_test_status, "_indexed_audit_records", audit)
    request = SimpleNamespace(state=SimpleNamespace(user={"sub": "untrusted"}))

    status = await read_status("get_push_test_delivery", "en", request=request)

    assert not status.success and status.details["state"] == "unavailable"
    audit.assert_not_awaited()
