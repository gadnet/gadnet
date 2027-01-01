import re

from ...core.database import get_db
from ...infrastructure.logging.audit_logger import AUDIT_INDEX_SECURITY
from .dispatcher import ExecutionResult
from .operations_status import _indexed_audit_records, _timestamp
from .status_sources import optional_read

_SAMPLE_LIMIT = 128
_RECENT_HOURS = 24
_JOB_ID = re.compile(r"[A-Za-z0-9_-]{16}")
_SENT = "admin_push_test_notification_sent"
_NO_TARGETS = "admin_push_test_notification_no_targets"


def _count(value: object) -> int | None:
    return (
        value
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0
        else None
    )


async def _web_result(job_id: str, enqueued: int | None) -> dict | None:
    from ..routes.push_protection import _PUSH_JOB_PREFIX, summarize_test_notification

    (value,) = await get_db().mget_primary([_PUSH_JOB_PREFIX + job_id])
    if not isinstance(value, dict) or not isinstance(value.get("results"), list):
        return None
    if _count(value.get("enqueued")) is None:
        if enqueued is None:
            return None
        value = {**value, "enqueued": enqueued}
    status = summarize_test_notification(value, job_id)
    return status.model_dump(
        include={"accepted", "displayed", "failed", "expired", "pending", "enqueued"}
    )


async def _find_test(account_id: str) -> dict | None:
    page = await _indexed_audit_records(
        AUDIT_INDEX_SECURITY, _SAMPLE_LIMIT, window_hours=_RECENT_HOURS
    )
    if page is None:
        return None
    _, records = page
    for key, _, row in records:
        if (
            not isinstance(row, dict)
            or row.get("user_uuid") != account_id
            or row.get("event_type") not in {_SENT, _NO_TARGETS}
            or key != f"security_event:{row.get('event_id')}"
        ):
            continue
        details = row.get("details")
        if not isinstance(details, dict):
            return None
        data: dict = {"recorded_at": _timestamp(row.get("timestamp"))}
        if row["event_type"] == _NO_TARGETS:
            return {**data, "state": "no_targets"}
        data["native_enqueued"] = _count(details.get("native_enqueued"))
        job_id = details.get("job_id")
        if isinstance(job_id, str) and _JOB_ID.fullmatch(job_id):
            web = await optional_read(
                _web_result(job_id, _count(details.get("targets_count")))
            )
            return {
                **data,
                "state": "web_record" if web is not None else "web_record_unavailable",
                "web": web,
            }
        if data["native_enqueued"] and not job_id:
            return {**data, "state": "native_only"}
        return {**data, "state": "web_record_unavailable", "web": None}
    return {"state": "no_test_in_sample"}


async def push_test_delivery_snapshot(language: str, request) -> ExecutionResult:
    en = language == "en"
    user = getattr(request.state, "user_obj", None) if request is not None else None
    account_id = getattr(user, "uuid", None)
    observation = (
        await optional_read(_find_test(account_id), timeout=1.5)
        if isinstance(account_id, str) and account_id
        else None
    )
    data = observation if observation is not None else {"state": "unavailable"}
    if (web := data.get("web")) is not None:
        message = (
            f"Your latest test found in the audit sample. Web Push — displayed {web['displayed']}, accepted by the push service without display confirmation {web['accepted']}, failed {web['failed']}, expired {web['expired']}, pending {web['pending']}."
            if en
            else f"Ostatni Twój test znaleziony w próbce audytu. Web Push — wyświetlono {web['displayed']}, usługa push przyjęła bez potwierdzenia wyświetlenia {web['accepted']}, błąd {web['failed']}, wygasło {web['expired']}, oczekuje {web['pending']}."
        )
    else:
        outcomes = {
            "unavailable": (
                "Odczyt zapisu testu powiadomień jest niedostępny.",
                "The notification test record is unavailable.",
            ),
            "no_test_in_sample": (
                "W próbce audytu z ostatnich 24 godzin brak Twojego testu powiadomień.",
                "Your notification test was not found in the 24-hour audit sample.",
            ),
            "no_targets": (
                "Ostatni Twój test w próbce audytu nie miał odbiorników.",
                "Your latest test in the audit sample had no receivers.",
            ),
            "native_only": (
                "Ostatni Twój test w próbce audytu skierowano do GADNET Browser.",
                "Your latest test in the audit sample went to GADNET Browser.",
            ),
            "web_record_unavailable": (
                "Znaleziono zapis Twojego testu, ale wynik Web Push jest niedostępny.",
                "Your test was found, but its Web Push outcome is unavailable.",
            ),
        }
        message = outcomes[data["state"]][en]
    if count := data.get("native_enqueued"):
        message += (
            f" GADNET Browser queued {count}; display for this test is unverified."
            if en
            else f" Zakolejkowano w GADNET Browser {count}. Wyświetlenie tego testu pozostaje niepotwierdzone."
        )
    return ExecutionResult(
        action="get_push_test_delivery",
        success=observation is not None,
        message=message,
        speech_text=message,
        details={
            **data,
            "window_hours": _RECENT_HOURS,
            "audit_sample_limit": _SAMPLE_LIMIT,
        },
    )
