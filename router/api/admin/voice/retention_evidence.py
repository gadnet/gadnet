import asyncio
import re
from datetime import UTC, datetime
from math import ceil
from typing import TypedDict

from ...core.config import get_config
from ...core.database import get_db
from ...core.database_keys import DatabaseKeys
from ...core.db_utils.constants import TTL_AUTH_ATTEMPT, TTL_SECURITY_EVENT
from ...infrastructure.logging.audit_logger import (
    AUDIT_INDEX_AUTH,
    AUDIT_INDEX_SECURITY,
)
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_SAMPLE_LIMIT = 8
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_LABELS = {
    "security_audit": ("Audyt bezpieczeństwa", "Security audit"),
    "sign_in": ("Próby logowania", "Sign-in attempts"),
    "router_traffic": ("Podsumowania ruchu routera", "Router traffic summaries"),
}


class ExpirySample(TypedDict):
    with_expiry: int
    without_expiry: int
    missing: int
    unknown: int
    above_current_limit: int
    max_remaining_ms: int | None
    current_limit_seconds: int


def _indexed_keys(index: list[bytes | str], prefix: str) -> list[str]:
    decoded = (
        key.decode("utf-8", "replace") if isinstance(key, bytes) else key
        for key in index
    )
    return [
        key
        for key in decoded
        if key.startswith(prefix) and _UUID.fullmatch(key[len(prefix) :])
    ]


def _summarize(
    keys: list[str],
    metadata: dict[str, tuple[str, int]],
    expected_type: str,
    limit: int,
) -> ExpirySample | None:
    sample: ExpirySample = {
        "with_expiry": 0,
        "without_expiry": 0,
        "missing": 0,
        "unknown": 0,
        "above_current_limit": 0,
        "max_remaining_ms": None,
        "current_limit_seconds": limit,
    }
    for key in keys:
        key_type, ttl = metadata.get(key, ("unknown", -2))
        if key_type == "none" and ttl == -2:
            sample["missing"] += 1
        elif key_type != expected_type or ttl < -1:
            sample["unknown"] += 1
        elif ttl == -1:
            sample["without_expiry"] += 1
        else:
            sample["with_expiry"] += 1
            sample["above_current_limit"] += int(ttl > limit * 1000)
            sample["max_remaining_ms"] = max(sample["max_remaining_ms"] or 0, ttl)
    return None if keys and sample["unknown"] == len(keys) else sample


async def _observe_expiry() -> dict[str, ExpirySample | None]:
    backend = get_db().redis_backend
    monitoring = get_config().monitoring
    interval = max(60, int(monitoring.TRAFFIC_ACCT_BUCKET_SECONDS))
    bucket = int(datetime.now(UTC).timestamp()) // interval
    traffic_keys = [
        DatabaseKeys.traffic_series_key(
            DatabaseKeys.TRAFFIC_ROUTER_DEVICE_ID, bucket - offset
        )
        for offset in range(_SAMPLE_LIMIT)
    ]
    traffic_meta = await backend.type_and_pttl_many(traffic_keys)
    samples: dict[str, ExpirySample | None] = {
        "security_audit": None,
        "sign_in": None,
        "router_traffic": _summarize(
            traffic_keys,
            traffic_meta,
            "hash",
            monitoring.effective_aggregate_ttl_seconds() + interval,
        ),
    }
    client = backend.client
    if client is None:
        return samples
    audit_index, auth_index = await asyncio.gather(
        optional_read(client.zrevrange(AUDIT_INDEX_SECURITY, 0, _SAMPLE_LIMIT - 1)),
        optional_read(client.zrevrange(AUDIT_INDEX_AUTH, 0, _SAMPLE_LIMIT - 1)),
    )
    audit_keys = _indexed_keys(audit_index or [], DatabaseKeys.SECURITY_EVENT_PREFIX)
    auth_keys = _indexed_keys(auth_index or [], "auth_attempt:")
    metadata = await backend.type_and_pttl_many(audit_keys + auth_keys)
    for index, keys, category, limit in (
        (audit_index, audit_keys, "security_audit", TTL_SECURITY_EVENT),
        (auth_index, auth_keys, "sign_in", TTL_AUTH_ATTEMPT),
    ):
        if index is not None:
            sample = _summarize(keys, metadata, "string", limit)
            if sample is not None:
                sample["unknown"] += len(index) - len(keys)
            samples[category] = sample
    return samples


def _describe_sample(sample: ExpirySample | None, en: bool) -> str:
    if sample is None:
        return "read unavailable" if en else "odczyt niedostępny"
    if not (sample["with_expiry"] or sample["without_expiry"] or sample["unknown"]):
        return "no records found in the sample" if en else "brak rekordów w próbce"
    with_expiry = sample["with_expiry"]
    without_expiry = sample["without_expiry"]
    above_limit = sample["above_current_limit"]
    unknown = sample["unknown"]
    if en:
        message = f"with expiry {with_expiry}, without expiry {without_expiry}"
        if above_limit or unknown:
            message += f", above current TTL limit {above_limit}, unconfirmed {unknown}"
    else:
        message = f"z terminem wygaśnięcia {with_expiry}, bez terminu {without_expiry}"
        if above_limit or unknown:
            message += f", ponad bieżący limit {above_limit}, odczyt niepewny {unknown}"
    if (longest := sample["max_remaining_ms"]) is not None:
        hours = ceil(longest / 3_600_000)
        value = ceil(hours / 24) if hours >= 24 else hours
        unit = ("days" if en else "dni") if hours >= 24 else ("h" if en else "godz.")
        message += (
            f", up to {value} {unit} remaining"
            if en
            else f", pozostało do {value} {unit}"
        )
    return message


async def retention_evidence_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    samples = await optional_read(_observe_expiry(), timeout=0.8) or {}
    heading = (
        "Current Redis expiry in a sample."
        if en
        else "Bieżące terminy wygaśnięcia w próbce Redis."
    )
    lines = [heading]
    for category, labels in _LABELS.items():
        lines.append(f"{labels[en]} — {_describe_sample(samples.get(category), en)}.")
    message = " ".join(lines)
    return ExecutionResult(
        action="get_retention_evidence",
        success=any(sample is not None for sample in samples.values()),
        message=message,
        speech_text=message,
        details={
            "samples": samples,
            "sample_limit_per_category": _SAMPLE_LIMIT,
            "checked_at": datetime.now(UTC).isoformat(),
        },
    )
