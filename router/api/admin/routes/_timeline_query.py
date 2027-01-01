from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, cast

from ...core.database import db
from ...infrastructure.logging.audit_entities import (
    ENTITY_DEVICE,
    entity_index_key,
    entity_refs,
    normalize_mac,
)
from ...infrastructure.logging.audit_logger import entity_index_config
from ._audit_query import (
    merged_scored_stream,
    normalize_audit_row,
    primary_audit_client,
    read_scored_index,
)

CATEGORY_SIGN_IN = "sign_in"
CATEGORY_ZONE = "zone"
CATEGORY_ADDRESS = "address"
CATEGORY_SECURITY = "security"
CATEGORY_CHANGE = "change"
CATEGORIES = (
    CATEGORY_SIGN_IN,
    CATEGORY_ZONE,
    CATEGORY_ADDRESS,
    CATEGORY_SECURITY,
    CATEGORY_CHANGE,
)

TIMELINE_DEFAULT_LIMIT = 30
TIMELINE_MAX_LIMIT = 100

_SIGN_IN_EVENTS = frozenset(
    {
        "auth_success",
        "auth_failure",
        "session_created",
        "session_terminated",
        "member_session_ended",
        "user_logout_initiated",
        "user_force_logout",
        "certificate_pin_success",
        "certificate_pin_failed",
        "certificate_authentication_failed",
        "passkey_registered",
        "passkey_revoked",
        "user_passkey_reset",
        "session_idle_timeout",
        "session_absolute_timeout",
        "member_passkey_enrolled",
        "admin_passkey_added_on_device",
        "member_certificate_issued",
        "member_enrol_link_issued",
        "credential_added",
        "credential_removed",
        "browser_paired",
        "browser_pair_approved",
        "browser_unpaired",
        "browser_pairing_code_issued",
    }
)
_ZONE_EVENTS = frozenset(
    {
        "device_authorized",
        "device_isolated",
        "device_auto_isolated",
        "device_move",
        "ips_device_released",
        "admin_device_confirmed",
        "admin_device_denied",
    }
)
_ADDRESS_EVENTS = frozenset(
    {
        "device_ip_changed",
        "device_static_ip_set",
        "device_static_ip_cleared",
        "device_identity_transition",
    }
)
_SECURITY_EVENTS = frozenset(
    {
        "device_blocked",
        "device_block_failed",
        "device_revoked",
        "ip_spoof",
        "user_disabled",
        "user_credentials_wiped",
    }
)

_FACT_KEYS: dict[str, str] = {
    "zone_id": "zone_id",
    "zone_name": "zone_name",
    "zone": "zone_id",
    "ip": "ip",
    "previous_ip": "previous_ip",
    "static_ip": "static_ip",
    "current_ip": "ip",
    "previous": "previous_ip",
    "device_name": "device_name",
    "target_username": "target_username",
    "owner": "owner",
    "new_owner": "new_owner",
    "old_owner": "previous_owner",
    "previous_owner": "previous_owner",
    "reason": "reason",
    "failure_reason": "reason",
    "target_zone": "zone_id",
    "new_name": "new_name",
    "device_label": "device_label",
    "browser_only": "browser_only",
    "previous_browser_only": "previous_browser_only",
    "duration": "duration",
    "expires_at": "expires_at",
    "method": "method",
    "via": "via",
}
_LIST_FACT_KEYS: dict[str, str] = {
    "previous_zone_ids": "previous_zone_ids",
    "previous_roles": "previous_roles",
    "new_roles": "new_roles",
    "roles": "new_roles",
    "previous_policy_roles": "previous_policy_roles",
    "new_policy_roles": "new_policy_roles",
    "policy_roles": "new_policy_roles",
}
_DEVICE_KEYS = ("device_mac", "mac", "mac_address", "device_id", "target_id")
_FACT_MAX_CHARS = 120
_FACT_LIST_MAX = 10


def categorize(event_type: str) -> str:
    if event_type in _SIGN_IN_EVENTS or event_type.startswith(
        ("webauthn_authentication", "auth_")
    ):
        return CATEGORY_SIGN_IN
    if event_type in _ADDRESS_EVENTS or event_type.startswith("dhcp_"):
        return CATEGORY_ADDRESS
    if event_type in _SECURITY_EVENTS:
        return CATEGORY_SECURITY
    if event_type in _ZONE_EVENTS or "zone" in event_type:
        return CATEGORY_ZONE
    return CATEGORY_CHANGE


def _short(value: Any) -> str | None:
    if value is None or isinstance(value, (dict, list)):
        return None
    text = str(value).strip()
    return text[:_FACT_MAX_CHARS] if text else None


def _facts(details: Mapping[str, Any]) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    for src, dst in _FACT_KEYS.items():
        value = _short(details.get(src))
        if value is not None and dst not in facts:
            facts[dst] = value
    for src, dst in _LIST_FACT_KEYS.items():
        values = details.get(src)
        if isinstance(values, list) and dst not in facts:
            facts[dst] = [s for s in (_short(v) for v in values[:_FACT_LIST_MAX]) if s]
    for key in _DEVICE_KEYS:
        mac = normalize_mac(details.get(key))
        if mac:
            facts["device_mac"] = mac
            break
    updates = details.get("updates")
    if isinstance(updates, Mapping):
        facts["changed_fields"] = sorted(str(k) for k in updates)[:_FACT_LIST_MAX]
    return facts


def build_entry(key: str, score: float, row: Mapping[str, Any]) -> dict[str, Any]:
    details = row.get("details")
    if not isinstance(details, Mapping):
        details = {}
    context = row.get("additional_context")
    if isinstance(context, Mapping):
        details = {**context, **details}
    event_type = str(row.get("event_type") or "")
    facts = _facts(details)
    actor = _short(row.get("username"))
    if row.get("record_kind") == "auth_attempt":
        method = _short(row.get("auth_method"))
        if method == "password_change":
            succeeded = row.get("outcome") != "failure"
            event_type = "password_changed" if succeeded else "password_change_failed"
        elif method:
            facts["method"] = method
        reason = _short(row.get("failure_reason"))
        if reason:
            facts["reason"] = reason
    if event_type == "ip_spoof":
        kind = _short(details.get("kind"))
        if kind:
            facts["spoof_kind"] = kind
    by = _short(details.get("by"))
    if by and by != "member":
        actor = by
    return {
        "id": key,
        "ts_ns": int(score),
        "timestamp": str(row.get("timestamp") or ""),
        "event_type": event_type,
        "category": categorize(event_type),
        "severity": str(row.get("severity") or "low"),
        "outcome": row.get("outcome"),
        "actor": actor,
        "ip_address": _short(row.get("ip_address") or details.get("client_ip")),
        "facts": facts,
    }


@dataclass(slots=True)
class TimelinePage:
    entries: list[dict[str, Any]] = field(default_factory=list)
    has_more: bool = False
    next_before: str | None = None
    scanned: int = 0
    scan_limited: bool = False


def _wanted(
    row: Mapping[str, Any], skipped: frozenset[str], categories: frozenset[str]
) -> bool:
    event_type = str(row.get("event_type") or "")
    if event_type in skipped:
        return False
    return not categories or categorize(event_type) in categories


async def _index_floor(index_key: str, *, primary_only: bool = False) -> float | None:
    oldest = (
        cast(
            "list[tuple[Any, Any]]",
            await primary_audit_client().zrevrange(index_key, -1, -1, withscores=True),
        )
        if primary_only
        else await db.zrevrange(index_key, -1, -1, withscores=True)
    )
    if not oldest:
        return None
    return float(oldest[0][1])


def encode_cursor(score: float, member: str) -> str:
    return f"{score!r}|{member}"


def decode_cursor(raw: str | None) -> tuple[float, str] | None:
    if not raw:
        return None
    score_text, sep, member = raw.partition("|")
    try:
        score = float(score_text)
    except ValueError:
        return None
    if not sep or not member or not math.isfinite(score):
        return None
    return score, member


def _after_cursor(score: float, member: str, cursor: tuple[float, str] | None) -> bool:
    if cursor is None:
        return True
    return score < cursor[0] or (score == cursor[0] and member < cursor[1])


async def fetch_timeline(
    *,
    kind: str,
    entity_id: str,
    before: str | None,
    limit: int,
    categories: Iterable[str] = (),
    event_types: Iterable[str] = (),
    scan_cap: int,
    chunk: int,
    primary_only: bool = False,
) -> TimelinePage:
    wanted_categories = frozenset(categories)
    wanted_types = frozenset(event_types)
    skipped, _keep = entity_index_config()
    cursor = decode_cursor(before)
    max_score = cursor[0] if cursor else float("inf")
    page = TimelinePage()
    index_key = entity_index_key(kind, entity_id)
    read_records = db.mget_primary if primary_only else db.mget
    last: tuple[float, str] | None = None

    def accept(member: str, score: float, payload: Any, *, match: bool) -> bool:
        if not payload:
            return False
        row = normalize_audit_row(payload)
        if not _wanted(row, skipped, wanted_categories):
            return False
        if wanted_types and str(row.get("event_type") or "") not in wanted_types:
            return False
        if match and (kind, entity_id) not in entity_refs(row):
            return False
        page.entries.append(build_entry(member, score, row))
        if len(page.entries) >= limit:
            page.has_more = True
            page.next_before = encode_cursor(score, member)
            return True
        return False

    def stop_at_cap() -> TimelinePage:
        page.has_more = last is not None
        page.scan_limited = True
        page.next_before = encode_cursor(*last) if last is not None else None
        return page

    offset = 0
    while True:
        raw = await read_scored_index(
            index_key,
            0,
            max_score,
            offset=offset,
            count=chunk,
            primary_only=primary_only,
        )
        if not raw:
            break
        offset += len(raw)
        candidates = [
            (member, float(score))
            for member, score in raw
            if _after_cursor(float(score), member, cursor)
        ]
        payloads = await read_records([member for member, _ in candidates])
        for (member, score), payload in zip(candidates, payloads, strict=False):
            page.scanned += 1
            last = (score, member)
            if accept(member, score, payload, match=primary_only):
                return page
            if page.scanned >= scan_cap:
                return stop_at_cap()
        if len(raw) < chunk:
            break

    floor = await _index_floor(index_key, primary_only=primary_only)
    scan_max = max_score
    if floor is not None:
        scan_max = min(scan_max, math.nextafter(floor, -math.inf))
    batch: list[tuple[str, float]] = []

    async def drain() -> bool:
        payloads = await read_records([member for member, _ in batch])
        pending = list(zip(batch, payloads, strict=False))
        batch.clear()
        return any(
            accept(member, score, payload, match=True)
            for (member, score), payload in pending
        )

    async for member, score in merged_scored_stream(
        0, scan_max, chunk, primary_only=primary_only
    ):
        if not _after_cursor(score, member, cursor):
            continue
        batch.append((member, score))
        page.scanned += 1
        last = (score, member)
        if len(batch) >= chunk and await drain():
            return page
        if page.scanned >= scan_cap:
            if batch and await drain():
                return page
            return stop_at_cap()
    if batch and await drain():
        return page
    return page


def device_macs(entries: Iterable[Mapping[str, Any]]) -> set[str]:
    return {
        str(e["facts"]["device_mac"])
        for e in entries
        if isinstance(e.get("facts"), Mapping) and e["facts"].get("device_mac")
    }


__all__ = [
    "CATEGORIES",
    "ENTITY_DEVICE",
    "TIMELINE_DEFAULT_LIMIT",
    "TIMELINE_MAX_LIMIT",
    "TimelinePage",
    "build_entry",
    "categorize",
    "device_macs",
    "fetch_timeline",
]


SUCCESSFUL_SIGN_IN_EVENTS = frozenset(
    {"auth_success", "session_created", "certificate_pin_success"}
)


async def sign_ins_between(
    mac: str, since_ns: int, until_ns: int, *, limit: int = 50
) -> list[dict[str, Any]]:
    from ._audit_query import audit_view_config

    _excluded, scan_cap, chunk = audit_view_config()
    found: list[dict[str, Any]] = []
    before: str | None = None
    for _page in range(10):
        page = await fetch_timeline(
            kind=ENTITY_DEVICE,
            entity_id=mac,
            before=before,
            limit=TIMELINE_MAX_LIMIT,
            categories=(CATEGORY_SIGN_IN,),
            scan_cap=scan_cap,
            chunk=chunk,
        )
        for entry in page.entries:
            if entry["ts_ns"] > until_ns:
                continue
            if entry["ts_ns"] < since_ns:
                return found[::-1]
            if (
                entry["event_type"] in SUCCESSFUL_SIGN_IN_EVENTS
                and entry.get("outcome") != "failure"
            ):
                found.append(entry)
                if len(found) >= limit:
                    return found[::-1]
        if not page.has_more or not page.next_before:
            break
        before = page.next_before
    return found[::-1]
