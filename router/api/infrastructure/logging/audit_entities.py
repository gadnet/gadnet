from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

ENTITY_USER = "user"
ENTITY_DEVICE = "device"
ENTITY_ZONE = "zone"
ENTITY_KINDS = frozenset({ENTITY_USER, ENTITY_DEVICE, ENTITY_ZONE})

ENTITY_INDEX_PREFIX = "audit_entity"

_NON_PERSON_ACTORS = frozenset(
    {
        "",
        "system",
        "scheduler",
        "unknown",
        "anonymous",
        "none",
        "null",
        "root",
        "system-auto",
        "system-est",
        "fingerprint-reisolation",
        "ips_enforcer",
        "tls_enforcer",
        "push_worker",
        "setup_device",
        "notification_system",
    }
)

_MAC_RE = re.compile(r"^[0-9a-f]{2}([:-]?)[0-9a-f]{2}(\1[0-9a-f]{2}){4}$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_ZONE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

_DEVICE_KEYS = ("device_mac", "mac", "mac_address", "device_id", "target_mac")
_USER_KEYS = (
    "target_username",
    "username",
    "user_id",
    "owner",
    "old_owner",
    "new_owner",
    "previous_owner",
    "member",
)
_ZONE_KEYS = (
    "zone_id",
    "zone",
    "previous_zone_id",
    "new_zone_id",
    "target_zone",
    "target_zone_id",
)
_ZONE_LIST_KEYS = ("previous_zone_ids", "zone_ids")


def normalize_mac(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    raw = value.strip().lower()
    if not _MAC_RE.match(raw):
        return None
    hexes = raw.replace(":", "").replace("-", "")
    return ":".join(hexes[i : i + 2] for i in range(0, 12, 2))


def _username(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    name = value.strip()
    if name.lower() in _NON_PERSON_ACTORS or not _USERNAME_RE.match(name):
        return None
    if normalize_mac(name) or _IPV4_RE.match(name):
        return None
    return name


def _zone_id(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    zone = value.strip()
    return zone if _ZONE_ID_RE.match(zone) else None


def entity_refs(record: Mapping[str, Any]) -> set[tuple[str, str]]:
    refs: set[tuple[str, str]] = set()
    details = record.get("details")
    if not isinstance(details, Mapping):
        details = {}
    context = record.get("additional_context")
    if isinstance(context, Mapping):
        details = {**context, **details}
    event_type = str(record.get("event_type") or "")

    actor = _username(record.get("username"))
    if actor:
        refs.add((ENTITY_USER, actor))
    for key in _USER_KEYS:
        name = _username(details.get(key))
        if name:
            refs.add((ENTITY_USER, name))

    for key in _DEVICE_KEYS:
        mac = normalize_mac(details.get(key))
        if mac:
            refs.add((ENTITY_DEVICE, mac))

    for key in _ZONE_KEYS:
        zone = _zone_id(details.get(key))
        if zone:
            refs.add((ENTITY_ZONE, zone))
    for key in _ZONE_LIST_KEYS:
        values = details.get(key)
        if isinstance(values, list):
            for value in values:
                zone = _zone_id(value)
                if zone:
                    refs.add((ENTITY_ZONE, zone))

    for key in ("target_id", "target"):
        value = details.get(key)
        if event_type.startswith("zone_"):
            zone = _zone_id(value)
            if zone:
                refs.add((ENTITY_ZONE, zone))
        elif event_type.startswith("device_"):
            mac = normalize_mac(value)
            if mac:
                refs.add((ENTITY_DEVICE, mac))
        elif event_type.startswith("user_"):
            name = _username(value)
            if name:
                refs.add((ENTITY_USER, name))
    return refs


def normalize_entity_id(kind: str, entity_id: str) -> str | None:
    if kind == ENTITY_DEVICE:
        return normalize_mac(entity_id)
    if kind == ENTITY_USER:
        return _username(entity_id)
    if kind == ENTITY_ZONE:
        return _zone_id(entity_id)
    return None


def entity_index_key(kind: str, entity_id: str) -> str:
    return f"{ENTITY_INDEX_PREFIX}:{kind}:{entity_id}"


def entity_index_keys(refs: Iterable[tuple[str, str]]) -> list[str]:
    return sorted(entity_index_key(kind, ident) for kind, ident in refs)
