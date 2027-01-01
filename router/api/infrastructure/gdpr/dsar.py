from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from functools import partial
from string import hexdigits
from typing import Any

from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...core.db_utils.constants import mac_cert_binding_key
from ...core.exceptions import StorageError
from ...infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)


class DSARError(Exception):
    pass


class EraseMode(str, Enum):

    delete = "delete"
    pseudonymize = "pseudonymize"


@dataclass
class Subject:

    mac: str | None = None
    device_uuid: str | None = None
    cert_serial: str | None = None
    user_uuid: str | None = None
    username: str | None = None
    email: str | None = None
    user_created_at: datetime | None = None
    assignment_id: str | None = None
    current_ip: str | None = None
    keys: set[str] = field(default_factory=set)

    def as_label(self) -> str:
        return (
            self.username
            or self.email
            or self.device_uuid
            or self.mac
            or self.cert_serial
            or "unknown"
        )


_READ_BATCH_SIZE = 200


async def _legacy_key_batches(pattern: str) -> AsyncIterator[list[str]]:
    scan = getattr(db, "scan", None)
    if scan is None:
        yield await db.keys(pattern)
        return
    cursor = 0
    visited: set[int] = set()
    while True:
        if cursor in visited:
            raise StorageError("Subject key scan repeated its cursor")
        visited.add(cursor)
        cursor, keys = await scan(cursor, match=pattern, count=_READ_BATCH_SIZE)
        yield keys
        if cursor == 0:
            break


async def _scan_key_batches(pattern: str) -> AsyncIterator[list[str]]:
    confirmed = getattr(db, "iter_confirmed_key_batches", None)
    pages = (
        confirmed(pattern, _READ_BATCH_SIZE)
        if confirmed
        else _legacy_key_batches(pattern)
    )
    seen: set[str] = set()
    try:
        async for page in pages:
            chunk: list[str] = []
            for key in page:
                if key in seen:
                    continue
                seen.add(key)
                chunk.append(key)
                if len(chunk) >= _READ_BATCH_SIZE:
                    yield chunk
                    chunk = []
            if chunk:
                yield chunk
    except Exception as exc:  # noqa: BLE001
        raise StorageError("Subject key enumeration could not be confirmed") from exc


async def _scan_and_fetch(pattern: str) -> AsyncIterator[tuple[str, Any]]:
    fetch = getattr(db, "mget_confirmed_records", None) or getattr(db, "mget", None)
    async for keys in _scan_key_batches(pattern):
        try:
            values = await fetch(keys) if fetch else [await db.get(key) for key in keys]
            for pair in zip(keys, values, strict=True):
                yield pair
        except Exception as exc:  # noqa: BLE001
            raise StorageError("Subject record reads could not be confirmed") from exc


async def resolve_subject(
    *,
    mac: str | None = None,
    device_uuid: str | None = None,
    username: str | None = None,
    email: str | None = None,
    cert_serial: str | None = None,
) -> Subject:
    provided = [
        value for value in (mac, device_uuid, username, email, cert_serial) if value
    ]
    if not provided:
        raise DSARError("No subject identifier provided")
    if len(provided) > 1:
        raise DSARError(
            "Multiple subject identifiers provided — pass exactly one of "
            "mac/device_uuid/username/email/cert_serial"
        )

    subject = Subject()
    if username or email:
        await _resolve_user(subject, username=username, email=email)
        await _add_user_keys(subject)
    elif mac:
        await _resolve_mac(subject, mac)
    elif device_uuid:
        await _resolve_device_uuid(subject, device_uuid)
    elif cert_serial:
        await _resolve_cert(subject, cert_serial)

    await _add_device_keys(subject)
    return subject


async def _resolve_user(
    subject: Subject, *, username: str | None, email: str | None
) -> None:
    if username:
        subject.username = username.lower()
        index = DatabaseKeys.username_index_key(subject.username)
        primary_field, primary_value = "username", subject.username
        secondary_field, secondary_index = "email", DatabaseKeys.email_index_key
        not_found = f"User not found: {username}"
    else:
        assert email
        subject.email = email.lower()
        index = DatabaseKeys.email_index_key(subject.email)
        primary_field, primary_value = "email", subject.email
        secondary_field, secondary_index = "username", DatabaseKeys.username_index_key
        not_found = f"User not found for email: {email}"

    user_uuid = await db.get(index)
    if not isinstance(user_uuid, str) or not user_uuid:
        raise DSARError(not_found)
    user_key = DatabaseKeys.user_key_by_uuid(user_uuid)
    profile = await db.get(user_key)
    subject.user_uuid = user_uuid
    subject.keys.update((index, user_key))
    if not isinstance(profile, dict):
        return
    subject.user_created_at = _record_time(profile.get("created_at"))

    stored_primary = profile.get(primary_field)
    if stored_primary and not _matches_profile_identity(
        primary_field, primary_value, stored_primary
    ):
        raise DSARError("Subject index conflicts with the stored profile")
    value = profile.get(secondary_field)
    if isinstance(value, str) and value and not value.startswith("pseudonym:"):
        value = value.lower()
        alias_index = secondary_index(value)
        alias_owner = await db.get(alias_index)
        if alias_owner == user_uuid:
            subject.keys.add(alias_index)
        if alias_owner is None or alias_owner == user_uuid:
            setattr(subject, secondary_field, value)


async def _include_existing(subject: Subject, keys: tuple[str, ...]) -> None:
    for key in keys:
        if await db.exists(key):
            subject.keys.add(key)


async def _resolve_mac(subject: Subject, mac: str) -> None:
    try:
        norm_mac = DatabaseKeys.normalize_mac_for_key(mac)
    except ValueError as exc:
        raise DSARError(f"Invalid MAC address: {mac}") from exc
    subject.mac = norm_mac
    uuid_key = DatabaseKeys.device_uuid_key(norm_mac)
    await _include_existing(
        subject,
        (
            DatabaseKeys.device_info_key(norm_mac),
            DatabaseKeys.device_key(norm_mac),
            DatabaseKeys.device_session_key(norm_mac),
            f"nmap_scan:{norm_mac}",
            mac_cert_binding_key(norm_mac),
            uuid_key,
            f"device_ownership:{norm_mac}",
        ),
    )
    if not subject.keys:
        raise DSARError(f"No records for MAC: {norm_mac}")
    uuid_val = await db.get(uuid_key)
    if uuid_val:
        subject.device_uuid = str(uuid_val)


async def _resolve_device_uuid(subject: Subject, device_uuid: str) -> None:
    subject.device_uuid = device_uuid
    await _include_existing(
        subject,
        (
            f"device_session:device:{device_uuid}",
            f"cert_ip_binding:device:{device_uuid}",
            f"cert_pin:device:{device_uuid}",
            DatabaseKeys.zone_assignment_by_uuid_key(device_uuid),
            f"zone_transition:device:{device_uuid}",
            f"device_uuid_cert:{device_uuid}",
            f"device_fp:device:{device_uuid}",
            f"device_fp_history:{device_uuid}",
        ),
    )
    if not subject.keys:
        raise DSARError(f"No records for device UUID: {device_uuid}")


async def _resolve_cert(subject: Subject, serial: str) -> None:
    subject.cert_serial = serial
    await _include_existing(
        subject,
        (
            f"device_session:cert:{serial}",
            f"cert_device_uuid:{serial}",
            f"zone_transition:{serial}",
            f"device_fp:{serial}",
        ),
    )
    if not subject.keys:
        raise DSARError(f"No records for certificate: {serial}")


async def _add_user_keys(subject: Subject) -> None:
    for pattern in ("webauthn_credential:*", "session:*"):
        async for key, data in _scan_and_fetch(pattern):
            if isinstance(data, dict) and data.get("user_uuid") == subject.user_uuid:
                subject.keys.add(key)

    await _include_existing(subject, (f"user_devices:{subject.user_uuid}",))
    for pattern in (
        "dns:device_override:*",
        "dns:conditional:activation:*",
        DatabaseKeys.Patterns.ALL_DNS_LIST_ASSIGNMENTS,
        "dns_list_assignment:*",
    ):
        async for key, data in _scan_and_fetch(pattern):
            if not isinstance(data, dict):
                continue
            user_uuid = data.get("user_uuid")
            if user_uuid == subject.user_uuid or (
                user_uuid is None
                and subject.username is not None
                and data.get("username") == subject.username
            ):
                subject.keys.add(key)


def _valid_mac(value: object) -> str | None:
    if isinstance(value, str) and value:
        try:
            return DatabaseKeys.normalize_mac_for_key(value)
        except ValueError:
            return None
    return None


async def _add_device_keys(subject: Subject) -> None:
    if subject.device_uuid:
        await _include_existing(
            subject, (DatabaseKeys.dns_device_override_key(subject.device_uuid),)
        )
        assignment = await db.get(
            DatabaseKeys.zone_assignment_by_uuid_key(subject.device_uuid)
        )
        if isinstance(assignment, dict) and assignment.get("device_uuid") in (
            None,
            subject.device_uuid,
        ):
            assignment_id = assignment.get("assignment_id")
            current_ip = assignment.get("current_ip") or assignment.get("ip_address")
            if isinstance(assignment_id, str) and assignment_id:
                subject.assignment_id = assignment_id
            if isinstance(current_ip, str):
                subject.current_ip = current_ip
        if not subject.mac:
            async for key, data in _scan_and_fetch("device_info:*"):
                if (
                    isinstance(data, dict)
                    and data.get("device_uuid") == subject.device_uuid
                ):
                    subject.keys.add(key)
                    subject.mac = _valid_mac(data.get("mac_address")) or subject.mac

    if subject.assignment_id:
        async for key, data in _scan_and_fetch("dns:conditional:activation:*"):
            if (
                isinstance(data, dict)
                and data.get("device_id") == subject.assignment_id
            ):
                subject.keys.add(key)

    if subject.mac is None:
        return
    async for key, data in _scan_and_fetch("dns:device_override:*"):
        if isinstance(data, dict) and subject.mac in (
            _valid_mac(data.get("mac_address")),
            _valid_mac(data.get("mac")),
        ):
            subject.keys.add(key)

    await _add_traffic_keys(subject, subject.mac)
    for ip in await _traffic_ips(subject, subject.mac):
        await _add_traffic_keys(subject, f"ip:{ip}")


async def _traffic_ips(subject: Subject, mac: str) -> set[str]:
    from ipaddress import ip_address

    candidates: set[str] = set()

    def add_ip(value: object) -> None:
        if not isinstance(value, str) or "%" in value:
            return
        try:
            ip_address(value)
        except ValueError:
            return
        candidates.add(value.lower())

    add_ip(subject.current_ip)
    try:
        lease = await db.get(DatabaseKeys.dhcp_lease_key(mac))
        if isinstance(lease, dict):
            add_ip(lease.get("ip_address"))
    except Exception:  # noqa: BLE001
        pass
    try:
        behavior = await db.get(f"network_behavior:{mac}")
        if isinstance(behavior, dict):
            history = behavior.get("ip_history")
            if isinstance(history, list):
                for entry in history:
                    if isinstance(entry, dict):
                        add_ip(entry.get("ip"))
    except Exception:  # noqa: BLE001
        pass

    eligible: set[str] = set()
    for ip in sorted(candidates):
        reverse = await db.get(f"dhcp_lease_by_ip:{ip}")
        if reverse is None or (
            isinstance(reverse, dict) and _valid_mac(reverse.get("mac_address")) == mac
        ):
            eligible.add(ip)
    return eligible


async def _add_traffic_keys(subject: Subject, device_id: str) -> None:
    for prefix in (
        DatabaseKeys.TRAFFIC_DEST_PREFIX,
        DatabaseKeys.TRAFFIC_FLOW_PREFIX,
        DatabaseKeys.TRAFFIC_FLOW_INDEX_PREFIX,
    ):
        async for keys in _scan_key_batches(f"{prefix}{device_id}:*"):
            subject.keys.update(keys)
    await _include_existing(
        subject,
        (
            DatabaseKeys.traffic_dest_index_key(device_id),
            DatabaseKeys.traffic_flow_hours_key(device_id),
        ),
    )


_USER_EXPORT_SOURCES = (
    (DatabaseKeys.Patterns.ALL_SESSIONS, "user_id", "created_at"),
    (DatabaseKeys.Patterns.ALL_WEBAUTHN_CREDENTIALS, "user_id", "created_at"),
    (f"{DatabaseKeys.ACTIVE_USER_SESSION_PREFIX}*", "username", "login_time"),
    ("auth_attempt:*", "username", "timestamp"),
    (DatabaseKeys.Patterns.ALL_SECURITY_EVENTS, "username", "timestamp"),
)

_EXPORT_FIELDS = {
    "session": frozenset(
        [
            "user_id",
            "user_uuid",
            "device_fingerprint",
            "ip_address",
            "user_agent",
            "created_at",
            "last_activity",
            "expires_at",
            "status",
            "device_name",
            "location",
            "is_mobile",
        ]
    ),
    "webauthn_credential": frozenset(
        [
            "credential_id",
            "user_id",
            "user_uuid",
            "account_uuid",
            "name",
            "device_name",
            "device_type",
            "device_mac",
            "aaguid",
            "transports",
            "authenticator_attachment",
            "created_at",
            "last_used",
            "is_active",
            "is_primary",
            "backup_eligible",
            "backup_state",
        ]
    ),
    "auth_attempt": frozenset(
        [
            "attempt_id",
            "username",
            "user_uuid",
            "ip_address",
            "user_agent",
            "auth_method",
            "success",
            "failure_reason",
            "timestamp",
            "device_fingerprint",
        ]
    ),
    "security_event": frozenset(
        [
            "event_id",
            "event_type",
            "username",
            "user_uuid",
            "ip_address",
            "user_agent",
            "severity",
            "timestamp",
        ]
    ),
    "device_ownership": frozenset(
        ["owner", "owner_uuid", "mac_address", "assigned_at", "updated_at"]
    ),
    "device_info": frozenset(
        [
            "mac_address",
            "device_uuid",
            "ip_address",
            "hostname",
            "hostname_source",
            "mdns_name",
            "vendor",
            "nic_vendor",
            "device_type",
            "connection_type",
            "connection_interface",
            "last_seen",
            "is_online",
        ]
    ),
}


def _record_time(value: object) -> datetime | None:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value
    return None


def _matches_export_user(
    subject: Subject, record: dict[str, Any], name_field: str, time_field: str
) -> bool:
    owners = [
        record[field]
        for field in ("user_uuid", "account_uuid")
        if record.get(field) is not None
    ]
    if owners:
        return all(owner == subject.user_uuid for owner in owners)
    created = _record_time(record.get(time_field))
    return bool(
        subject.username
        and record.get(name_field) == subject.username
        and subject.user_created_at
        and created
        and created >= subject.user_created_at
    )


def _export_value(key: str, value: Any) -> Any:
    family, _, _ = key.partition(":")
    if isinstance(value, dict):
        if fields := _EXPORT_FIELDS.get(family):
            return {field: item for field, item in value.items() if field in fields}
        if family == "users":
            return {
                field: item
                for field, item in value.items()
                if field not in {"hashed_password", "password_hash"}
            }
    return value


async def _collect_user_export(subject: Subject) -> dict[str, Any]:
    records: dict[str, Any] = {}
    passkeys: set[str] = set()
    for pattern, name_field, time_field in _USER_EXPORT_SOURCES:
        async for key, value in _scan_and_fetch(pattern):
            if isinstance(value, dict) and _matches_export_user(
                subject, value, name_field, time_field
            ):
                exported = _export_value(key, value)
                records[key] = exported
                if pattern == DatabaseKeys.Patterns.ALL_WEBAUTHN_CREDENTIALS:
                    passkeys.add(key.split(":", 1)[1])

    for identity in dict.fromkeys((subject.user_uuid, subject.username)):
        if not identity:
            continue
        list_key = f"user_webauthn_creds:{identity}"
        credential_list = await _read_structured_export_record(list_key)
        if not isinstance(credential_list, list):
            continue
        listed = []
        for item in credential_list:
            if not isinstance(item, dict):
                continue
            credential_id = item.get("credential_id")
            if not isinstance(credential_id, str):
                continue
            if credential_id in passkeys:
                listed.append(
                    records[DatabaseKeys.webauthn_credential_key(credential_id)]
                )
            elif _matches_export_user(subject, item, "user_id", "created_at"):
                existing = await _read_structured_export_record(
                    DatabaseKeys.webauthn_credential_key(credential_id)
                )
                if existing is None:
                    listed.append(_export_value("webauthn_credential:", item))
        if listed:
            records[list_key] = listed

    async for key, ownership in _scan_and_fetch("device_ownership:*"):
        if not isinstance(ownership, dict):
            continue
        mac = _valid_mac(ownership.get("mac_address"))
        if (
            not mac
            or key != f"device_ownership:{mac}"
            or not _matches_export_user(
                subject,
                {**ownership, "user_uuid": ownership.get("owner_uuid")},
                "owner",
                "assigned_at",
            )
        ):
            continue
        device_key = DatabaseKeys.device_info_key(mac)
        device = await _read_structured_export_record(device_key)
        if await _read_structured_export_record(key) != ownership:
            continue
        records[key] = _export_value(key, ownership)
        if isinstance(device, dict) and _valid_mac(device.get("mac_address")) == mac:
            records[device_key] = _export_value(device_key, device)
    return records


async def _subject_macs_and_ips(subject: Subject) -> tuple[set[str], set[str]]:
    macs: set[str] = set()
    if subject.mac:
        norm = _valid_mac(subject.mac)
        if norm:
            macs.add(norm)
    if subject.username:
        async for keys in _scan_key_batches("device_ownership:*"):
            for key in keys:
                ownership = await db.get(key)
                if not isinstance(ownership, dict):
                    continue
                if ownership.get("username") != subject.username:
                    continue
                if subject.user_created_at:
                    created = ownership.get("created_at") or ownership.get(
                        "assigned_at"
                    )
                    if isinstance(created, str) and created < subject.user_created_at:
                        continue
                mac = _valid_mac(ownership.get("mac_address") or key.split(":", 1)[-1])
                if mac:
                    macs.add(mac)
    ips: set[str] = set()
    for mac in sorted(macs):
        ips.update(await _traffic_ips(subject, mac))
    return macs, ips


def _filter_ai_usage_rows(
    row: dict[str, Any],
    ips: set[str],
    *,
    mode: EraseMode | None = None,
    pseudo_key: bytes | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    matched: dict[str, Any] = {}
    updated: dict[str, Any] = {}
    for field_name, counts in row.items():
        ip_part, sep, rest = str(field_name).partition("|")
        if sep and ip_part.lower() in ips:
            matched[field_name] = counts
            if mode is EraseMode.pseudonymize and pseudo_key is not None:
                alias = _field_pseudonym("ip_address", ip_part.lower(), pseudo_key)
                new_key = f"{alias}|{rest}"
                if (
                    new_key in updated
                    and isinstance(updated[new_key], list)
                    and isinstance(counts, list)
                ):
                    updated[new_key] = [
                        (
                            max(a, b)
                            if i == 2
                            else (
                                a + b
                                if isinstance(a, (int, float))
                                and isinstance(b, (int, float))
                                else a
                            )
                        )
                        for i, (a, b) in enumerate(zip(updated[new_key], counts))
                    ]
                else:
                    updated[new_key] = counts
            elif mode is None:
                updated[field_name] = counts
        else:
            updated[field_name] = counts
    return matched, updated


async def _collect_ai_usage_export(ips: set[str]) -> dict[str, Any]:
    if not ips:
        return {}
    found: dict[str, Any] = {}
    async for keys in _scan_key_batches("ai_access:usage:*"):
        for key in sorted(keys):
            row = await db.get(key)
            if isinstance(row, dict):
                matched, _ = _filter_ai_usage_rows(row, ips)
                if matched:
                    found[key] = matched
    try:
        from ...network.ai_access import usage as ai_usage

        directory = ai_usage._history_dir()
        if directory is not None and directory.is_dir():
            for path in sorted(directory.glob("*.enc")):
                try:
                    row = ai_usage._read_history_sync(path)
                except Exception:  # noqa: BLE001
                    continue
                if isinstance(row, dict):
                    matched, _ = _filter_ai_usage_rows(row, ips)
                    if matched:
                        found[f"history:{path.name}"] = matched
    except Exception as exc:  # noqa: BLE001
        logger.debug("DSAR AI usage history scan skipped: %s", exc)
    return found


async def _erase_ai_usage(
    ips: set[str], *, mode: EraseMode, pseudo_key: bytes | None
) -> tuple[list[str], list[str], dict[str, str]]:
    deleted: list[str] = []
    pseudonymized: list[str] = []
    failed: dict[str, str] = {}
    if not ips:
        return deleted, pseudonymized, failed

    async for keys in _scan_key_batches("ai_access:usage:*"):
        for key in sorted(keys):
            try:
                row = await db.get(key)
                if not isinstance(row, dict):
                    continue
                matched, updated = _filter_ai_usage_rows(
                    row, ips, mode=mode, pseudo_key=pseudo_key
                )
                if not matched:
                    continue
                if not updated and mode is EraseMode.delete:
                    await db.delete_confirmed(key)
                    deleted.append(key)
                else:
                    ttl_val = None
                    try:
                        ttl_raw = await db.ttl(key) if hasattr(db, "ttl") else None
                        if isinstance(ttl_raw, int) and ttl_raw > 0:
                            ttl_val = ttl_raw
                    except Exception:  # noqa: BLE001
                        ttl_val = None
                    await db.set(key, updated, expire=ttl_val)
                    (deleted if mode is EraseMode.delete else pseudonymized).append(key)
            except Exception:  # noqa: BLE001
                failed[key] = "AI usage erasure failed"

    try:
        from ...network.ai_access import usage as ai_usage
        from ..persistence.encrypted_file_backend import encrypted_file_backend

        directory = ai_usage._history_dir()
        if directory is not None and directory.is_dir():
            for path in sorted(directory.glob("*.enc")):
                label = f"history:{path.name}"
                try:
                    row = ai_usage._read_history_sync(path)
                    if not isinstance(row, dict):
                        continue
                    matched, updated = _filter_ai_usage_rows(
                        row, ips, mode=mode, pseudo_key=pseudo_key
                    )
                    if not matched:
                        continue
                    if not updated and mode is EraseMode.delete:
                        path.unlink(missing_ok=True)
                        deleted.append(label)
                    else:
                        blob = encrypted_file_backend.seal(updated)
                        tmp = path.with_suffix(f".{path.suffix}.dsar.tmp")
                        tmp.write_bytes(blob)
                        import os

                        os.chmod(tmp, 0o660)
                        os.replace(tmp, path)
                        (deleted if mode is EraseMode.delete else pseudonymized).append(
                            label
                        )
                except Exception:  # noqa: BLE001
                    failed[label] = "AI usage history erasure failed"

        for rec_name in (
            "ai_usage_recorder",
            "gateway_usage_recorder",
            "browser_usage_recorder",
        ):
            recorder = getattr(ai_usage, rec_name, None)
            pending = getattr(recorder, "_pending", None)
            if isinstance(pending, dict):
                for pkey in list(pending):
                    if isinstance(pkey, tuple) and pkey and str(pkey[0]).lower() in ips:
                        pending.pop(pkey, None)
    except Exception as exc:  # noqa: BLE001
        logger.debug("DSAR AI usage disk/buffer scrub skipped: %s", exc)

    return deleted, pseudonymized, failed


def _exception_matches_subject(
    rec: dict[str, Any], subject: Subject, macs: set[str]
) -> tuple[bool, bool]:
    dev_match = str(rec.get("subject") or "").lower() in macs
    user_match = False
    if subject.username and rec.get("created_by") == subject.username:
        created = rec.get("created_at")
        if not (
            subject.user_created_at
            and isinstance(created, str)
            and created < subject.user_created_at
        ):
            user_match = True
    return dev_match, user_match


async def _collect_alert_exceptions_export(
    subject: Subject, macs: set[str]
) -> list[dict[str, Any]]:
    from ...detection.alert_exceptions import EXCEPTIONS_KEY

    stored = await db.get(EXCEPTIONS_KEY)
    if not isinstance(stored, list):
        return []
    out: list[dict[str, Any]] = []
    for rec in stored:
        if not isinstance(rec, dict):
            continue
        dev_match, user_match = _exception_matches_subject(rec, subject, macs)
        if dev_match or user_match:
            out.append(rec)
    return out


async def _erase_alert_exceptions(
    subject: Subject,
    macs: set[str],
    *,
    mode: EraseMode,
    pseudo_key: bytes | None,
) -> tuple[list[str], list[str], dict[str, str]]:
    from ...detection import alert_exceptions

    deleted: list[str] = []
    pseudonymized: list[str] = []
    failed: dict[str, str] = {}
    key = alert_exceptions.EXCEPTIONS_KEY
    try:
        async with alert_exceptions._write_lock:
            stored = await db.get(key)
            if not isinstance(stored, list):
                return deleted, pseudonymized, failed
            kept: list[Any] = []
            changed = False
            for rec in stored:
                if not isinstance(rec, dict):
                    kept.append(rec)
                    continue
                dev_match, user_match = _exception_matches_subject(rec, subject, macs)
                if not (dev_match or user_match):
                    kept.append(rec)
                    continue
                changed = True
                if mode is EraseMode.delete:
                    if dev_match:
                        continue
                    updated_rec = dict(rec)
                    updated_rec["created_by"] = "deleted_user"
                    kept.append(updated_rec)
                else:
                    updated_rec = dict(rec)
                    if dev_match and pseudo_key is not None:
                        updated_rec["subject"] = _field_pseudonym(
                            "mac_address", str(rec.get("subject") or ""), pseudo_key
                        )
                        if updated_rec.get("label"):
                            updated_rec["label"] = _field_pseudonym(
                                "label", str(updated_rec["label"]), pseudo_key
                            )
                    if user_match and pseudo_key is not None:
                        updated_rec["created_by"] = _field_pseudonym(
                            "username", str(rec.get("created_by") or ""), pseudo_key
                        )
                    kept.append(updated_rec)
            if changed:
                if not kept and mode is EraseMode.delete:
                    await db.delete_confirmed(key)
                else:
                    await db.set(key, kept)
                (deleted if mode is EraseMode.delete else pseudonymized).append(key)
    except Exception:  # noqa: BLE001
        failed[key] = "Alert exception erasure failed"
    return deleted, pseudonymized, failed


async def _erase_wp_agent_records(
    subject: Subject, *, pseudo_key: bytes | None
) -> tuple[list[str], dict[str, str]]:
    from ...wp_agent import store as wp_agent_store

    if not subject.username:
        return [], {}
    substitute = (
        _field_pseudonym("username", subject.username, pseudo_key)
        if pseudo_key is not None
        else "deleted_user"
    )
    try:
        return await wp_agent_store.scrub_person(subject.username, substitute), {}
    except Exception:  # noqa: BLE001
        return [], {"wp_agent": "WordPress agent record erasure failed"}


async def export_subject(subject: Subject) -> dict[str, Any]:
    records = await _collect_user_export(subject) if subject.user_uuid else {}
    for key in sorted(subject.keys):
        if subject.user_uuid and key.startswith(("session:", "webauthn_credential:")):
            continue
        try:
            val = await _read_export_record(key)
        except Exception as exc:  # noqa: BLE001
            raise StorageError(
                "Subject export record read could not be confirmed"
            ) from exc
        if val is None:
            raise StorageError("Subject export changed during record collection")
        records[key] = _export_value(key, val) if subject.user_uuid else val

    subject_macs, subject_ips = await _subject_macs_and_ips(subject)
    ai_usage_records = await _collect_ai_usage_export(subject_ips)
    if ai_usage_records:
        records["ai_usage"] = ai_usage_records
    alert_exc_records = await _collect_alert_exceptions_export(subject, subject_macs)
    if alert_exc_records:
        records["alert_exceptions"] = alert_exc_records
    if subject.username:
        from ...wp_agent import store as wp_agent_store

        records.update(await wp_agent_store.person_records(subject.username))

    from ..security.crypto_utils import CryptoUtils
    from ..security.hkdf import HkdfInfo

    tag_key: bytes = CryptoUtils.derive_purpose_key(HkdfInfo.DSAR_EXPORT_INTEGRITY)
    payload_for_hash = json.dumps(records, sort_keys=True, default=str).encode("utf-8")
    digest = hmac.new(tag_key, payload_for_hash, hashlib.sha256).hexdigest()

    return {
        "schema_version": "2",
        "generated_at": datetime.now(UTC).isoformat(),
        "subject": {
            "mac": subject.mac,
            "device_uuid": subject.device_uuid,
            "cert_serial": subject.cert_serial,
            "user_uuid": subject.user_uuid,
            "username": subject.username,
            "email": subject.email,
        },
        "records": json.loads(payload_for_hash),
        "integrity": {
            "hmac_sha256": digest,
            "algorithm": "HMAC-SHA256",
            "key_derivation": f"hkdf-sha256:{HkdfInfo.DSAR_EXPORT_INTEGRITY.value}",
        },
    }


async def _read_export_record(key: str) -> Any:
    is_traffic_key = key.startswith(
        (DatabaseKeys.TRAFFIC_DEST_PREFIX, DatabaseKeys.TRAFFIC_FLOW_PREFIX)
    )
    backend = getattr(db, "redis_backend", None)
    if not is_traffic_key or backend is None:
        return await _read_structured_export_record(key)
    if not await db._should_attempt_redis() or backend.client is None:
        from ...core.config import IS_DEVELOPMENT, IS_WINDOWS

        if IS_DEVELOPMENT or IS_WINDOWS:
            return await _read_structured_export_record(key)
        raise StorageError("Redis traffic storage unavailable")
    client = backend.client
    kind = _redis_text(await client.type(key))
    if kind == "hash":
        return {
            _redis_text(field): _redis_text(value)
            for field, value in (await client.hgetall(key)).items()
        }
    if kind == "zset":
        return [
            [_redis_text(member), score]
            for member, score in await client.zrange(key, 0, -1, withscores=True)
        ]
    if kind in {"string", "none"}:
        return await _read_structured_export_record(key)
    raise DSARError("Unsupported traffic record type")


async def _read_structured_export_record(key: str) -> Any:
    fetch = getattr(db, "mget_confirmed_records", None)
    if fetch is None:
        return await db.get(key)
    (value,) = await fetch([key])
    return value


def _redis_text(value: str | bytes) -> str:
    return value.decode("utf-8") if isinstance(value, bytes) else value


_PII_FIELDS = {
    "username",
    "email",
    "ip_address",
    "user_agent",
    "device_id",
    "mac_address",
    "full_name",
    "hostname",
}


_PSEUDONYM_PREFIX = "pseudonym:v2:"
_PSEUDONYM_HEX_LENGTH = 32


def _pseudonym_key() -> bytes:
    from ..security.crypto_utils import CryptoUtils
    from ..security.hkdf import HkdfInfo

    return CryptoUtils.derive_purpose_key(HkdfInfo.DSAR_PSEUDONYM)


def _is_pseudonym(value: str) -> bool:
    tag = value.removeprefix(_PSEUDONYM_PREFIX)
    return (
        tag != value
        and len(tag) == _PSEUDONYM_HEX_LENGTH
        and all(char in hexdigits for char in tag)
    )


def _field_pseudonym(field: str, value: str, key: bytes) -> str:
    if field in {"username", "email"}:
        value = value.lower()
    digest = hmac.new(key, f"{field}\0{value}".encode(), hashlib.sha256).hexdigest()
    return f"{_PSEUDONYM_PREFIX}{digest[:_PSEUDONYM_HEX_LENGTH]}"


def _matches_profile_identity(field: str, value: str, observed: object) -> bool:
    if not isinstance(observed, str):
        return False
    if observed.lower() == value:
        return True
    if not observed.startswith("pseudonym:") or not observed.isascii():
        return False
    legacy = f"pseudonym:{hashlib.sha256(value.encode()).hexdigest()[:16]}"
    if hmac.compare_digest(observed, legacy):
        return True
    if not _is_pseudonym(observed):
        return False
    key = _pseudonym_key()
    return any(
        hmac.compare_digest(observed, _field_pseudonym(field, candidate, key))
        for candidate in (value, legacy)
    )


def _pseudonymize_value(value: dict[str, Any], *, key: bytes) -> dict[str, Any]:
    replacement = value.copy()
    for name in _PII_FIELDS.intersection(value):
        if not value[name]:
            continue
        text = str(value[name])
        if not _is_pseudonym(text):
            replacement[name] = _field_pseudonym(name, text, key)
    return replacement


async def erase_subject(
    subject: Subject, *, mode: EraseMode = EraseMode.delete
) -> dict[str, Any]:
    deleted: list[str] = []
    pseudonymized: list[str] = []
    failed: dict[str, str] = {}
    transform = None
    if mode is EraseMode.pseudonymize:
        transform = partial(_pseudonymize_value, key=_pseudonym_key())

    for key in sorted(subject.keys):
        try:
            if transform is None:
                if await db.delete_confirmed(key) is True:
                    deleted.append(key)
                else:
                    failed[key] = "Deletion could not be confirmed"
            else:
                result = await db.transform_existing_records(key, transform)
                if result is True:
                    pseudonymized.append(key)
                elif result is not None:
                    failed[key] = "Pseudonymization could not be confirmed"
        except Exception as exc:  # noqa: BLE001
            failed[key] = "Storage operation failed"
            logger.warning("DSAR erase failed (%s): %s", mode.value, type(exc).__name__)

    pseudo_key = _pseudonym_key() if mode is EraseMode.pseudonymize else None
    subject_macs, subject_ips = await _subject_macs_and_ips(subject)
    ai_del, ai_ps, ai_fail = await _erase_ai_usage(
        subject_ips, mode=mode, pseudo_key=pseudo_key
    )
    deleted.extend(ai_del)
    pseudonymized.extend(ai_ps)
    failed.update(ai_fail)
    ex_del, ex_ps, ex_fail = await _erase_alert_exceptions(
        subject, subject_macs, mode=mode, pseudo_key=pseudo_key
    )
    deleted.extend(ex_del)
    pseudonymized.extend(ex_ps)
    failed.update(ex_fail)
    wp_changed, wp_fail = await _erase_wp_agent_records(subject, pseudo_key=pseudo_key)
    (deleted if mode is EraseMode.delete else pseudonymized).extend(wp_changed)
    failed.update(wp_fail)

    file_deletion = (
        await _erase_user_files(subject.username) if mode is EraseMode.delete else None
    )
    file_failed = bool(
        file_deletion
        and (file_deletion.get("error") or file_deletion.get("failed_deletions"))
    )

    return {
        "schema_version": "1",
        "executed_at": datetime.now(UTC).isoformat(),
        "subject": {
            "mac": subject.mac,
            "device_uuid": subject.device_uuid,
            "cert_serial": subject.cert_serial,
            "user_uuid": subject.user_uuid,
            "username": subject.username,
            "email": subject.email,
        },
        "mode": mode.value,
        "deleted": deleted,
        "pseudonymized": pseudonymized,
        "failed": failed,
        "file_deletion": file_deletion,
        "complete": not failed and not file_failed,
    }


async def _erase_user_files(username: str | None) -> dict[str, Any] | None:
    if not isinstance(username, str) or not username.strip():
        return None

    try:
        from ..persistence.encrypted_file_backend import encrypted_file_backend

        return await encrypted_file_backend.delete_user_files(username)
    except Exception as exc:  # noqa: BLE001
        logger.warning("DSAR file deletion failed: %s", type(exc).__name__)
        return {"error": "File deletion could not be confirmed"}


async def record_audit(event_type: str, detail: dict[str, Any]) -> str:
    import uuid

    key = f"gdpr_audit:{uuid.uuid4()}"
    record = {
        "event_type": event_type,
        "timestamp": datetime.now(UTC).isoformat(),
        **detail,
    }
    try:
        await db.set(key, record)
    except Exception as e:
        logger.error("Failed to write gdpr_audit record: %s", e)
    return key
