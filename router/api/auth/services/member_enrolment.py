#!/usr/bin/env python3

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from ...core.config import _get_system_value
from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from ..security_lock import account_lock

_logger = get_module_logger(__name__)

_TOKEN_PREFIX = "member_enrol:"
_BY_USER_PREFIX = "member_enrol_by_user:"
_CHILD_BY_USER_PREFIX = "member_enrol_child_by_user:"
_CLAIM_PREFIX = "member_enrol_claim:"
_CLAIM_TTL_SECONDS = 120
_DIGEST = re.compile(r"[0-9a-f]{64}")


ADMIN_ZONE_ID = "admin"


class EnrolmentRefused(ValueError):
    pass


def enrol_ttl_seconds() -> int:
    try:
        value = int(_get_system_value("MEMBER_ENROL_TTL_SECONDS", 900, int))
    except (TypeError, ValueError):
        value = 900
    return max(60, min(value, 7 * 24 * 3600))


def admin_device_enrol_ttl_seconds() -> int:
    try:
        value = int(_get_system_value("ADMIN_DEVICE_ENROL_TTL_SECONDS", 600, int))
    except (TypeError, ValueError):
        value = 600
    return max(60, min(value, 1800))


def guided_enrol_url(token: str) -> str:
    from ...onboarding.hosting import onboarding_http_url

    return f"{onboarding_http_url('/')}#enrol={token}"


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def enrol_url(token: str) -> str:
    hostname = str(_get_system_value("GADNET_HOSTNAME", "gadnet.lan"))
    port = _get_system_value("BROWSER_API_PORT", "8445")
    return f"https://{hostname}:{port}/auth/enrol/{token}"


def _refusal(
    row: dict[str, Any] | None, record: dict[str, Any] | None = None
) -> str | None:
    if not row:
        return "user_not_found"
    if not row.get("is_active", True):
        return "user_disabled"
    is_admin = "admin" in (row.get("roles") or [])
    if is_admin_device_link(record):
        return None if is_admin else "not_admin"
    if is_admin:
        return "admin_account"
    if is_child_pairing_link(record):
        from ..roles.seed import CHILD_SLUG

        if CHILD_SLUG not in (row.get("policy_roles") or []):
            return "not_child"
    return None


def is_child_pairing_link(record: dict[str, Any] | None) -> bool:
    return bool(record and record.get("kind") == "child_pairing")


def is_admin_device_link(record: dict[str, Any] | None) -> bool:
    return bool(
        record and record.get("bound_mac") and not is_child_pairing_link(record)
    )


async def has_active_passkey(username: str) -> bool:
    from ..webauthn import webauthn_manager

    return any(
        credential.is_active
        for credential in await webauthn_manager.get_user_credentials(username)
    )


async def issue(username: str, issued_by: str) -> tuple[str, datetime]:
    async with account_lock(username):
        row = await db.get_user_by_username(username)
        reason = _refusal(row)
        if reason:
            raise EnrolmentRefused(reason)
        assert row is not None
        return await _store(row, username, issued_by, enrol_ttl_seconds(), {})


async def issue_for_admin_device(
    username: str, mac: str, issued_by: str, device_name: str = ""
) -> tuple[str, datetime]:
    bound = normalise_mac(mac)
    async with account_lock(username):
        row = await db.get_user_by_username(username)
        if not bound:
            raise EnrolmentRefused("bad_mac")
        reason = _refusal(row, {"bound_mac": bound})
        if reason:
            raise EnrolmentRefused(reason)
        assert row is not None
        return await _store(
            row,
            username,
            issued_by,
            admin_device_enrol_ttl_seconds(),
            {
                "kind": "admin_device",
                "bound_mac": bound,
                "device_name": str(device_name or "")[:64],
            },
        )


async def issue_child_passkey_setup(
    session: dict[str, Any], client_ip: str
) -> str | None:
    from ...browser.posture import device_mac_for_ip

    username = str(session["username"])
    bound = normalise_mac(await device_mac_for_ip(client_ip))
    if not bound or not _matches_pairing_device(session, bound):
        return None
    extra = {
        "kind": "child_pairing",
        "bound_mac": bound,
        "pairing_session_id": session["session_id"],
    }
    async with account_lock(username):
        row = await db.get_user_by_username(username)
        if _refusal(row, extra):
            return None
        assert row is not None
        uuid = row.get("uuid") or username
        if session.get("user_uuid") != uuid or not await _owns_device(
            username, uuid, bound
        ):
            return None
        if await has_active_passkey(username):
            return None
        token, _ = await _store(
            row, username, "guardian_code", enrol_ttl_seconds(), extra
        )
        return enrol_url(token)


def _matches_pairing_device(session: dict[str, Any], mac: str) -> bool:
    recorded = session.get("device_mac")
    return not recorded or normalise_mac(recorded) == mac


async def _owns_device(username: str, uuid: str, mac: str) -> bool:
    from ...devices import device_ownership_manager

    return await device_ownership_manager.get_device_owner(mac) == (username, uuid)


async def _store(
    row: dict[str, Any],
    username: str,
    issued_by: str,
    ttl: int,
    extra: dict[str, Any],
) -> tuple[str, datetime]:
    user_uuid = row.get("uuid") or username
    token = secrets.token_urlsafe(32)
    digest = token_hash(token)
    expires_at = datetime.now(UTC) + timedelta(seconds=ttl)

    pointer_prefix = _pointer_prefix(extra)
    previous = await _pointer_digest(user_uuid, pointer_prefix)
    if previous and previous != digest:
        await db.delete(f"{_TOKEN_PREFIX}{previous}")

    await db.set(
        f"{_TOKEN_PREFIX}{digest}",
        {
            "username": row.get("username") or username,
            "uuid": user_uuid,
            "issued_by": issued_by,
            "issued_at": datetime.now(UTC).isoformat(),
            "expires_at": expires_at.isoformat(),
            **extra,
        },
        expire=ttl,
    )
    await db.set(f"{pointer_prefix}{user_uuid}", {"digest": digest}, expire=ttl)
    _logger.info(
        "%s enrolment link issued for %s by %s (ttl=%ss)",
        extra.get("kind") or "member",
        username,
        issued_by,
        ttl,
    )
    return token, expires_at


async def resolve(token: str) -> dict[str, Any] | None:
    if not token or len(token) > 256:
        return None
    record = await db.get(f"{_TOKEN_PREFIX}{token_hash(token)}")
    if not isinstance(record, dict):
        return None
    row = await db.get_user_by_username(record.get("username", ""))
    if _refusal(row, record):
        return None
    assert row is not None
    if (row.get("uuid") or row.get("username")) != record.get("uuid"):
        return None
    if await _pointer_digest(
        str(record.get("uuid")), _pointer_prefix(record)
    ) != token_hash(token):
        return None
    return {**record, "user": row}


async def observe_member_links(account: dict[str, Any]) -> list[dict[str, Any]]:
    username = account["username"]
    identity = account.get("uuid") or username
    pointers = [
        f"{prefix}{identity}" for prefix in (_BY_USER_PREFIX, _CHILD_BY_USER_PREFIX)
    ]
    initial = await db.mget_confirmed_records(pointers)
    if not any(value is not None for value in initial):
        return []
    active = []
    for index, value in enumerate(initial):
        if value is None:
            continue
        digest = _decode_pointer(value)
        if digest is None or not _DIGEST.fullmatch(digest):
            raise ValueError("Invalid passkey enrolment pointer")
        active.append((index, digest))
    records = await db.mget_confirmed_records(
        pointers
        + [f"{_TOKEN_PREFIX}{digest}" for _, digest in active]
        + [f"{_CLAIM_PREFIX}{digest}" for _, digest in active]
    )
    if records[: len(pointers)] != initial:
        raise ValueError("Passkey enrolment pointers changed during observation")
    now = datetime.now(UTC)
    links = []
    link_rows = records[len(pointers) : len(pointers) + len(active)]
    claims = records[len(pointers) + len(active) :]
    for (index, _), record, claim in zip(active, link_rows, claims, strict=True):
        if record is None:
            continue
        if (
            not isinstance(record, dict)
            or record.get("username") != username
            or record.get("uuid") != identity
            or is_child_pairing_link(record) != (index == 1)
        ):
            raise ValueError("Passkey enrolment record does not match the account")
        if _refusal(account, record):
            continue
        timestamp = record.get("expires_at")
        if not isinstance(timestamp, str):
            raise ValueError("Passkey enrolment expiry is unavailable")
        expiry = datetime.fromisoformat(timestamp)
        if expiry.tzinfo is None:
            raise ValueError("Passkey enrolment expiry has no timezone")
        if expiry > now:
            links.append(
                {
                    "kind": "child_pairing" if index == 1 else "admin_issued",
                    "expires_at": expiry.astimezone(UTC).isoformat(),
                    "registration_in_progress": claim is not None,
                }
            )
    return links


async def claim(token: str) -> dict[str, Any] | None:
    digest = token_hash(token)
    claimed = await db.set_nx(
        f"{_CLAIM_PREFIX}{digest}", "1", expire=_CLAIM_TTL_SECONDS
    )
    if not claimed:
        return None
    resolved = await resolve(token)
    if resolved is None:
        await release(token)
        return None
    return resolved


async def finish(token: str, resolved: dict[str, Any]) -> None:
    digest = token_hash(token)
    await db.delete(f"{_TOKEN_PREFIX}{digest}")
    pointer_prefix = _pointer_prefix(resolved)
    if await _pointer_digest(str(resolved.get("uuid")), pointer_prefix) == digest:
        await db.delete(f"{pointer_prefix}{resolved.get('uuid')}")


async def account_state(resolved: dict[str, Any]) -> str:
    row = await db.get_user_by_username(str(resolved.get("username") or ""))
    if not row:
        return "missing"
    if (row.get("uuid") or row.get("username")) != resolved.get("uuid"):
        return "replaced"
    if _refusal(row, resolved):
        return "refused"
    return "ok"


async def release(token: str) -> None:
    await db.delete(f"{_CLAIM_PREFIX}{token_hash(token)}")


async def revoke_for_user(user_uuid: str, *, strict: bool = False) -> None:
    for prefix in (_BY_USER_PREFIX, _CHILD_BY_USER_PREFIX):
        digest = await _pointer_digest(user_uuid, prefix)
        if digest:
            await db.delete(f"{_TOKEN_PREFIX}{digest}")
            if strict and await db.get(f"{_TOKEN_PREFIX}{digest}") is not None:
                raise RuntimeError("Passkey enrolment token withdrawal incomplete")
        await db.delete(f"{prefix}{user_uuid}")
        if strict and await _pointer_digest(user_uuid, prefix):
            raise RuntimeError("Passkey enrolment pointer withdrawal incomplete")


async def revoke_admin_device_link(username: str, *, strict: bool = False) -> bool:
    try:
        row = await db.get_user_by_username(username)
        user_uuid = (row or {}).get("uuid") or username
        digest = await _pointer_digest(str(user_uuid))
        if not digest:
            return False
        record = await db.get(f"{_TOKEN_PREFIX}{digest}")
        if not is_admin_device_link(record if isinstance(record, dict) else None):
            return False
        await revoke_for_user(str(user_uuid), strict=strict)
        return True
    except Exception as exc:  # noqa: BLE001
        _logger.warning("admin device link revoke failed for %s: %s", username, exc)
        if strict:
            raise RuntimeError("Admin device link withdrawal incomplete") from exc
        return False


def normalise_mac(mac: Any) -> str | None:
    from ...core.database_keys import DatabaseKeys

    try:
        return DatabaseKeys.normalize_mac_for_key(str(mac)) or None
    except (ValueError, TypeError, AttributeError):
        return None


async def check_device_binding(resolved: dict[str, Any], client_ip: str) -> str | None:
    bound = resolved.get("bound_mac")
    if is_child_pairing_link(resolved):
        return (
            await _check_child_device(resolved, client_ip, bound)
            if bound
            else "not_owned"
        )
    if not bound:
        return None
    try:
        devices = await admin_device_facts(str(resolved.get("username") or ""))
    except Exception as exc:  # noqa: BLE001
        _logger.warning("admin device enrolment: device facts unreadable: %s", exc)
        return "lookup_failed"
    device = next((d for d in devices if d.get("mac") == bound), None)
    if device is None:
        return "not_owned"
    if not device.get("ip") or device.get("ip") != client_ip:
        return "wrong_device"
    if device.get("zone") != ADMIN_ZONE_ID:
        return "not_admin_zone"
    return None


async def _check_child_device(
    resolved: dict[str, Any], client_ip: str, bound: str
) -> str | None:
    from ...browser.posture import device_mac_for_ip
    from ...browser.store import get_session

    if normalise_mac(await device_mac_for_ip(client_ip)) != bound:
        return "wrong_device"
    username = str(resolved["username"])
    uuid = str(resolved["uuid"])
    if not await _owns_device(username, uuid, bound):
        return "not_owned"
    session = await get_session(str(resolved["pairing_session_id"]), with_seen=False)
    if (
        not session
        or session.get("revoked")
        or session.get("user_uuid") != uuid
        or session.get("username") != username
        or not _matches_pairing_device(session, bound)
    ):
        return "pairing_ended"
    return None


async def admin_device_facts(
    username: str, current_ip: str | None = None
) -> list[dict[str, Any]]:
    from ..member.overview import devices_summary
    from ..models import User

    row = await db.get_user_by_username(username)
    if not row:
        return []
    data = dict(row)
    data.setdefault("full_name", data.get("username"))
    data.setdefault("email", f"{data.get('username')}@gadnet.local")
    data.setdefault("hashed_password", "")
    summary = await devices_summary(User(**data), current_ip, [], [])
    return [d for d in summary.get("devices") or [] if d.get("owned")]


def _pointer_prefix(record: dict[str, Any]) -> str:
    return _CHILD_BY_USER_PREFIX if is_child_pairing_link(record) else _BY_USER_PREFIX


async def _pointer_digest(user_uuid: str, prefix: str = _BY_USER_PREFIX) -> str | None:
    return _decode_pointer(await db.get(f"{prefix}{user_uuid}"))


def _decode_pointer(value: Any) -> str | None:
    if isinstance(value, dict):
        value = value.get("digest")
    return value if isinstance(value, str) and value else None
