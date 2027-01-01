from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime

from .remote_config import EXCLUDED_ZONES, resource_ports, safe_target


class RemoteRefused(ValueError):
    pass


def revision(record: dict) -> str:
    return hashlib.sha256(
        json.dumps(record, sort_keys=True, default=str).encode()
    ).hexdigest()


def admit(record, settings, session, user, device, router_addresses, now=None):
    now = now or datetime.now(UTC)
    if not settings.requested_enabled or not record.get("enabled"):
        raise RemoteRefused("disabled")
    if (
        not session
        or session.get("revoked")
        or not user
        or not user.get("is_active", True)
    ):
        raise RemoteRefused("identity_unavailable")
    username = session.get("username")
    uuid = str(user.get("uuid", ""))
    if (
        not uuid
        or session.get("user_uuid") != uuid
        or record.get("user_uuids", {}).get(username) != uuid
    ):
        raise RemoteRefused("person_not_allowed")
    expiry = record.get("expires_at")
    if expiry and datetime.fromisoformat(expiry) <= now:
        raise RemoteRefused("expired")
    binding = record.get("device_binding", {})
    if (
        not device
        or device.get("zone_id") in EXCLUDED_ZONES
        or any(
            device.get(k) != binding.get(k)
            for k in ("assignment_id", "assigned_at", "zone_id")
        )
        or device.get("device_mac") != record.get("device_mac")
    ):
        raise RemoteRefused("device_changed")
    address = device.get("current_ip")
    if not address or not safe_target(address, router_addresses):
        raise RemoteRefused("unsafe_target")
    return {
        "address": address,
        "port": record["port"],
        "ports": resource_ports(record),
        "revision": revision(record),
    }
