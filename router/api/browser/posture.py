from __future__ import annotations

import asyncio
import re
import time
from collections import Counter
from datetime import UTC, date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator

from ..core.config import _get_system_value
from ..core.database import db
from .schemas import PostureRequirements

PREFIX = "browser:posture:report:"
SELECTION_KEY = "browser:posture:selection"
DEVICE_PREFIX = "browser:posture:devices:"
_selection_lock = asyncio.Lock()
_UNKNOWN_REPORT = {
    "status": "unknown",
    "compliant": False,
    "source": "paired_app_report",
}


def posture_device_selector(value: str) -> str | None:
    from ..network.connection_rule_scope import canonical_mac

    mac = canonical_mac(value).lower()
    return mac if re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac) else None


class PostureSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    users: list[str] = Field(default_factory=list, max_length=512)
    devices: list[str] = Field(default_factory=list, max_length=512)

    @field_validator("devices")
    @classmethod
    def canonical_devices(cls, values: list[str]) -> list[str]:
        normal = [value.lower().replace("-", ":") for value in values]
        if any(
            not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", value)
            for value in normal
        ):
            raise ValueError("Invalid device selector")
        return sorted(set(normal))


async def selection(*, confirmed: bool = False) -> PostureSelection:
    if confirmed:
        (raw,) = await db.mget_confirmed_records([SELECTION_KEY])
    else:
        raw = await db.get(SELECTION_KEY)
    return PostureSelection() if raw is None else PostureSelection.model_validate(raw)


async def select_target(
    scope: Literal["user", "device"], target: str, required: bool
) -> None:
    async with _selection_lock:
        current = await selection()
        values = current.users if scope == "user" else current.devices
        values = sorted(
            (set(values) | {target}) if required else (set(values) - {target})
        )
        setattr(current, "users" if scope == "user" else "devices", values)
        current = PostureSelection.model_validate(current.model_dump())
        await db.set(SELECTION_KEY, current.model_dump())
    from .events import notify_browser_policy_dirty

    notify_browser_policy_dirty(reason="device posture requirements changed")


async def device_mac_for_ip(ip: str | None) -> str | None:
    if not ip:
        return None
    from ..network.zones.manager import zone_manager

    firewall = getattr(zone_manager, "firewall_service", None)
    if firewall is None:
        return None
    try:
        leases = await firewall.lease_ips_by_mac()
        matched = [mac.lower() for mac, address in leases.items() if address == ip]
        if len(matched) == 1:
            return matched[0]
        if ":" in ip:
            from ..network.connection_rule_scope import read_ipv6_neighbors

            matched = [
                mac
                for mac, addresses in (await read_ipv6_neighbors()).items()
                if ip in addresses
            ]
            if len(matched) == 1:
                return matched[0].lower()
    except Exception:
        return None
    return None


class PostureReport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal[1] = 1
    platform: Literal["windows", "android"]
    app_version: str = Field(min_length=1, max_length=40, pattern=r"^[0-9A-Za-z.+_-]+$")
    os_version: str = Field(
        min_length=1, max_length=80, pattern=r"^[0-9A-Za-z.() _+-]+$"
    )
    windows_build: int | None = Field(default=None, strict=True, ge=1, le=999999999)
    security_patch: date | None = None
    defender_active: StrictBool | None = None
    firewall_enabled: StrictBool | None = None
    disk_encrypted: StrictBool | None = None
    screen_lock: StrictBool | None = None


def _number(name: str, default: int, low: int, high: int) -> int:
    try:
        return max(low, min(high, int(str(_get_system_value(name, str(default))))))
    except (ValueError, TypeError):
        return default


def _flag(name: str, default: bool = False) -> bool:
    raw = str(_get_system_value(name, str(default))).lower()
    if raw in {"true", "1", "yes", "on"}:
        return True
    if raw in {"false", "0", "no", "off"}:
        return False
    return default


def policy() -> PostureRequirements:
    return {
        "max_age_seconds": _number("BROWSER_POSTURE_MAX_AGE_SECONDS", 300, 180, 3600),
        "min_windows_build": _number(
            "BROWSER_POSTURE_MIN_WINDOWS_BUILD", 0, 0, 999999999
        ),
        "max_android_patch_days": _number(
            "BROWSER_POSTURE_MAX_ANDROID_PATCH_DAYS", 90, 1, 730
        ),
        "require_defender": _flag("BROWSER_POSTURE_REQUIRE_DEFENDER", True),
        "require_firewall": _flag("BROWSER_POSTURE_REQUIRE_FIREWALL", True),
        "require_disk_encryption": _flag("BROWSER_POSTURE_REQUIRE_DISK_ENCRYPTION"),
        "require_screen_lock": _flag("BROWSER_POSTURE_REQUIRE_SCREEN_LOCK", True),
    }


def evaluate(
    report: PostureReport,
    requirements: PostureRequirements,
    *,
    today: date | None = None,
) -> list[str]:
    failed: list[str] = []
    if report.platform == "windows":
        for field, required in (
            ("defender_active", requirements["require_defender"]),
            ("firewall_enabled", requirements["require_firewall"]),
        ):
            if required and getattr(report, field) is not True:
                failed.append(field)
        minimum = requirements["min_windows_build"]
        if minimum and (report.windows_build is None or report.windows_build < minimum):
            failed.append("windows_build")
    else:
        if requirements["require_screen_lock"] and report.screen_lock is not True:
            failed.append("screen_lock")
        age = (
            ((today or datetime.now(UTC).date()) - report.security_patch).days
            if report.security_patch
            else -1
        )
        if age < 0 or age > requirements["max_android_patch_days"]:
            failed.append("security_patch")
    if requirements["require_disk_encryption"] and report.disk_encrypted is not True:
        failed.append("disk_encrypted")
    return failed


async def record(
    session: dict, report: PostureReport, *, ip: str | None = None
) -> dict:
    mac = await device_mac_for_ip(ip)
    if mac:
        await db.sadd(DEVICE_PREFIX + session["session_id"], mac)
    row = {
        "session_id": session["session_id"],
        "user_uuid": session["user_uuid"],
        "key_thumbprint": session["key_thumbprint"],
        "received_at": time.time(),
        "report": report.model_dump(mode="json"),
    }
    await db.set(
        PREFIX + session["session_id"], row, expire=policy()["max_age_seconds"]
    )
    return await status(session["session_id"], session=session)


def _report_status(
    row: object, requirements: PostureRequirements, *, session: dict | None
) -> dict:
    try:
        if row is None:
            return {**_UNKNOWN_REPORT, "reasons": ["missing_report"]}
        if not isinstance(row, dict):
            return {**_UNKNOWN_REPORT, "reasons": ["report_unavailable"]}
        age = time.time() - float(row["received_at"])
        if not 0 <= age <= requirements["max_age_seconds"]:
            return {**_UNKNOWN_REPORT, "status": "stale", "reasons": ["expired_report"]}
        if session is not None and (
            not isinstance(session.get("key_thumbprint"), str)
            or not session["key_thumbprint"]
            or any(
                row.get(key) != session.get(key)
                for key in ("session_id", "user_uuid", "key_thumbprint")
            )
        ):
            return {**_UNKNOWN_REPORT, "reasons": ["identity_changed"]}
        report = PostureReport.model_validate(row["report"])
        reasons = evaluate(report, requirements)
        return {
            **_UNKNOWN_REPORT,
            "status": "noncompliant" if reasons else "compliant",
            "compliant": not reasons,
            "reasons": reasons,
            "age_seconds": int(age),
            "report": report.model_dump(mode="json"),
        }
    except Exception:
        return {**_UNKNOWN_REPORT, "reasons": ["report_unavailable"]}


async def status(session_id: str, *, session: dict | None = None) -> dict:
    requirements = policy()
    try:
        row = await db.get(PREFIX + session_id)
    except Exception:
        return {**_UNKNOWN_REPORT, "reasons": ["report_unavailable"]}
    return _report_status(row, requirements, session=session)


async def indexed_report_counts(
    username: str, user_uuid: str, requirements: PostureRequirements
) -> Counter[str]:
    from .store import indexed_browser_session_batches

    counts: Counter[str] = Counter()
    async for sessions in indexed_browser_session_batches(username, user_uuid):
        rows = await db.mget_primary(
            [PREFIX + session["session_id"] for session, _seen in sessions]
        )
        for row, (session, _seen) in zip(rows, sessions, strict=True):
            report = _report_status(row, requirements, session=session)
            counts[report["status"]] += 1
    return counts


async def allows(session_id: str, *, ip: str | None = None) -> bool:
    from . import store

    try:
        chosen = await selection()
        if not chosen.users and not chosen.devices:
            return True
        session = await store.get_session(session_id)
        if (
            not session
            or session.get("revoked")
            or not await store.session_identity_is_active(session)
        ):
            return False
        required = await required_for(session, ip=ip, chosen=chosen)
        if required is None:
            return False
        if required is False:
            return True
        return bool((await status(session_id, session=session))["compliant"])
    except Exception:
        return False


async def required_for(
    session: dict, *, ip: str | None = None, chosen: PostureSelection | None = None
) -> bool | None:
    chosen = chosen if chosen is not None else await selection()
    if session.get("user_uuid") in chosen.users:
        return True
    if not chosen.devices:
        return False
    bound = {str(session.get("device_mac") or "").lower()}
    known = await db.smembers(DEVICE_PREFIX + session["session_id"]) or ()
    bound.update(
        (value.decode() if isinstance(value, bytes) else str(value)).lower()
        for value in known
    )
    mac = await device_mac_for_ip(ip)
    if mac:
        bound.add(mac)
    if not any(bound):
        return None
    return bool(bound.intersection(chosen.devices))
