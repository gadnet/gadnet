#!/usr/bin/env python3

from __future__ import annotations

import asyncio
from collections.abc import Awaitable
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...infrastructure.logging.logger_factory import get_module_logger
from ..models import User

_logger = get_module_logger(__name__)

T = TypeVar("T")

NAME_DISCLOSURE_ROLES = frozenset({"admin", "operator"})


def _unavailable() -> dict[str, Any]:
    return {"available": False}


async def _guard(name: str, coro: Awaitable[T], default: T) -> T:
    try:
        return await coro
    except Exception as exc:  # noqa: BLE001
        _logger.warning("member overview: %s unavailable: %s", name, exc)
        return default


def _parse_dt(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str) and value:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _iso(value: Any) -> str | None:
    dt = _parse_dt(value)
    return dt.isoformat() if dt else None


def _norm_mac(mac: Any) -> str | None:
    try:
        return DatabaseKeys.normalize_mac_for_key(str(mac))
    except (ValueError, TypeError, AttributeError):
        return None


def may_see_names(viewer: User) -> bool:
    return bool(NAME_DISCLOSURE_ROLES & set(viewer.roles or []))


async def _session_records() -> list[dict[str, Any]]:
    from ..user_context.auth import user_context_authenticator

    records = await user_context_authenticator.get_active_session_records()
    return [
        r for r in records or [] if isinstance(r, dict) and r.get("is_active", True)
    ]


async def _leases() -> dict[str, str]:
    from ...network.zones.manager import zone_manager

    firewall = zone_manager.firewall_service
    if firewall is None:
        return {}
    leases = await firewall.lease_ips_by_mac()
    out: dict[str, str] = {}
    for mac, ip in leases.items():
        norm = _norm_mac(mac)
        if norm and ip:
            out.setdefault(norm, str(ip))
    return out


async def _assignments() -> dict[str, dict[str, Any]]:
    from ...network.zones.manager import zone_manager

    service = zone_manager.device_service
    if service is None:
        return {}
    out: dict[str, dict[str, Any]] = {}
    for zone_id, zone in list(zone_manager.zones.items()):
        for d in await service.get_zone_devices(zone_id):
            mac = _norm_mac(getattr(d, "device_mac", None))
            if not mac or not getattr(d, "is_active", True):
                continue
            out.setdefault(
                mac,
                {
                    "zone_id": zone_id,
                    "zone_name": getattr(zone, "name", None) or zone_id,
                    "browser_only": bool(getattr(d, "browser_only", False)),
                },
            )
    return out


def _row_names(row: Any, user: User) -> bool:
    if not isinstance(row, dict):
        return False
    owner_uuid = row.get("owner_uuid")
    if owner_uuid:
        return bool(user.uuid) and owner_uuid == user.uuid
    return row.get("owner") == user.username


async def _owned_macs(user: User) -> list[str]:
    from ...devices.ownership import device_ownership_manager

    macs: list[str] = []
    for mac in await device_ownership_manager.get_user_devices(user.username):
        norm = _norm_mac(mac)
        if norm and norm not in macs:
            macs.append(norm)
    prefix = device_ownership_manager.ownership_key_prefix
    async for key in db.scan_iter(match=f"{prefix}*"):
        row = await db.get(key)
        if _row_names(row, user):
            norm = _norm_mac(key[len(prefix) :])
            if norm and norm not in macs:
                macs.append(norm)
    return macs


def _online_cutoff(now: datetime) -> datetime:
    from ...core.config import get_config

    try:
        minutes = int(get_config().network.DEVICE_ONLINE_FRESHNESS_MINUTES)
    except Exception:  # noqa: BLE001
        minutes = 30
    return now - timedelta(minutes=minutes)


def _browser_fresh(last_seen_at: Any, now: datetime) -> bool:
    from ...browser.store import browser_address_max_age_seconds

    seen = _parse_dt(last_seen_at)
    return (
        bool(seen) and (now - seen).total_seconds() <= browser_address_max_age_seconds()
    )


async def _passkeys(user: User) -> list[dict[str, Any]]:
    creds = await db.get(f"user_webauthn_creds:{user.uuid}")
    if not isinstance(creds, list):
        creds = await db.get(f"user_webauthn_creds:{user.username}")
    out: list[dict[str, Any]] = []
    for cred in creds if isinstance(creds, list) else []:
        if not isinstance(cred, dict) or cred.get("is_active") is False:
            continue
        last_used = cred.get("last_used")
        cred_id = cred.get("credential_id")
        if cred_id:
            try:
                detail = await db.get(f"webauthn_credential:{cred_id}")
            except Exception as exc:  # noqa: BLE001
                _logger.debug("passkey %s detail unreadable: %s", cred_id, exc)
                detail = None
            if isinstance(detail, dict) and detail.get("last_used"):
                last_used = detail["last_used"]
        out.append(
            {
                "name": cred.get("device_name") or cred.get("name") or "",
                "created_at": _iso(cred.get("created_at")),
                "last_used": _iso(last_used),
            }
        )
    return out


async def account_summary(user: User) -> dict[str, Any]:
    from ...browser.member_cert import list_member_certificates
    from ..roles import role_store

    roles: list[dict[str, Any]] = []
    for slug in user.policy_roles:
        role = await role_store.get_role(slug)
        roles.append(
            {
                "slug": slug,
                "name": role.name if role else slug,
                "description": role.description if role else "",
            }
        )

    restrictions: dict[str, Any] | None = None
    if user.policy_roles:
        merged = await role_store.defaults_for(list(user.policy_roles))
        session = merged.session_policy
        restrictions = {
            "browser_mode": merged.browser_mode,
            "browser_only_default": merged.browser_only_default,
            "guardian_ask": merged.guardian_ask,
            "session_hours": (
                round(session.timeout_minutes / 60, 1)
                if session and session.timeout_minutes
                else None
            ),
            "has_schedule": bool(
                session and (session.schedule or session.calendar_restrictions)
            ),
        }

    passkeys = await _guard("passkeys", _passkeys(user), [])
    certificates = await _guard(
        "member certificates", list_member_certificates(user.username), []
    )
    last_used = max((p["last_used"] for p in passkeys if p["last_used"]), default=None)
    return {
        "available": True,
        "username": user.username,
        "display_name": user.full_name or user.username,
        "access_roles": list(user.roles or []),
        "created_at": _iso(user.created_at),
        "roles": roles,
        "restrictions": restrictions,
        "passkeys": passkeys,
        "last_passkey_use": last_used,
        "certificates": certificates,
    }


def _session_view(
    record: dict[str, Any], viewer: User, names: dict[str, str]
) -> dict[str, Any]:
    mine = record.get("username") == viewer.username
    view: dict[str, Any] = {
        "mine": mine,
        "zone": record.get("zone"),
        "login_time": _iso(record.get("login_time")),
        "expires_at": _iso(record.get("expires_at")),
    }
    if mine:
        view["device_mac"] = record.get("device_mac")
    elif may_see_names(viewer):
        other = str(record.get("username") or "")
        view["who"] = names.get(other) or other
    return view


async def _display_names(usernames: set[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for name in usernames:
        try:
            row = await db.get_user_by_username(name)
        except Exception:  # noqa: BLE001
            row = None
        out[name] = (row or {}).get("full_name") or name
    return out


async def devices_summary(
    viewer: User,
    current_ip: str | None,
    sessions: list[dict[str, Any]],
    browsers: list[dict[str, Any]],
) -> dict[str, Any]:
    from ...devices.identity import build_identity
    from ...devices.manager import DeviceManager

    now = datetime.now(UTC)
    owned = await _owned_macs(viewer)
    leases = await _guard("leases", _leases(), {})
    assignments = await _guard("zone assignments", _assignments(), {})
    here_mac = (
        next((mac for mac, ip in reversed(leases.items()) if ip == current_ip), None)
        if current_ip
        else None
    )

    macs = list(owned)
    if here_mac and here_mac not in macs:
        macs.append(here_mac)
    keys = [DatabaseKeys.device_info_key(m) for m in macs] + [
        DatabaseKeys.device_key(m) for m in macs
    ]
    rows = await db.mget(keys) if keys else []
    rows = list(rows) + [None] * (len(keys) - len(rows))

    sessions_by_mac: dict[str, list[dict[str, Any]]] = {}
    for record in sessions:
        mac = _norm_mac(record.get("device_mac"))
        if mac:
            sessions_by_mac.setdefault(mac, []).append(record)
    names: dict[str, str] = {}
    if may_see_names(viewer):
        others = {
            str(record.get("username"))
            for mac in macs
            for record in sessions_by_mac.get(mac, [])
            if record.get("username") != viewer.username
        }
        if others:
            names = await _display_names(others)

    live_browser_ips = {
        b.get("last_seen_ip")
        for b in browsers
        if b.get("last_seen_ip") and _browser_fresh(b.get("last_seen_at"), now)
    }
    cutoff = _online_cutoff(now)

    def card(idx: int, mac: str) -> dict[str, Any]:
        info = rows[idx] if isinstance(rows[idx], dict) else {}
        custom = rows[len(macs) + idx]
        ip = leases.get(mac)
        browser_active = bool(ip) and ip in live_browser_ips
        identity = build_identity(mac, info, custom, ip=ip)
        assignment = assignments.get(mac) or {}
        return {
            "mac": mac,
            "name": identity.name,
            "icon": identity.icon,
            "device_type": identity.device_type,
            "vendor": identity.vendor,
            "ip": ip,
            "zone": assignment.get("zone_id") or identity.zone,
            "zone_name": assignment.get("zone_name") or identity.zone,
            "browser_only": bool(assignment.get("browser_only")),
            "online": DeviceManager.is_recently_seen(info, cutoff) or browser_active,
            "last_seen": _iso(info.get("last_seen")),
            "this_device": bool(current_ip) and ip == current_ip,
            "browser_active": browser_active,
        }

    devices: list[dict[str, Any]] = []
    this_device: dict[str, Any] | None = None
    for idx, mac in enumerate(macs):
        view = card(idx, mac)
        view["sessions"] = [
            _session_view(r, viewer, names) for r in sessions_by_mac.get(mac, [])
        ]
        if mac in owned:
            view["owned"] = True
            devices.append(view)
        if mac == here_mac:
            this_device = {**view, "owned": mac in owned}
            if mac not in owned:
                this_device["sessions"] = [s for s in view["sessions"] if s["mine"]]
    devices.sort(
        key=lambda d: (not d["this_device"], not d["online"], d["name"].lower())
    )

    if this_device is None and current_ip:
        this_device = {
            "ip": current_ip,
            "name": None,
            "owned": False,
            "browser_active": current_ip in live_browser_ips,
            "sessions": [],
        }

    elsewhere = [
        _session_view(r, viewer, names)
        for r in sessions
        if r.get("username") == viewer.username
        and _norm_mac(r.get("device_mac")) not in owned
    ]
    return {
        "available": True,
        "devices": devices,
        "this_device": this_device,
        "sessions_elsewhere": elsewhere,
    }


def _browser_view(
    record: dict[str, Any], current_ip: str | None, now: datetime
) -> dict[str, Any]:
    fresh = _browser_fresh(record.get("last_seen_at"), now)
    return {
        "device_label": record.get("device_label") or "",
        "key_protection": record.get("key_protection"),
        "created_at": _iso(record.get("created_at")),
        "last_seen_at": _iso(record.get("last_seen_at")),
        "online": fresh,
        "on_this_device": fresh
        and bool(current_ip)
        and record.get("last_seen_ip") == current_ip,
    }


def summarise_policy(snapshot: dict[str, Any] | None) -> dict[str, Any]:
    if not snapshot:
        return _unavailable()
    rules = snapshot.get("domain_rules") or {}
    lists = snapshot.get("domain_lists") or []
    defaults = snapshot.get("role_defaults") or {}
    blocking = snapshot.get("content_blocking") or {}
    gateway = snapshot.get("gateway") or {}
    return {
        "available": True,
        "safe_search": bool(snapshot.get("safe_search")),
        "blocked_categories": list(snapshot.get("blocked_categories") or []),
        "keywords": len(snapshot.get("keywords") or []),
        "url_patterns": len(snapshot.get("url_patterns") or []),
        "youtube": len(snapshot.get("youtube_channels") or [])
        + len(snapshot.get("youtube_videos") or []),
        "social_handles": len(snapshot.get("social_handles") or []),
        "blocked_sites": len(rules.get("block") or [])
        + sum(len(lst.get("block") or []) for lst in lists),
        "allowed_sites": len(rules.get("allow") or [])
        + sum(len(lst.get("allow") or []) for lst in lists),
        "lists": sorted(
            {str(lst.get("name")) for lst in lists if lst.get("name")}
            | {
                str(lst.get("name"))
                for lst in snapshot.get("home_only_lists") or []
                if lst.get("name")
            }
        ),
        "exceptions": len(snapshot.get("exceptions") or []),
        "browser_mode": defaults.get("browser_mode"),
        "guardian_ask": defaults.get("guardian_ask"),
        "block_page_style": defaults.get("block_page_style"),
        "gateway": bool(gateway.get("enabled")),
        "content_blocking": {
            "enabled": bool(blocking.get("enabled")),
            "cookie_banners": blocking.get("cookie_banners"),
            "third_party_cookies": blocking.get("third_party_cookies"),
        },
    }


async def browser_sessions(username: str) -> list[dict[str, Any]]:
    from ...browser import store

    return await store.list_sessions(username)


async def browser_summary(
    user: User, current_ip: str | None, records: list[dict[str, Any]]
) -> dict[str, Any]:
    from ...browser.policy import effective_policy_for_user

    now = datetime.now(UTC)
    browsers = [_browser_view(r, current_ip, now) for r in records]
    policy = await _guard(
        "browser policy", effective_policy_for_user(user.username, current_ip), None
    )
    return {
        "available": True,
        "paired": browsers,
        "browser_here": any(b["on_this_device"] for b in browsers),
        "policy": summarise_policy(policy),
    }


_LAN_REASONS = frozenset({"offline", "disabled", "expired", "unknown"})


async def lan_resources(user: User) -> dict[str, Any]:
    from ...browser.remote_admission import snapshot
    from ...browser.remote_config import get_settings, list_resources
    from ...browser.remote_policy import RemoteRefused, admit
    from ...devices.identity import resolve_identities

    settings = await get_settings()
    mine = [
        r
        for r in await list_resources()
        if isinstance(r, dict) and user.username in (r.get("users") or [])
    ]
    if not mine:
        return {
            "available": True,
            "enabled": bool(settings.requested_enabled),
            "items": [],
        }

    try:
        inputs = await snapshot()
    except LookupError:
        inputs = None
    identities = await resolve_identities(r.get("device_mac", "") for r in mine)
    row = await db.get_user_by_username(user.username)
    session = {"username": user.username, "user_uuid": user.uuid, "revoked": False}

    items = []
    for record in mine:
        mac = str(record.get("device_mac") or "").lower()
        identity = identities.get(_norm_mac(mac) or "")
        reason: str | None = None
        if inputs is None:
            reason = "unknown"
        else:
            device = next(
                (d for d in inputs.candidates if d["device_mac"] == mac), None
            )
            lease = inputs.leases.get(mac)
            if not device or not lease or lease != device.get("current_ip"):
                reason = "offline"
            else:
                try:
                    admit(
                        record, settings, session, row, device, inputs.router_addresses
                    )
                except (RemoteRefused, ValueError, TypeError) as exc:
                    code = str(exc) if isinstance(exc, RemoteRefused) else ""
                    reason = code if code in _LAN_REASONS else "unavailable"
        items.append(
            {
                "label": record.get("label") or "",
                "service": record.get("service"),
                "port": record.get("port"),
                "device": identity.name if identity else None,
                "icon": identity.icon if identity else None,
                "expires_at": _iso(record.get("expires_at")),
                "available": reason is None,
                "reason": reason,
            }
        )
    items.sort(key=lambda i: (not i["available"], str(i["label"]).lower()))
    return {
        "available": True,
        "enabled": bool(settings.requested_enabled),
        "items": items,
    }


def install_links(client_ip: str | None, user_agent: str | None) -> dict[str, Any]:
    from ...onboarding.client_apps import latest_apps
    from ...onboarding.hosting import download_refused_for, onboarding_https_url
    from ...onboarding.routes import detect_platform, setup_payload, setup_uri

    platform = detect_platform(user_agent)
    if download_refused_for(client_ip):
        return {"available": True, "refused": True, "platform": platform}
    apps = {}
    for name, entry in latest_apps().items():
        filename = entry.get("filename")
        if not filename:
            continue
        apps[name] = {
            "version": entry.get("version"),
            "size": entry.get("size"),
            "url": onboarding_https_url(f"/apps/{name}/{filename}"),
        }
    return {
        "available": True,
        "refused": False,
        "platform": platform,
        "apps": apps,
        "onboarding_url": onboarding_https_url("/"),
        "setup_uri": setup_uri(setup_payload()),
    }


async def me_overview(
    user: User, current_ip: str | None
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    from .. import guardian

    sessions, browsers = await asyncio.gather(
        _guard("network sign-ins", _session_records(), []),
        _guard("paired browsers", browser_sessions(user.username), []),
    )
    account, devices, grants = await asyncio.gather(
        _guard("account", account_summary(user), _unavailable()),
        _guard(
            "devices",
            devices_summary(user, current_ip, sessions, browsers),
            _unavailable(),
        ),
        _guard("guardian grants", guardian.grants_for(user.username), []),
    )
    return account, devices, grants


async def browser_overview(
    user: User, current_ip: str | None, user_agent: str | None
) -> dict[str, Any]:
    records = await _guard("paired browsers", browser_sessions(user.username), [])
    browser, resources, install = await asyncio.gather(
        _guard("browser", browser_summary(user, current_ip, records), _unavailable()),
        _guard("lan resources", lan_resources(user), _unavailable()),
        _guard(
            "installers",
            asyncio.to_thread(install_links, current_ip, user_agent),
            _unavailable(),
        ),
    )
    return {"browser": browser, "lan_resources": resources, "install": install}
