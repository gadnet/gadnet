from __future__ import annotations

import time
from ipaddress import ip_address, ip_network
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)

_STRICTNESS: dict[str, dict[Any, int]] = {
    "enabled": {False: 0, True: 1},
    "cookie_banners": {"off": 0, "hide": 1, "reject": 2},
    "third_party_cookies": {"allow": 0, "block": 1},
    "allow_site_pause": {True: 0, False: 1},
}
_SCALARS = (
    "enabled",
    "cookie_banners",
    "third_party_cookies",
    "stealth",
    "allow_site_pause",
)
_SITE_LISTS = ("exempt_sites", "third_party_cookie_sites")

_zone_cache: tuple[float, Any] | None = None


async def _zone_inputs() -> tuple[dict[str, list[str]], dict[str, str]]:
    global _zone_cache
    from .gateway import inputs_ttl_seconds

    cached = _zone_cache
    if cached is not None and cached[0] > time.monotonic():
        return cached[1]
    try:
        from ..network.dns_filter.category_manager import category_manager

        zone_subnets, device_ips, _users = await category_manager._build_zone_inputs()
        value = (dict(zone_subnets), dict(device_ips))
    except Exception as e:
        logger.info(f"content blocking: zone inputs unavailable: {e}")
        value = ({}, {})
    _zone_cache = (time.monotonic() + inputs_ttl_seconds(), value)
    return value


def invalidate() -> None:
    global _zone_cache
    _zone_cache = None


def _place(
    client_ip: str | None,
    zone_subnets: dict[str, list[str]],
    device_ips: dict[str, str],
) -> tuple[set[str], set[str]]:
    if not client_ip:
        return set(), set()
    try:
        addr = ip_address(client_ip)
    except ValueError:
        return set(), set()
    zones: set[str] = set()
    for zid, subnets in zone_subnets.items():
        for subnet in subnets:
            try:
                if addr in ip_network(subnet, strict=False):
                    zones.add(zid)
            except ValueError:
                continue
    keys = {key for key, ip in device_ips.items() if ip == client_ip}
    return zones, keys


def _stricter(field: str, a: Any, b: Any) -> Any:
    order = _STRICTNESS.get(field)
    if order is None:
        return b
    return b if order.get(b, 0) > order.get(a, 0) else a


def _level(rules: list[Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for field in _SCALARS:
        for r in rules:
            value = getattr(r, field)
            if value is None:
                continue
            out[field] = (
                value if field not in out else _stricter(field, out[field], value)
            )
    for field in _SITE_LISTS:
        sites: list[str] = []
        for r in rules:
            sites.extend(getattr(r, field) or [])
        if sites:
            out[field] = list(dict.fromkeys(sites))
    return out


def _apply(current: dict[str, Any], level: dict[str, Any], locked: bool) -> None:
    for field in _SCALARS:
        if field not in level:
            continue
        value = level[field]
        if not locked:
            current[field] = value
        elif field in _STRICTNESS:
            current[field] = _stricter(field, current[field], value)
    if not locked:
        for field in _SITE_LISTS:
            if field in level:
                current[field] = list(dict.fromkeys(current[field] + level[field]))


async def effective_content_blocking(
    username: str, roles: list[str], client_ip: str | None = None, *, inputs: Any = None
) -> dict[str, Any]:
    from ..network.dns_filter.manager import dns_filter_manager
    from ..network.dns_filter.models import PolicyAssignmentScope
    from ..network.dns_filter.unbound_config_generator import zone_locks_for
    from .filter_lists import RESOURCES_ID
    from .policy import _scoped_inputs

    defaults = (await dns_filter_manager.get_settings()).content_blocking
    current: dict[str, Any] = {
        "enabled": defaults.enabled,
        "cookie_banners": defaults.cookie_banners,
        "third_party_cookies": defaults.third_party_cookies,
        "stealth": defaults.stealth,
        "allow_site_pause": defaults.allow_site_pause,
        "exempt_sites": list(defaults.exempt_sites),
        "third_party_cookie_sites": list(defaults.third_party_cookie_sites),
    }
    sources: list[str] = []
    try:
        _lists, policies, assignments = (
            inputs if inputs is not None else await _scoped_inputs()
        )
    except Exception as e:
        logger.info(f"content blocking: policies unavailable: {e}")
        policies, assignments = [], []

    zone_subnets, device_ips = await _zone_inputs()
    zones, devices = _place(client_ip, zone_subnets, device_ips)
    rules_by_policy = {
        p.policy_id: p.content_blocking
        for p in policies
        if p.enabled and getattr(p, "content_blocking", None) is not None
    }

    def exempt(a: Any) -> bool:
        return bool(
            devices & set(getattr(a, "excluded_device_uuids", None) or [])
        ) or a.exempts(None, username)

    person_locked, device_locked = zone_locks_for(
        zones, [a for a in assignments if not exempt(a)], None, {username}
    )

    def reaching(match: Any) -> list[Any]:
        found = []
        for a in assignments:
            if not a.enabled or a.policy_id not in rules_by_policy or not match(a):
                continue
            if exempt(a):
                continue
            found.append(a)
        found.sort(key=lambda a: str(a.policy_id))
        return found

    S = PolicyAssignmentScope
    levels = [
        ("everyone", reaching(lambda a: a.scope == S.ALL), False),
        ("zone", reaching(lambda a: a.scope == S.ZONE and a.zone_id in zones), False),
        (
            "device",
            reaching(lambda a: a.scope == S.DEVICE and a.device_uuid in devices),
            device_locked,
        ),
        (
            "role",
            reaching(lambda a: a.scope == S.ROLE and a.role in roles),
            person_locked,
        ),
        (
            "user",
            reaching(lambda a: a.scope == S.USER and a.username == username),
            person_locked,
        ),
    ]
    for name, found, locked in levels:
        if not found:
            continue
        _apply(current, _level([rules_by_policy[a.policy_id] for a in found]), locked)
        sources.append(name)

    lists = [i for i in defaults.lists if i != RESOURCES_ID]
    current["lists"] = lists + [RESOURCES_ID] if current["enabled"] and lists else []
    current["decided_by"] = sources
    return current
