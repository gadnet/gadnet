from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import Any

from ..core.config import _get_system_value
from ..infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)

SEVERITY_RANK = {"critical": 0, "warning": 1, "info": 2}

_SETTINGS_UPDATES = "/admin/settings#updates"
_SETTINGS_MAINTENANCE = "/admin/settings#settings-maintenance"
_SETTINGS_PACKAGES = "/admin/settings#updates-packages-block"

Item = dict[str, Any]


def _item(id_: str, severity: str, href: str, **params: Any) -> Item:
    return {"id": id_, "severity": severity, "params": params, "href": href}


def _updates() -> list[Item]:
    from ..core.config import get_config
    from ..updates import state
    from .routes.updates import (
        _package_reboot_pending,
        _package_track_status,
        _reboot_status,
    )

    current = state.load(get_config().updates.STAGING_DIR)
    phase = current.phase_enum
    items: list[Item] = []
    if phase.needs_admin_attention:
        items.append(
            _item(
                "update_failed",
                "critical",
                _SETTINGS_UPDATES,
                version=current.target_version or current.available_version or "",
                rolled_back=phase.value == "rolled_back",
            )
        )
    elif phase.is_in_flight:
        items.append(
            _item(
                "update_installing",
                "info",
                _SETTINGS_UPDATES,
                version=current.target_version or "",
            )
        )
    packages = _package_track_status(current)
    if packages is not None and packages.needs_attention:
        items.append(
            _item(
                "packages_failed",
                "warning",
                _SETTINGS_PACKAGES,
                result=packages.last_result or "",
                error=(packages.last_error or "")[:200],
            )
        )

    reboot = _reboot_status()
    if reboot.get("reboot_pending"):
        items.append(
            _item(
                "reboot_pending",
                "warning",
                _SETTINGS_UPDATES,
                at=reboot.get("reboot_at"),
            )
        )
    elif _package_reboot_pending(current):
        items.append(_item("reboot_pending", "warning", _SETTINGS_UPDATES, at=None))

    if current.available_version and not phase.is_in_flight:
        security = (current.available_kind or "") == "security"
        items.append(
            _item(
                "update_available",
                "warning" if security else "info",
                _SETTINGS_UPDATES,
                version=current.available_version,
                security=security,
                scheduled=phase.value == "scheduled",
            )
        )
    return items


def _dns_filter() -> list[Item]:
    from ..infrastructure.notifications.alert_watch import dns_filter_failed_open

    if dns_filter_failed_open():
        return [_item("dns_failopen", "critical", "/admin/dns-filter")]
    return []


def _service_guard() -> list[Item] | None:
    from .routes.maintenance import _service_guard as guard_snapshot

    guard = guard_snapshot()
    if not guard.get("available"):
        return None
    items: list[Item] = []
    now = time.time()
    for name, info in sorted((guard.get("services") or {}).items()):
        if not isinstance(info, dict):
            continue
        action = info.get("action")
        if action in ("gave_up", "restart_failed"):
            items.append(
                _item("service_down", "critical", _SETTINGS_MAINTENANCE, service=name)
            )
            continue
        restarts = int(info.get("restarts_last_hour") or 0)
        last = info.get("last_restart") or 0
        if (
            action == "restarted"
            and restarts > 0
            and isinstance(last, int | float)
            and now - last < 3600
        ):
            items.append(
                _item(
                    "service_restarted",
                    "warning",
                    _SETTINGS_MAINTENANCE,
                    service=name,
                    count=restarts,
                )
            )
    reboots = guard.get("reboots") or []
    if reboots and now - int(reboots[-1].get("at") or 0) < 86400:
        items.append(
            _item(
                "guard_reboot",
                "warning",
                _SETTINGS_MAINTENANCE,
                at=int(reboots[-1]["at"]),
            )
        )
    return items


def _backups() -> list[Item] | None:
    from .routes.maintenance import _backups as backup_snapshot

    backups = backup_snapshot()
    if not backups.get("available"):
        return None
    items: list[Item] = []
    nightly = backups.get("nightly") or {}
    restore = backups.get("restore_test") or {}
    if nightly and nightly.get("ok") is False:
        items.append(_item("backup_failed", "warning", _SETTINGS_MAINTENANCE))
    elif nightly.get("at"):
        stale_hours = _get_system_value("DASHBOARD_BACKUP_STALE_HOURS", 48, int)
        age_h = (time.time() - float(nightly["at"])) / 3600
        if age_h > stale_hours:
            items.append(
                _item(
                    "backup_stale",
                    "warning",
                    _SETTINGS_MAINTENANCE,
                    days=max(1, int(age_h // 24)),
                )
            )
    if restore and restore.get("ok") is False:
        items.append(_item("restore_test_failed", "warning", _SETTINGS_MAINTENANCE))
    elif backups.get("restore_test_expected"):
        if not restore.get("at"):
            items.append(_item("restore_test_missing", "info", _SETTINGS_MAINTENANCE))
        else:
            stale_days = _get_system_value("DASHBOARD_RESTORE_TEST_STALE_DAYS", 10, int)
            age_d = (time.time() - float(restore["at"])) / 86400
            if age_d > stale_days:
                items.append(
                    _item(
                        "restore_test_stale",
                        "warning",
                        _SETTINGS_MAINTENANCE,
                        days=int(age_d),
                    )
                )
    items.extend(_offsite_backups(backups.get("offsite") or {}))
    return items


def _offsite_backups(offsite: dict[str, dict[str, Any]]) -> list[Item]:
    stale_hours = _get_system_value("DASHBOARD_BACKUP_STALE_HOURS", 48, int)
    grace_hours = _get_system_value("OFFSITE_BACKUP_ALERT_GRACE_HOURS", 3, int)
    failed: list[str] = []
    stale: list[tuple[str, int]] = []
    for channel, row in offsite.items():
        attempt = row.get("attempt") or {}
        if not row.get("configured") or not attempt.get("at"):
            continue
        succeeded = float((row.get("success") or {}).get("at") or 0)
        age_h = (time.time() - succeeded) / 3600
        if attempt.get("ok") is False and age_h > grace_hours:
            failed.append(channel.upper())
        elif succeeded and age_h > stale_hours:
            stale.append((channel.upper(), max(1, int(age_h // 24))))
    items: list[Item] = []
    if failed:
        items.append(
            _item(
                "offsite_backup_failed",
                "warning",
                _SETTINGS_MAINTENANCE,
                target=", ".join(failed),
            )
        )
    if stale:
        items.append(
            _item(
                "offsite_backup_stale",
                "warning",
                _SETTINGS_MAINTENANCE,
                target=", ".join(name for name, _days in stale),
                days=max(days for _name, days in stale),
            )
        )
    return items


async def _hardware() -> list[Item] | None:
    from ..monitoring.hardware_health import (
        hardware_alerts,
        read_cpu_temperature,
        read_throttled,
    )

    temperature = await asyncio.to_thread(read_cpu_temperature)
    throttle = await read_throttled()
    if temperature is None and throttle is None:
        return None
    items: list[Item] = []
    for alert in hardware_alerts(temperature, throttle):
        kind = alert["type"]
        severity = "critical" if alert["severity"] == "critical" else "warning"
        params: dict[str, Any] = {}
        if kind == "high_temperature" and temperature is not None:
            params["temperature"] = round(temperature)
        items.append(_item(kind, severity, _SETTINGS_MAINTENANCE, **params))
    return items


async def _guardian() -> list[Item]:
    from ..auth import guardian

    pending = await guardian.list_requests(status="pending")
    if not pending:
        return []
    first = pending[-1]
    return [
        _item(
            "guardian_requests",
            "warning",
            "/admin/users#guardian",
            count=len(pending),
            username=first.username,
            target=guardian.target_label(first),
        )
    ]


async def _ips() -> list[Item]:
    from ..network.firewall import FirewallAction, firewall_manager

    rules = await firewall_manager.get_active_rules()
    macs = {
        rule.source_mac
        for rule in rules
        if rule.created_by == "ips_enforcer"
        and rule.action == FirewallAction.DROP
        and rule.source_mac
    }
    if not macs:
        return []
    return [_item("ips_isolated", "warning", "/admin/anomaly", count=len(macs))]


def _certificates() -> list[Item] | None:
    from .routes.maintenance import listener_certificate_status

    certs = listener_certificate_status()
    if not certs.get("available"):
        return None
    items: list[Item] = []
    now = time.time()
    for name, expires in (certs.get("expires") or {}).items():
        if expires is None:
            continue
        days = int((expires - now) // 86400)
        if days <= 30:
            items.append(
                _item(
                    "cert_expiring",
                    "critical" if days <= 7 else "warning",
                    "/admin/certificates",
                    name=name,
                    days=max(days, 0),
                )
            )
    return items


async def _ports() -> list[Item]:
    from ..network.ports import service, wan_switch
    from ..network.ports.inventory import unsupported_adapters

    items: list[Item] = []
    record = await wan_switch.current()
    if record and not record.get("finished") and not record.get("confirmed"):
        items.append(
            _item(
                "wan_switch_pending",
                "critical",
                "/admin/ports",
                name=record.get("target_name") or "",
            )
        )
    data = await service.overview()
    waiting = [
        p["name"] for p in data["ports"] if p["role"] == "new" and not p["dismissed"]
    ]
    if waiting:
        items.append(
            _item(
                "ports_waiting",
                "warning",
                "/admin/ports",
                count=len(waiting),
                names=", ".join(waiting),
            )
        )
    adapters = await asyncio.to_thread(unsupported_adapters)
    if adapters:
        items.append(
            _item(
                "port_no_driver", "warning", "/admin/ports", usb_id=adapters[0].usb_id
            )
        )
    return items


_SOURCES: dict[str, Callable[[], Awaitable[list[Item] | None]]] = {
    "updates": lambda: asyncio.to_thread(_updates),
    "dns_filter": lambda: asyncio.to_thread(_dns_filter),
    "service_guard": lambda: asyncio.to_thread(_service_guard),
    "backups": lambda: asyncio.to_thread(_backups),
    "hardware": _hardware,
    "guardian": _guardian,
    "ips": _ips,
    "certificates": lambda: asyncio.to_thread(_certificates),
    "ports": _ports,
}


_SOURCE_ORDER = (
    "wan_switch_pending",
    "dns_failopen",
    "service_down",
    "update_failed",
    "under_voltage",
    "cert_expiring",
    "high_temperature",
    "ips_isolated",
    "guardian_requests",
    "reboot_pending",
    "service_restarted",
    "guard_reboot",
    "backup_failed",
    "backup_stale",
    "offsite_backup_failed",
    "offsite_backup_stale",
    "restore_test_failed",
    "restore_test_stale",
    "ports_waiting",
    "port_no_driver",
    "packages_failed",
    "throttled",
    "update_available",
    "update_installing",
    "restore_test_missing",
)
_ORDER_INDEX = {id_: i for i, id_ in enumerate(_SOURCE_ORDER)}


def _sort_key(item: Item) -> tuple[int, int]:
    return (
        SEVERITY_RANK.get(item["severity"], 9),
        _ORDER_INDEX.get(item["id"], len(_ORDER_INDEX)),
    )


async def build_attention_panel() -> dict[str, Any]:
    names = list(_SOURCES)
    results = await asyncio.gather(
        *(_SOURCES[name]() for name in names), return_exceptions=True
    )
    items: list[Item] = []
    sources: dict[str, str] = {}
    for name, result in zip(names, results, strict=True):
        if isinstance(result, BaseException):
            logger.debug("attention source %s failed: %s", name, result)
            sources[name] = "error"
            continue
        sources[name] = "absent" if result is None else "ok"
        items.extend(result or [])
    items.sort(key=_sort_key)
    return {"items": items, "sources": sources, "checked_at": time.time()}
