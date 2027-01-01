#!/usr/bin/env python3

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from api.i18n import _

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.config import (
    SystemConfigConflictError,
    _get_system_value,
    _set_system_value,
    _set_system_values,
    get_config,
)
from ...core.database import db
from ...core.exceptions import HTTPInternalError, HTTPValidationError
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.audit_logger import SETTINGS_SAVE_EVENT, audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced
from ...version import BACKEND_VERSION
from .settings_schema import (
    SECTION_LABELS,
    SECTION_ORDER,
    SECTION_TABS,
    SETTINGS_FIELDS,
    SectionId,
    SettingField,
    fields_for_section,
    get_field,
)

_logger = get_module_logger(__name__)


settings_router = APIRouter(
    prefix="/settings",
    tags=["Settings"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


class FieldDescriptor(BaseModel):

    key: str
    label: str
    description: str
    field_type: str
    current_value: Any
    default_value: Any
    choices: list[str] = Field(default_factory=list)
    requires_restart: bool = False
    min_value: int | None = None
    max_value: int | None = None
    group: str | None = None
    lock_for: str | None = None


class SectionDescriptor(BaseModel):
    id: str
    label: str
    description: str
    fields: list[FieldDescriptor]
    read_only: bool = False
    tab: str = "general"


class SectionsResponse(BaseModel):
    sections: list[SectionDescriptor]


class SettingsUpdateRequest(BaseModel):
    values: dict[str, Any]
    expected_values: dict[str, Any] | None = None


class SettingsUpdateResponse(BaseModel):
    section: str
    changed: list[str]
    unchanged: list[str]
    restart_required: bool
    hot_reloaded: list[str]


def _normalize_persisted_value(key: str, value: Any) -> Any:
    field = SETTINGS_FIELDS[key]
    if field.value_type is bool:
        return str(value).strip().lower() in {"true", "1", "yes", "on"}
    if field.section == "alerts":
        from ...infrastructure.notifications.alert_catalog import (
            ALERTS_BY_SETTING_KEY,
            _parse_level,
        )

        alert = ALERTS_BY_SETTING_KEY.get(key)
        if alert is not None:
            return _parse_level(str(value), alert)
    return _coerce_for_compare(field.validator(value), field.value_type)


def _read_live_value(field: SettingField) -> Any:
    if field.section == "alerts":
        from api.infrastructure.notifications.alert_catalog import (
            ALERTS_BY_SETTING_KEY,
            alert_level,
        )

        alert = ALERTS_BY_SETTING_KEY.get(field.key)
        if alert is not None:
            return alert_level(alert.id)
    return _get_system_value(field.key, field.default, field.value_type)


def _describe_field(field: SettingField) -> FieldDescriptor:
    return FieldDescriptor(
        key=field.key,
        label=_(field.label_key),
        description=_(field.description_key),
        field_type=field.field_type,
        current_value=_read_live_value(field),
        default_value=field.default,
        choices=list(field.choices),
        requires_restart=field.requires_restart,
        min_value=field.min_value,
        max_value=field.max_value,
        group=_(field.group) if field.group else None,
        lock_for=field.lock_for,
    )


def _format_capacity(d: dict[str, Any]) -> str:
    used = d.get("used_gb")
    total = d.get("total_gb")
    pct = d.get("usage_percent")
    if used is None or total is None:
        return _("Unknown")
    base = f"{used} / {total} GB"
    if pct is not None:
        base = f"{base} ({pct}%)"
    return base


def _read_board_model(fallback: str) -> str:
    try:
        with open("/proc/device-tree/model", "rb") as fh:
            raw = fh.read().decode("utf-8", "ignore").replace("\x00", "").strip()
            if raw:
                return raw
    except (OSError, ValueError):
        pass
    return fallback


def _localize_health_status(status: str) -> str:
    mapping = {
        "healthy": _("Healthy"),
        "degraded": _("Degraded"),
        "unhealthy": _("Unhealthy"),
        "unknown": _("Unknown"),
    }
    return mapping.get(status.lower(), status.title())


def _format_runtime_system_info(info: dict[str, Any]) -> list[tuple[str, str, Any]]:
    versions = info.get("versions", {}) or {}
    cpu = info.get("cpu", {}) or {}
    mem = info.get("memory", {}) or {}
    disk = info.get("disk", {}) or {}
    uptime = info.get("uptime", {}) or {}
    temp = info.get("cpu_temperature", {}) or {}

    cores = cpu.get("cores")
    cpu_usage = cpu.get("usage_percent")
    cpu_model = cpu.get("model") or _("Unknown")
    cpu_summary = cpu_model
    if cores is not None:
        cpu_summary = f"{cpu_summary} ×{cores}"
    if cpu_usage is not None:
        cpu_summary = f"{cpu_summary} ({cpu_usage}%)"

    temp_value = _("n/a")
    if temp.get("available") and temp.get("celsius") is not None:
        temp_value = f"{temp.get('celsius')} \u00b0C"

    return [
        ("MODEL", _("Model"), _read_board_model(cpu_model)),
        ("CPU", _("CPU"), cpu_summary),
        ("MEMORY", _("Memory"), _format_capacity(mem)),
        ("DISK", _("Disk"), _format_capacity(disk)),
        (
            "ALPINE_VERSION",
            _("Alpine version"),
            versions.get("alpine_version", _("Unknown")),
        ),
        (
            "KERNEL_VERSION",
            _("Kernel"),
            versions.get("kernel_version", _("Unknown")),
        ),
        (
            "APP_VERSION",
            _("GADNET version"),
            versions.get("app_version", BACKEND_VERSION),
        ),
        ("UPTIME", _("Uptime"), uptime.get("uptime_formatted", _("Unknown"))),
        ("BOOT_TIME", _("Booted"), uptime.get("boot_time", _("Unknown"))),
        ("CPU_TEMPERATURE", _("CPU temperature"), temp_value),
        ("HOSTNAME", _("Hostname"), info.get("hostname", _("Unknown"))),
    ]


async def _collect_system_info_fields() -> list[FieldDescriptor]:
    cfg = get_config()

    config_items: list[tuple[str, str, Any]] = [
        (
            "GADNET_HOSTNAME",
            _("Configured hostname"),
            _get_system_value("GADNET_HOSTNAME", "gadnet.lan"),
        ),
        (
            "ROUTER_IP",
            _("Router IP"),
            _get_system_value("ROUTER_IP", cfg.network.ROUTER_IP),
        ),
        (
            "NETWORK_MODE",
            _("Network mode"),
            _get_system_value("NETWORK_MODE", "auto"),
        ),
    ]

    items: list[tuple[str, str, Any]]
    try:
        from ...monitoring.system_info import system_info_collector

        info = await system_info_collector.get_system_info()
        items = _format_runtime_system_info(info)
        items.extend(config_items)

        try:
            from ...monitoring.dashboard_health import dashboard_health_checker

            health = await dashboard_health_checker.get_all_health_checks()
            status_raw = str(health.get("overall_status", "unknown"))
            items.append(("HEALTH", _("Health"), _localize_health_status(status_raw)))
        except Exception as exc:  # pragma: no cover
            _logger.warning("system_info: health verdict unavailable: %s", exc)
    except Exception as exc:
        _logger.warning(
            "system_info: rich collector unavailable, using thin fallback: %s", exc
        )
        import platform

        items = [
            ("APP_VERSION", _("GADNET version"), BACKEND_VERSION),
            (
                "PLATFORM",
                _("Platform"),
                f"{platform.system()} {platform.release()} ({platform.machine()})",
            ),
            ("PYTHON_VERSION", _("Python version"), platform.python_version()),
            *config_items,
        ]

    return [
        FieldDescriptor(
            key=key,
            label=label,
            description=_("Read-only system information."),
            field_type="string",
            current_value=value,
            default_value=value,
            requires_restart=False,
        )
        for key, label, value in items
    ]


async def _build_section_descriptor(section: SectionId) -> SectionDescriptor:
    labels = SECTION_LABELS[section]
    if section == "system_info":
        fields = await _collect_system_info_fields()
        return SectionDescriptor(
            id=section,
            label=_(labels["label"]),
            description=_(labels["description"]),
            fields=fields,
            read_only=True,
            tab=SECTION_TABS[section],
        )
    fields = [_describe_field(f) for f in fields_for_section(section)]
    return SectionDescriptor(
        id=section,
        label=_(labels["label"]),
        description=_(labels["description"]),
        fields=fields,
        read_only=False,
        tab=SECTION_TABS[section],
    )


@settings_router.get("/network-diagnostics", responses=ADMIN_RESPONSES)
async def network_diagnostics(
    _current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    from ...monitoring.network_diagnostics import get_network_diagnostics

    return await get_network_diagnostics()


@settings_router.get(
    "/sections",
    response_model=SectionsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List every settings section with current values",
)
async def list_sections(
    _current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    sections = [await _build_section_descriptor(s) for s in SECTION_ORDER]
    return {"sections": [s.model_dump() for s in sections]}


@settings_router.get(
    "/{section}",
    response_model=SectionDescriptor,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get a single section with current values",
)
async def get_section(
    section: str,
    _current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    if section not in SECTION_ORDER:
        raise HTTPValidationError(detail=_("Unknown settings section."))
    descriptor = await _build_section_descriptor(section)
    return descriptor.model_dump()


@settings_router.put(
    "/{section}",
    response_model=SettingsUpdateResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Persist a batch of values to system.conf with audit + lbu commit",
)
async def update_section(
    section: str,
    payload: SettingsUpdateRequest,
    http_request: Request = None,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    if section not in SECTION_ORDER:
        raise HTTPValidationError(detail=_("Unknown settings section."))
    if section == "system_info":
        raise HTTPValidationError(detail=_("This section is read-only."))

    raw_values = payload.values or {}
    if not raw_values:
        return {
            "section": section,
            "changed": [],
            "unchanged": [],
            "restart_required": False,
            "hot_reloaded": [],
        }

    if "TRAFFIC_ACCT_PRESET" in raw_values:
        await _enforce_forensic_step_up(
            current_user.username,
            raw_values,
            http_request,
            expected_values=payload.expected_values,
        )

    validated, expected = _validate_settings_values(
        section, raw_values, payload.expected_values
    )
    batch, unchanged, before_after = _settings_changes(validated, expected)
    _persist_settings_batch(batch, expected)
    changed = list(batch)
    hot_reloaded: list[str] = []
    restart_required = False

    if changed:
        await _apply_settings_side_effects(
            section, current_user.username, batch, before_after
        )
        hot_reloaded = await _publish_settings_changes(batch)
        restart_required = await _record_settings_update(
            section, current_user.username, changed, before_after, hot_reloaded
        )

    return {
        "section": section,
        "changed": changed,
        "unchanged": unchanged,
        "restart_required": restart_required,
        "hot_reloaded": hot_reloaded,
    }


def _validate_settings_values(
    section: str, raw_values: dict[str, Any], expected_values: dict[str, Any] | None
) -> tuple[dict[str, str], dict[str, Any]]:
    unknown_keys: list[str] = []
    out_of_section: list[str] = []
    section_keys = {f.key for f in fields_for_section(section)}
    for key in raw_values:
        field = get_field(key)
        if field is None:
            unknown_keys.append(key)
        elif key not in section_keys:
            out_of_section.append(key)
    if unknown_keys:
        raise HTTPValidationError(
            detail=_("Unknown keys rejected: %(keys)s.")
            % {"keys": ", ".join(sorted(unknown_keys))},
        )
    if out_of_section:
        raise HTTPValidationError(
            detail=_("Keys do not belong to section %(section)s: %(keys)s.")
            % {
                "section": section,
                "keys": ", ".join(sorted(out_of_section)),
            },
        )

    if expected_values is not None and set(expected_values) != set(raw_values):
        raise HTTPValidationError(
            detail="Expected values must match the submitted setting keys.",
        )

    validated: dict[str, str] = {}
    expected: dict[str, Any] = {}
    errors: dict[str, str] = {}
    for key, raw_value in raw_values.items():
        field = SETTINGS_FIELDS[key]
        try:
            validated[key] = field.validator(raw_value)
            if expected_values is not None and key in expected_values:
                expected[key] = _coerce_for_compare(
                    field.validator(expected_values[key]), field.value_type
                )
        except ValueError as exc:
            errors[key] = str(exc)
    if errors:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "message": _("One or more values failed validation."),
                "field_errors": errors,
            },
        )
    return validated, expected


def _settings_changes(
    validated: dict[str, str], expected: dict[str, Any]
) -> tuple[dict[str, str], list[str], dict[str, dict[str, Any]]]:
    before_after: dict[str, dict[str, Any]] = {}
    changed: list[str] = []
    unchanged: list[str] = []
    for key, new_str in validated.items():
        field = SETTINGS_FIELDS[key]
        old_typed = expected[key] if key in expected else _read_live_value(field)
        new_typed = _coerce_for_compare(new_str, field.value_type)
        if old_typed == new_typed:
            unchanged.append(key)
            continue
        before_after[key] = {"before": old_typed, "after": new_typed}
        changed.append(key)
    return {key: validated[key] for key in changed}, unchanged, before_after


def _persist_settings_batch(batch: dict[str, str], expected: dict[str, Any]) -> None:
    try:
        if not expected:
            if batch:
                _set_system_values(batch)
        else:
            _set_system_values(
                batch,
                expected_values=expected,
                default_values={key: SETTINGS_FIELDS[key].default for key in expected},
                normalize_value=_normalize_persisted_value,
            )
    except SystemConfigConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "message": str(exc),
                "conflicting_keys": exc.keys,
            },
        ) from exc
    except (FileNotFoundError, OSError) as exc:
        _logger.error("settings: batch persist failed: %r", exc)
        raise HTTPInternalError(
            detail=_("Failed to persist settings to system.conf."),
        ) from exc


async def _apply_settings_side_effects(
    section: str,
    username: str,
    validated: dict[str, str],
    before_after: dict[str, dict[str, Any]],
) -> None:
    if "SNI_MODE" in validated:
        get_config().security.SNI_MODE = validated["SNI_MODE"]

    if "FAMILY_DNS_ENABLED" in validated:
        from api.updates.family_dns_sync import request_sync

        request_sync()

    if "TRAFFIC_ACCT_MODE" in validated:
        from ...core.config_hot_reload import apply_traffic_acct_mode_live

        apply_traffic_acct_mode_live(validated["TRAFFIC_ACCT_MODE"])

    if "TRAFFIC_ACCT_PRESET" in validated:
        await _apply_forensic_preset_side_effects(
            username,
            old_preset=str(before_after["TRAFFIC_ACCT_PRESET"]["before"]),
            new_preset=str(before_after["TRAFFIC_ACCT_PRESET"]["after"]),
        )

    if "TRAFFIC_ACCT_MODE" in validated:
        from ...core.config_hot_reload import _kick_traffic_poll_job

        try:
            from api.network.traffic_accounting.aggregator import CACHE_KEY_PREFIX

            await db.delete_pattern(f"{CACHE_KEY_PREFIX}*")
        except Exception as exc:  # noqa: BLE001
            _logger.warning("settings: traffic cache invalidation failed: %r", exc)
        _kick_traffic_poll_job()

    if section == "notifications":
        try:
            from api.browser.events import notify_browser_policy_dirty

            notify_browser_policy_dirty(None, reason="notification settings")
        except Exception as exc:  # noqa: BLE001
            _logger.warning("settings: browser policy nudge failed: %r", exc)

    if section == "alerts":
        from api.infrastructure.notifications.alert_catalog import invalidate_cache

        invalidate_cache()


async def _publish_settings_changes(batch: dict[str, str]) -> list[str]:
    notifications = [
        (key, channel, value)
        for key, value in batch.items()
        if (channel := SETTINGS_FIELDS[key].hot_reload_channel)
    ]
    if not notifications:
        return []
    try:
        client = getattr(getattr(db, "redis_backend", None), "client", None)
        if client is None or not await db._should_attempt_redis():
            return []
    except Exception as exc:  # noqa: BLE001
        _logger.warning("settings: hot-reload availability check failed: %r", exc)
        return []

    hot_reloaded: list[str] = []
    for key, channel, value in notifications:
        try:
            if await client.publish(channel, value) > 0:
                hot_reloaded.append(key)
        except Exception as exc:  # noqa: BLE001
            _logger.warning(
                "settings: hot-reload notification failed for %s on %s: %r",
                key,
                channel,
                exc,
            )
    return hot_reloaded


async def _record_settings_update(
    section: str,
    username: str,
    changed: list[str],
    before_after: dict[str, dict[str, Any]],
    hot_reloaded: list[str],
) -> bool:
    try:
        schedule_lbu_commit_debounced(reason=f"settings:{section}")
    except Exception as exc:  # noqa: BLE001
        _logger.warning("settings: lbu_debounce scheduling failed: %r", exc)

    notified = set(hot_reloaded)
    restart_required = any(
        SETTINGS_FIELDS[key].requires_restart
        or (SETTINGS_FIELDS[key].hot_reload_channel is not None and key not in notified)
        for key in changed
    )
    try:
        await audit_logger.log_security_event(
            event_type=SETTINGS_SAVE_EVENT,
            username=username,
            details={
                "section": section,
                "changed_keys": changed,
                "diff": before_after,
                "hot_reloaded": hot_reloaded,
                "restart_required": restart_required,
                "actor": "admin_panel",
            },
            severity="high",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("settings: audit emit failed: %r", exc)

    return restart_required


async def _enforce_forensic_step_up(
    username: str,
    raw_values: dict[str, Any],
    http_request: Request | None = None,
    *,
    expected_values: dict[str, Any] | None = None,
) -> None:
    requested = str(raw_values.get("TRAFFIC_ACCT_PRESET", "")).strip().lower()
    current = _get_system_value("TRAFFIC_ACCT_PRESET", "standard")
    expected = (expected_values or {}).get("TRAFFIC_ACCT_PRESET", current)
    if requested == current and requested == str(expected).strip().lower():
        return

    from ...auth.fresh_proof import has_fresh_proof

    if http_request is None or not await has_fresh_proof(
        http_request, username, allow_tls=False
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "message": _(
                    "Fresh WebAuthn verification (within 5 minutes) is "
                    "required to change the traffic-accounting preset."
                ),
                "step_up_required": True,
                "return_to": "/admin/settings/privacy",
            },
        )


async def _apply_forensic_preset_side_effects(
    username: str, *, old_preset: str, new_preset: str
) -> None:
    from datetime import UTC, datetime

    try:
        if new_preset == "forensic":
            _set_system_value(
                "TRAFFIC_ACCT_FORENSIC_CONSENT_TS",
                datetime.now(UTC).isoformat(),
            )
            _set_system_value("TRAFFIC_ACCT_FORENSIC_CONSENT_ADMIN", username)
        elif old_preset == "forensic":
            _set_system_value("TRAFFIC_ACCT_FORENSIC_CONSENT_TS", "")
            _set_system_value("TRAFFIC_ACCT_FORENSIC_CONSENT_ADMIN", "")
    except (FileNotFoundError, OSError) as exc:
        _logger.warning("forensic consent trail write failed: %r", exc)

    event_type = (
        "privacy.forensic_mode_enabled"
        if new_preset == "forensic"
        else (
            "privacy.forensic_mode_disabled"
            if old_preset == "forensic"
            else "privacy.preset_changed"
        )
    )
    try:
        await audit_logger.log_security_event(
            event_type=event_type,
            username=username,
            details={
                "prev_preset": old_preset,
                "new_preset": new_preset,
            },
            severity="high",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("%s audit emit failed: %r", event_type, exc)


def _coerce_for_compare(value: str, value_type: type) -> Any:
    if value_type is bool:
        return value.strip().lower() in {"true", "1", "yes"}
    if value_type is int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return value
    return value


__all__ = ["settings_router"]
