from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import TYPE_CHECKING, Any

from ..auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock
from ..core.config import get_config
from ..infrastructure.logging.audit_logger import audit_logger
from ..infrastructure.logging.logger_factory import get_module_logger

if TYPE_CHECKING:
    from ..network.firewall import FirewallManager
    from ..network.zones import ZoneManager
    from .anomaly_detector import AnomalyAlert

_logger = get_module_logger(__name__)

IPS_ISOLATION_PREFIX = "ips_isolation:"

IPS_ADMIN_GRACE_PREFIX = "ips_admin_grace:"

_IPS_RECONCILE_LOCK_KEY = "ips:reconcile:lock"
_IPS_RECONCILE_LOCK_TTL = 120
_IPS_MUTATION_LOCK = IPS_MUTATION_LOCK_KEY

IPS_ENFORCER_ACTOR = "ips_enforcer"


def _isolation_row_ttl(duration_hours: int) -> int:
    return max(60, duration_hours * 3600 + 300)


@asynccontextmanager
async def _isolation_mutation_guard() -> AsyncIterator[bool]:
    acquired = False
    try:
        async with security_lock(_IPS_MUTATION_LOCK):
            acquired = True
            yield True
    except Exception as error:
        if acquired:
            raise
        _logger.warning("IPS mutation lock unavailable: %s", error)
        yield False


@asynccontextmanager
async def admin_zone_mutation_guard() -> AsyncIterator[None]:
    async with _isolation_mutation_guard() as acquired:
        if not acquired:
            raise RuntimeError("IPS mutation lock unavailable")
        yield


async def _notify(
    *,
    event_key: str,
    title: str,
    body: str,
    severity: str = "high",
    cooldown_seconds: int | None = 0,
    alert_id: str = "ips_threat",
) -> int:
    try:
        from ..core.database import db
        from ..infrastructure.notifications.dispatch import notify_threat

        return await notify_threat(
            db,
            event_key=event_key,
            notification_type="security",
            title=title,
            body=body,
            severity=severity,
            cooldown_seconds=cooldown_seconds,
            alert_id=alert_id,
            url="/admin/anomaly",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"IPS: threat notification failed ({event_key}): {exc}")
        return 0


class EnforcementMode(str, Enum):

    OFF = "off"
    DRY_RUN = "dry_run"
    AUTO = "auto"


@dataclass
class EnforcementDecision:

    mode: EnforcementMode
    reason: str
    target_mac: str | None = None
    target_ip: str | None = None
    target_domain: str | None = None


@dataclass(frozen=True, slots=True)
class _IsolationTarget:

    mac: str
    prior_zone: str | None
    duration_hours: int


@dataclass(frozen=True, slots=True)
class _IsolationOutcome:

    move_succeeded: bool
    drop_succeeded: bool
    rolled_back: bool
    expires_at: datetime


async def _notify_detection(
    alert: AnomalyAlert,
    decision: EnforcementDecision,
    *,
    reason: str | None = None,
    mac: str | None = None,
    severity: str | None = None,
) -> int:
    from ..i18n import _
    from .alert_exceptions import is_informational
    from .alert_message import device_label, evidence_summary, notification_key

    if is_informational(alert):
        return 0

    reason = reason or decision.reason
    admin_alert_id = (alert.metadata or {}).get("admin_alert_id")
    mac = mac or decision.target_mac
    label = await device_label(alert, mac, decision.target_ip)
    if decision.target_domain:
        label += _(", domain %(domain)s") % {"domain": decision.target_domain}
    if reason.startswith("no_corroboration"):
        explanation = _(
            "Not blocked: the statistical finding has no independent rule "
            "confirmation. Review it before treating it as an attack."
        )
    elif reason == "admin_device_protected":
        explanation = _(
            "Not blocked: admin-device protection prevents locking you out of the router."
        )
    elif reason == "advisory_signal" and admin_alert_id == "admin_access_dropped":
        explanation = _(
            "The firewall already denied these connections. No device isolation was applied."
        )
    elif reason == "advisory_signal":
        explanation = _(
            "Not blocked: this signal only reports. Check whether the device "
            "should hold a long connection to a network it has never used."
        )
    elif reason == "admin_authorized_recently":
        explanation = _(
            "Not blocked: you approved this device recently; the approval grace "
            "period is active."
        )
    else:
        explanation = _(
            "Enforcement is in dry-run (observation mode), so nothing was blocked."
        )
    unconfirmed_ml = (
        alert.source == "tier2_ml" and not _has_tier1_corroboration(alert)
    ) or _is_advisory(alert)
    title = (
        _("Repeated connections blocked at the admin listener")
        if admin_alert_id == "admin_access_dropped"
        else (
            _("Unusual network activity (not blocked)")
            if unconfirmed_ml
            else _("Threat detected (not blocked)")
        )
    )
    return await _notify(
        event_key=notification_key(
            alert, reason, mac, decision.target_ip, decision.target_domain
        ),
        title=title,
        body=f"{label}. {evidence_summary(alert)}. {explanation}",
        severity=(
            "critical"
            if _enum_value(alert.severity) == "critical"
            else severity or _enum_value(alert.severity)
        ),
        cooldown_seconds=None,
        alert_id=(
            admin_alert_id
            if isinstance(admin_alert_id, str) and admin_alert_id
            else "ips_threat"
        ),
    )


def _enum_value(obj: Any) -> str:
    return obj.value if hasattr(obj, "value") else str(obj)


def _extract_targets(
    alert: AnomalyAlert,
) -> tuple[str | None, str | None, str | None]:
    md = alert.metadata or {}
    event = md.get("event") if isinstance(md.get("event"), dict) else {}
    mac = md.get("source_mac") or event.get("source_mac") or event.get("mac_address")
    ip = md.get("source_ip") or event.get("source_ip") or event.get("ip_address")
    domain = (
        md.get("source_domain") or event.get("registered_domain") or event.get("domain")
    )
    return mac, ip, domain


def _is_deviceless_alert(alert: AnomalyAlert) -> bool:
    md = alert.metadata or {}
    event = md.get("event") if isinstance(md.get("event"), dict) else {}
    return event.get("event_type") == "metric" or event.get("zone") == "management"


def _has_tier1_corroboration(alert: AnomalyAlert) -> bool:
    md = alert.metadata or {}
    return bool(md.get("tier1_confirmation", False))


def _is_advisory(alert: AnomalyAlert) -> bool:
    md = alert.metadata or {}
    return bool(md.get("enforcement_advisory", False))


def should_auto_enforce(alert: AnomalyAlert) -> EnforcementDecision:
    from .anomaly_detector import AnomalySeverity

    cfg = get_config().security
    mode_str = (getattr(cfg, "IPS_ENFORCEMENT_MODE", "dry_run") or "dry_run").lower()
    try:
        global_mode = EnforcementMode(mode_str)
    except ValueError:
        global_mode = EnforcementMode.DRY_RUN

    mac, ip, domain = _extract_targets(alert)

    if global_mode is EnforcementMode.OFF:
        return EnforcementDecision(EnforcementMode.OFF, "global=off", mac, ip, domain)

    if _is_advisory(alert):
        return EnforcementDecision(
            EnforcementMode.DRY_RUN, "advisory_signal", mac, ip, domain
        )

    if (
        getattr(cfg, "IPS_AUTO_CRITICAL", True)
        and alert.severity is AnomalySeverity.CRITICAL
    ):
        return EnforcementDecision(
            EnforcementMode.AUTO,
            "severity=critical+auto_critical",
            mac,
            ip,
            domain,
        )

    raw_types = getattr(cfg, "IPS_AUTO_TYPES", "") or ""
    auto_types = {t.strip() for t in raw_types.split(",") if t.strip()}
    type_value = _enum_value(alert.type)
    if type_value in auto_types:
        require_agreement = bool(getattr(cfg, "IPS_REQUIRE_TIER_AGREEMENT", True))
        if require_agreement and not _has_tier1_corroboration(alert):
            return EnforcementDecision(
                EnforcementMode.DRY_RUN,
                f"no_corroboration+type_opt_in={type_value}",
                mac,
                ip,
                domain,
            )
        return EnforcementDecision(
            EnforcementMode.AUTO,
            f"type_opt_in={type_value}",
            mac,
            ip,
            domain,
        )

    return EnforcementDecision(
        global_mode,
        f"default_mode={global_mode.value}",
        mac,
        ip,
        domain,
    )


async def _is_admin_device(mac: str | None) -> bool:
    if not mac:
        return False
    norm = mac.lower().strip()
    try:
        from ..network.zones import zone_manager

        devices = await zone_manager.get_zone_devices("admin")
    except Exception as e:  # noqa: BLE001
        _logger.warning(
            f"IPS: admin-zone lookup failed for {mac}: {e}; failing CLOSED "
            f"(treating as admin, skipping enforcement)"
        )
        return True
    for assignment in devices or []:
        device_mac = getattr(assignment, "device_mac", None)
        if device_mac and device_mac.lower().strip() == norm:
            return True
    return False


def _admin_grace_seconds() -> int:
    cfg = get_config().security
    try:
        minutes = int(getattr(cfg, "IPS_ADMIN_AUTHORIZE_GRACE_MINUTES", 60))
    except (TypeError, ValueError):
        minutes = 60
    return max(0, minutes) * 60


async def _admin_placed_recently(mac: str | None) -> bool:
    if not mac:
        return False
    try:
        from ..core.database import db

        norm = mac.strip().replace("-", ":").lower()
        return bool(await db.get(f"{IPS_ADMIN_GRACE_PREFIX}{norm}"))
    except Exception as e:  # noqa: BLE001
        _logger.debug(f"IPS: admin-grace lookup failed for {mac}: {e}")
        return False


async def note_admin_zone_decision(mac: str, zone: str, actor: str) -> dict[str, Any]:
    if not mac or zone == "isolation":
        return {}
    async with _isolation_mutation_guard() as acquired:
        if not acquired:
            return {"error": "isolation_lock_unavailable"}
        return await _note_admin_zone_decision_locked(mac, zone, actor)


async def _note_admin_zone_decision_locked(
    mac: str, zone: str, actor: str
) -> dict[str, Any]:
    norm = (mac or "").strip().replace("-", ":").lower()
    actions: dict[str, Any] = {}
    if not norm or zone == "isolation":
        return actions
    try:
        from ..core.database import db

        key = f"{IPS_ISOLATION_PREFIX}{norm}"
        row = await db.get(key)
        if row:
            try:
                from ..network.firewall import firewall_manager

                removed = await firewall_manager.remove_device_rule(norm, zone=None)
                actions["remove_drop_rule"] = "ok" if removed is True else "unconfirmed"
                if removed is not True:
                    return actions
            except Exception as e:  # noqa: BLE001
                actions["remove_drop_rule"] = f"error:{type(e).__name__}:{e}"
                return actions
            await _record_admin_zone_grace(norm, zone, actor, actions)
            if await db.delete(key) is not True and await db.get(key) is not None:
                raise RuntimeError("IPS isolation record deletion unconfirmed")
            actions["isolation_row"] = "deleted"
            await audit_logger.log_security_event(
                event_type="ips_device_released",
                username=actor,
                details={
                    "target_mac": norm,
                    "target_zone": zone,
                    "reason": "admin_zone_decision",
                    "alert_id": row.get("alert_id") if isinstance(row, dict) else None,
                    "actions": dict(actions),
                },
                severity="high",
            )
        else:
            await _record_admin_zone_grace(norm, zone, actor, actions)
        actions["complete"] = True
    except Exception as e:  # noqa: BLE001
        actions["error"] = f"{type(e).__name__}:{e}"
        _logger.warning(f"IPS: admin zone decision for {norm} not recorded: {e}")
    return actions


async def _record_admin_zone_grace(
    mac: str, zone: str, actor: str, actions: dict[str, Any]
) -> None:
    grace = _admin_grace_seconds()
    if grace <= 0:
        return
    from ..core.database import db

    written = await db.set(
        f"{IPS_ADMIN_GRACE_PREFIX}{mac}",
        {"zone": zone, "actor": actor},
        expire=grace,
    )
    if written is not True:
        raise RuntimeError("IPS admin grace write unconfirmed")
    actions["grace_seconds"] = grace


async def _resolve_mac_for_ip(ip: str | None) -> str | None:
    if not ip:
        return None
    try:
        from ..core.database import db

        lease = await db.get(f"dhcp_lease_by_ip:{ip}")
        if isinstance(lease, dict):
            mac = lease.get("mac_address")
            if mac:
                return str(mac)
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"IPS: IP->MAC resolution failed for {ip}: {e}")
    return None


async def _record_dry_run(
    alert: AnomalyAlert,
    decision: EnforcementDecision,
    would_block: dict[str, Any],
    duration_hours: int,
) -> dict[str, Any]:
    dry_event_type = (
        "threat_enforcement_skipped_no_corroboration"
        if decision.reason.startswith("no_corroboration")
        else "threat_enforcement_dryrun"
    )
    await audit_logger.log_security_event(
        event_type=dry_event_type,
        username="ips_enforcer",
        details={
            "alert_id": alert.id,
            "alert_type": _enum_value(alert.type),
            "severity": _enum_value(alert.severity),
            "would_block": would_block,
            "duration_hours": duration_hours,
            "reason": decision.reason,
        },
        severity="medium",
    )
    await _notify_detection(alert, decision)
    return {
        "applied": False,
        "mode": "dry_run",
        "would_block": would_block,
        "duration_hours": duration_hours,
        "reason": decision.reason,
    }


async def _selected_zone_skip(
    mac: str | None,
    target_kind: str,
    selected_zones: set[str],
    would_block: dict[str, Any],
) -> dict[str, Any] | None:
    current_zone = None
    if target_kind == "mac" and selected_zones:
        try:
            from ..infrastructure.validation.validators.unified import (
                validate_mac_address,
            )
            from ..network.zones import zone_manager

            current_zone = await zone_manager.get_device_zone(
                validate_mac_address(mac) or mac
            )
        except Exception as exc:
            _logger.warning("IPS zone-scope lookup failed: %s", exc)
    if current_zone not in selected_zones:
        return {
            "applied": False,
            "mode": "dry_run",
            "would_block": would_block,
            "reason": (
                "no_zones_selected"
                if not selected_zones
                else (
                    "outside_selected_zones"
                    if current_zone
                    else "zone_scope_unresolved"
                )
            ),
            "zone": current_zone,
        }

    return None


async def _record_admin_protection_skip(
    alert: AnomalyAlert,
    decision: EnforcementDecision,
    mac: str | None,
    would_block: dict[str, Any],
    duration_hours: int,
) -> dict[str, Any]:
    await audit_logger.log_security_event(
        event_type="threat_enforcement_admin_skipped",
        username="ips_enforcer",
        details={
            "alert_id": alert.id,
            "alert_type": _enum_value(alert.type),
            "severity": _enum_value(alert.severity),
            "would_block": would_block,
            "reason": "admin_device_protected",
            "original_mode": decision.mode.value,
        },
        severity="high",
    )
    _logger.warning(
        f"IPS: admin-device protection — alert {alert.id} against "
        f"{mac} skipped (would have auto-blocked admin)"
    )
    await _notify_detection(
        alert, decision, reason="admin_device_protected", mac=mac, severity="high"
    )
    return {
        "applied": False,
        "mode": "dry_run",
        "would_block": would_block,
        "duration_hours": duration_hours,
        "reason": "admin_device_protected",
    }


async def _record_admin_grace_skip(
    alert: AnomalyAlert,
    decision: EnforcementDecision,
    mac: str | None,
    would_block: dict[str, Any],
    duration_hours: int,
) -> dict[str, Any]:
    await audit_logger.log_security_event(
        event_type="threat_enforcement_admin_grace_skipped",
        username="ips_enforcer",
        details={
            "alert_id": alert.id,
            "alert_type": _enum_value(alert.type),
            "severity": _enum_value(alert.severity),
            "would_block": would_block,
            "reason": "admin_authorized_recently",
            "original_mode": decision.mode.value,
        },
        severity="high",
    )
    _logger.warning(
        f"IPS: alert {alert.id} against {mac} not enforced - an admin "
        f"placed this device in its zone within the grace window"
    )
    await _notify_detection(
        alert, decision, reason="admin_authorized_recently", mac=mac
    )
    return {
        "applied": False,
        "mode": "dry_run",
        "would_block": would_block,
        "duration_hours": duration_hours,
        "reason": "admin_authorized_recently",
    }


async def _move_device_to_isolation(
    mac: str,
    current_zone: str | None,
    actions: dict[str, Any],
    zone_manager: ZoneManager,
) -> bool:
    from ..core.exceptions import ValidationError

    move_succeeded = False
    if current_zone == "isolation":
        actions["move_to_isolation"] = "ok:already_isolated"
        move_succeeded = True
    else:
        try:
            move_res = await zone_manager.move_device_to_zone(
                device_id=mac,
                target_zone_id="isolation",
                admin_username="ips_enforcer",
            )
            actions["move_to_isolation"] = "ok"
            actions["move_detail"] = move_res
            move_succeeded = True
        except ValidationError as e:
            _logger.info(
                f"IPS: no assignment to move for {mac} ({e}); "
                "assigning to isolation directly"
            )
            try:
                await zone_manager.assign_device_to_zone(
                    device_mac=mac,
                    device_name=f"ips-{mac}",
                    zone_id="isolation",
                    assigned_by="ips_enforcer",
                )
                actions["move_to_isolation"] = "ok:assigned"
                actions["move_detail"] = {
                    "assigned": True,
                    "fallback_reason": str(e),
                }
                move_succeeded = True
            except Exception as assign_err:
                actions["move_to_isolation"] = (
                    f"error:{type(assign_err).__name__}:{assign_err}"
                )
                _logger.warning(
                    f"IPS: assign_device_to_zone fallback failed for {mac}: "
                    f"{assign_err}"
                )
        except Exception as e:
            actions["move_to_isolation"] = f"error:{type(e).__name__}:{e}"
            _logger.warning(f"IPS: move_device_to_zone failed for {mac}: {e}")

    return move_succeeded


async def _persist_isolation_record(
    alert: AnomalyAlert,
    target: _IsolationTarget,
    expires_at: datetime,
    result: dict[str, Any],
) -> None:
    try:
        from ..core.database import db

        await db.set(
            f"{IPS_ISOLATION_PREFIX}{target.mac}",
            {
                "mac": target.mac,
                "prior_zone": target.prior_zone,
                "expires_at": expires_at.isoformat(),
                "applied_at": datetime.now(UTC).isoformat(),
                "alert_id": alert.id,
                "alert_type": _enum_value(alert.type),
                "severity": _enum_value(alert.severity),
                "duration_hours": target.duration_hours,
            },
            expire=_isolation_row_ttl(target.duration_hours),
        )
        result["actions"]["isolation_row"] = "ok"
        result["expires_at"] = expires_at.isoformat()
    except Exception as e:
        result["actions"]["isolation_row"] = f"error:{type(e).__name__}:{e}"
        _logger.warning(f"IPS: could not persist isolation row for {target.mac}: {e}")


async def _add_isolation_drop_rule(
    target: _IsolationTarget,
    actions: dict[str, Any],
    firewall_manager: FirewallManager,
) -> bool:
    from ..network.firewall import FirewallAction, FirewallManager

    drop_succeeded = False
    try:
        rule_id = await firewall_manager.add_device_rule(
            mac_address=target.mac,
            zone="isolation",
            action=FirewallAction.DROP,
            duration_hours=target.duration_hours,
            created_by="ips_enforcer",
        )
        actions["drop_rule"] = rule_id
        drop_succeeded = FirewallManager.rule_result_ok(rule_id)
        if not drop_succeeded:
            _logger.warning(
                f"IPS: add_device_rule returned {rule_id!r} for {target.mac}"
            )
    except Exception as e:
        actions["drop_rule"] = f"error:{type(e).__name__}:{e}"
        _logger.warning(f"IPS: add_device_rule failed for {target.mac}: {e}")

    return drop_succeeded


async def _rollback_isolation(
    mac: str,
    prior_zone: str,
    actions: dict[str, Any],
    zone_manager: ZoneManager,
) -> bool:
    rolled_back = False
    try:
        await zone_manager.move_device_to_zone(
            device_id=mac,
            target_zone_id=prior_zone,
            admin_username="ips_enforcer_rollback",
        )
        actions["rollback"] = "ok"
        rolled_back = True
        try:
            from ..core.database import db

            await db.delete(f"{IPS_ISOLATION_PREFIX}{mac}")
        except Exception as del_err:
            _logger.warning(
                f"IPS: could not delete isolation row after rollback "
                f"for {mac}: {del_err}"
            )
    except Exception as e:
        actions["rollback"] = f"error:{type(e).__name__}:{e}"
        _logger.warning(f"IPS: rollback move to {prior_zone} failed for {mac}: {e}")

    return rolled_back


async def _record_enforcement_result(
    alert: AnomalyAlert,
    decision: EnforcementDecision,
    target: _IsolationTarget,
    outcome: _IsolationOutcome,
    actions: dict[str, Any],
) -> None:
    if (outcome.move_succeeded != outcome.drop_succeeded) or outcome.rolled_back:
        await audit_logger.log_security_event(
            event_type="threat_enforcement_partial_rollback",
            username="ips_enforcer",
            details={
                "alert_id": alert.id,
                "alert_type": _enum_value(alert.type),
                "severity": _enum_value(alert.severity),
                "target_mac": target.mac,
                "prior_zone": target.prior_zone,
                "rolled_back": outcome.rolled_back,
                "actions": actions,
            },
            severity="medium",
        )

    await audit_logger.log_security_event(
        event_type="threat_enforcement_applied",
        username="ips_enforcer",
        details={
            "alert_id": alert.id,
            "alert_type": _enum_value(alert.type),
            "severity": _enum_value(alert.severity),
            "target_mac": target.mac,
            "duration_hours": target.duration_hours,
            "actions": actions,
            "prior_zone": target.prior_zone,
            "technique_id": (alert.metadata or {}).get("technique_id"),
            "tactic": (alert.metadata or {}).get("tactic"),
            "reason": decision.reason,
        },
        severity="high",
    )

    until = (
        outcome.expires_at.strftime("%H:%M UTC")
        if outcome.move_succeeded
        else "unknown"
    )
    await _notify(
        event_key=f"ips:{alert.id}",
        alert_id="ips_isolated",
        title="Device isolated by threat detection",
        body=(
            f"{_enum_value(alert.type)} from {target.mac}. Isolated until {until} "
            f"({target.duration_hours}h)."
        ),
        severity=_enum_value(alert.severity),
    )


def _enforcement_target_kind(decision: EnforcementDecision) -> str | None:
    if decision.target_mac:
        return "mac"
    elif decision.target_domain:
        return "domain"
    elif decision.target_ip:
        return "ip"
    return None


async def _record_no_target(
    alert: AnomalyAlert, decision: EnforcementDecision
) -> dict[str, Any]:
    if _is_deviceless_alert(alert):
        _logger.debug(
            f"IPS: no target for router-wide metric alert {alert.id} "
            f"({_enum_value(alert.type)}) - nothing to enforce"
        )
        return {
            "applied": False,
            "mode": decision.mode.value,
            "reason": "no_actionable_target",
        }
    else:
        await audit_logger.log_security_event(
            event_type="threat_enforcement_no_target",
            username="ips_enforcer",
            details={
                "alert_id": alert.id,
                "alert_type": _enum_value(alert.type),
                "severity": _enum_value(alert.severity),
                "reason": decision.reason,
            },
            severity="low",
        )
        return {
            "applied": False,
            "mode": decision.mode.value,
            "reason": "no_actionable_target",
        }


async def _recorded_isolation_prior(mac: str, current_zone: str | None) -> str | None:
    if current_zone != "isolation":
        return current_zone
    from ..core.database import db

    row = await db.get(f"{IPS_ISOLATION_PREFIX}{mac}")
    if row is None:
        return current_zone
    if not isinstance(row, dict):
        raise ValueError("Invalid isolation record")
    prior = row.get("prior_zone")
    if prior is not None and not isinstance(prior, str):
        raise ValueError("Invalid isolation return zone")
    return prior


async def _apply_mac_isolation(
    alert: AnomalyAlert,
    decision: EnforcementDecision,
    mac: str,
    duration_hours: int,
    would_block: dict[str, Any],
) -> dict[str, Any]:
    from ..infrastructure.validation.validators.unified import validate_mac_address
    from ..network.firewall import firewall_manager
    from ..network.zones import zone_manager

    normalized_mac = validate_mac_address(mac)
    if normalized_mac:
        mac = normalized_mac
    would_block["mac"] = mac

    current_zone: str | None = None
    try:
        current_zone = await zone_manager.get_device_zone(mac)
    except Exception as e:
        _logger.debug(f"IPS: prior-zone lookup failed for {mac}: {e}")
    try:
        prior_zone = await _recorded_isolation_prior(mac, current_zone)
    except Exception as error:
        _logger.warning("IPS: prior isolation state unavailable for %s: %s", mac, error)
        return {
            "applied": False,
            "mode": "auto",
            "reason": "isolation_state_unavailable",
        }

    result: dict[str, Any] = {
        "applied": True,
        "mode": "auto",
        "target_mac": mac,
        "duration_hours": duration_hours,
        "prior_zone": prior_zone,
        "actions": {},
    }

    move_succeeded = await _move_device_to_isolation(
        mac, current_zone, result["actions"], zone_manager
    )

    isolation_target = _IsolationTarget(mac, prior_zone, duration_hours)
    expires_at = datetime.now(UTC) + timedelta(hours=duration_hours)
    if move_succeeded:
        await _persist_isolation_record(alert, isolation_target, expires_at, result)

    drop_succeeded = await _add_isolation_drop_rule(
        isolation_target, result["actions"], firewall_manager
    )

    rolled_back = False
    if (
        move_succeeded
        and not drop_succeeded
        and current_zone != "isolation"
        and prior_zone
    ):
        rolled_back = await _rollback_isolation(
            mac, prior_zone, result["actions"], zone_manager
        )

    outcome = _IsolationOutcome(move_succeeded, drop_succeeded, rolled_back, expires_at)
    await _record_enforcement_result(
        alert, decision, isolation_target, outcome, result["actions"]
    )
    return result


async def enforce_alert(
    alert: AnomalyAlert, decision: EnforcementDecision
) -> dict[str, Any]:
    if decision.mode is EnforcementMode.OFF or decision.mode is EnforcementMode.DRY_RUN:
        return await _enforce_alert_locked(alert, decision)
    async with _isolation_mutation_guard() as acquired:
        if not acquired:
            return {
                "applied": False,
                "mode": decision.mode.value,
                "reason": "isolation_lock_unavailable",
            }
        return await _enforce_alert_locked(alert, decision)


async def _enforce_alert_locked(
    alert: AnomalyAlert,
    decision: EnforcementDecision,
) -> dict[str, Any]:
    if decision.mode is EnforcementMode.OFF:
        return {"applied": False, "mode": "off", "reason": decision.reason}

    target_kind = _enforcement_target_kind(decision)
    if target_kind is None:
        return await _record_no_target(alert, decision)

    cfg = get_config().security
    duration_hours = max(1, int(getattr(cfg, "IPS_AUTO_EXPIRE_HOURS", 1)))

    would_block = {
        "kind": target_kind,
        "mac": decision.target_mac,
        "ip": decision.target_ip,
        "domain": decision.target_domain,
    }

    if decision.mode is EnforcementMode.DRY_RUN:
        return await _record_dry_run(alert, decision, would_block, duration_hours)

    mac = decision.target_mac
    if target_kind == "ip" and decision.target_ip:
        resolved_mac = await _resolve_mac_for_ip(decision.target_ip)
        if resolved_mac:
            mac = resolved_mac
            target_kind = "mac"
            would_block["mac"] = resolved_mac
            would_block["resolved_from_ip"] = decision.target_ip

    selected_zones = {
        z.strip()
        for z in getattr(cfg, "IPS_ENFORCEMENT_ZONES", "*").split(",")
        if z.strip()
    }
    if "*" not in selected_zones:
        zone_skip = await _selected_zone_skip(
            mac, target_kind, selected_zones, would_block
        )
        if zone_skip is not None:
            return zone_skip

    if target_kind == "mac" and await _is_admin_device(mac):
        return await _record_admin_protection_skip(
            alert, decision, mac, would_block, duration_hours
        )

    if target_kind == "mac" and await _admin_placed_recently(mac):
        return await _record_admin_grace_skip(
            alert, decision, mac, would_block, duration_hours
        )

    if target_kind != "mac":
        await audit_logger.log_security_event(
            event_type="threat_enforcement_skipped",
            username="ips_enforcer",
            details={
                "alert_id": alert.id,
                "reason": f"auto_unsupported_target_kind={target_kind}",
                "would_block": would_block,
            },
            severity="medium",
        )
        return {
            "applied": False,
            "mode": "auto",
            "reason": f"unsupported_target_kind={target_kind}",
            "would_block": would_block,
        }

    assert mac is not None

    return await _apply_mac_isolation(alert, decision, mac, duration_hours, would_block)


def _release_fallback_zone() -> str:
    cfg = get_config().security
    return str(getattr(cfg, "IPS_RELEASE_FALLBACK_ZONE", "guest") or "guest")


async def _release_isolation_network(
    normalized_mac: str, zone: str, actor: str, actions: dict[str, Any]
) -> bool:
    try:
        from ..network.firewall import firewall_manager

        removed = await firewall_manager.remove_device_rule(normalized_mac, zone=None)
        actions["remove_drop_rule"] = (
            "ok" if removed is True else "error:unconfirmed_removal"
        )
    except Exception as e:
        actions["remove_drop_rule"] = f"error:{type(e).__name__}:{e}"
        _logger.warning(
            f"IPS release: remove_device_rule failed for {normalized_mac}: {e}"
        )

    try:
        from ..network.zones import zone_manager

        current_zone = await zone_manager.get_device_zone(normalized_mac)
        if current_zone == zone:
            actions["move_to_zone"] = "ok:already_in_zone"
        else:
            move_res = await zone_manager.move_device_to_zone(
                device_id=normalized_mac,
                target_zone_id=zone,
                admin_username=actor,
            )
            actions["move_to_zone"] = "ok"
            actions["move_detail"] = move_res
    except Exception as e:
        actions["move_to_zone"] = f"error:{type(e).__name__}:{e}"
        _logger.warning(
            f"IPS release: move_device_to_zone({zone}) failed for "
            f"{normalized_mac}: {e}"
        )

    return actions.get("remove_drop_rule") == "ok" and actions.get("move_to_zone") in (
        "ok",
        "ok:already_in_zone",
    )


async def release_isolation(
    mac: str,
    *,
    reason: str,
    actor: str = IPS_ENFORCER_ACTOR,
    target_zone: str | None = None,
    event_type: str = "threat_enforcement_released",
) -> dict[str, Any]:
    async with _isolation_mutation_guard() as acquired:
        if not acquired:
            return {
                "released": False,
                "retry_pending": True,
                "reason": reason,
                "target_zone": target_zone or "",
                "actions": {"isolation_lock": "unavailable"},
            }
        return await _release_isolation_locked(
            mac,
            reason=reason,
            actor=actor,
            target_zone=target_zone,
            event_type=event_type,
        )


async def _release_isolation_locked(
    mac: str,
    *,
    reason: str,
    actor: str = IPS_ENFORCER_ACTOR,
    target_zone: str | None = None,
    event_type: str = "threat_enforcement_released",
) -> dict[str, Any]:
    from ..core.database import db

    normalized_mac = (mac or "").strip().replace("-", ":").lower()
    if not normalized_mac:
        return {"released": False, "reason": "no_mac", "actions": {}}

    key = f"{IPS_ISOLATION_PREFIX}{normalized_mac}"
    row: dict[str, Any] | None = None
    row_read_succeeded = True
    try:
        row = await db.get(key)
    except Exception as e:
        row_read_succeeded = False
        _logger.warning(f"IPS release: row read failed for {normalized_mac}: {e}")

    stored = row or {}
    prior_zone = stored.get("prior_zone")
    zone = target_zone or prior_zone or _release_fallback_zone()
    used_fallback = not target_zone and not prior_zone

    actions: dict[str, Any] = {}

    released = await _release_isolation_network(normalized_mac, zone, actor, actions)

    retry_pending = True
    if released and row_read_succeeded:
        try:
            deleted = await db.delete(key)
            if deleted is not True and await db.get(key) is not None:
                raise RuntimeError("Isolation record deletion was not confirmed")
            actions["isolation_row"] = "deleted"
            retry_pending = False
        except Exception as e:
            actions["isolation_row"] = f"error:{type(e).__name__}:{e}"
    else:
        actions["isolation_row"] = "retained:release_incomplete"

    notified = 0
    if released:
        notified = await _notify(
            event_key=f"ips_release:{normalized_mac}",
            alert_id="ips_released",
            title="Device released from isolation",
            body=f"{normalized_mac} is back in the {zone} zone ({reason}).",
            severity="medium",
        )

    try:
        await audit_logger.log_security_event(
            event_type=event_type,
            username=actor,
            details={
                "target_mac": normalized_mac,
                "target_zone": zone,
                "prior_zone": prior_zone,
                "used_fallback_zone": used_fallback,
                "alert_id": stored.get("alert_id"),
                "reason": reason,
                "actions": actions,
                "had_row": row is not None,
                "released": released,
                "retry_pending": retry_pending,
                "notified_subscriptions": notified,
            },
            severity="high",
        )
    except Exception as audit_err:
        _logger.warning(f"IPS release: audit emission failed: {audit_err}")

    return {
        "released": released,
        "retry_pending": retry_pending,
        "mac": normalized_mac,
        "target_zone": zone,
        "used_fallback_zone": used_fallback,
        "reason": reason,
        "had_row": row is not None,
        "actions": actions,
    }


async def _scan_isolation_rows() -> dict[str, dict[str, Any]]:
    from ..core.database import db

    rows: dict[str, dict[str, Any]] = {}
    cursor = 0
    while True:
        cursor, keys = await db.scan(
            cursor=cursor, match=f"{IPS_ISOLATION_PREFIX}*", count=100
        )
        if keys:
            values = await db.mget(keys)
            for key, data in zip(keys, values, strict=False):
                if not data or not isinstance(data, dict):
                    continue
                mac = data.get("mac") or str(key)[len(IPS_ISOLATION_PREFIX) :]
                rows[str(mac)] = data
        if cursor == 0:
            break
    return rows


async def _isolation_has_explicit_other_owner(mac: str) -> bool:
    from ..core.database import db

    compact = mac.strip().lower().replace(":", "").replace("-", "")
    key = f"zone_assignment:{compact}_isolation"
    assignment = await db.get(key)
    if assignment is None:
        return False
    if not isinstance(assignment, dict) or assignment.get("zone_id") != "isolation":
        raise ValueError("Canonical isolation assignment unreadable")
    actor = assignment.get("assigned_by")
    if actor is not None and not isinstance(actor, str):
        raise ValueError("Canonical isolation owner unreadable")
    return actor not in (None, "", IPS_ENFORCER_ACTOR)


async def _release_expired_isolations(
    rows: dict[str, dict[str, Any]], now: datetime, stats: dict[str, int]
) -> None:
    for mac, row in rows.items():
        raw = row.get("expires_at")
        if not raw:
            continue
        try:
            due = datetime.fromisoformat(str(raw))
            if due.tzinfo is None:
                due = due.replace(tzinfo=UTC)
        except Exception:
            _logger.warning(
                f"IPS reconcile: unparseable expires_at {raw!r} for {mac}; "
                "treating the deadline as expired"
            )
            due = now - timedelta(seconds=1)

        if due <= now:
            try:
                if await _isolation_has_explicit_other_owner(mac):
                    _logger.debug(
                        "IPS reconcile: preserving explicit isolation for %s", mac
                    )
                    continue
                _logger.warning(
                    "IPS reconcile: isolation for %s was due at %s — releasing",
                    mac,
                    due.isoformat(),
                )
                outcome = await release_isolation(mac, reason="expired")
                if outcome.get("released") is True and not outcome.get(
                    "retry_pending", False
                ):
                    stats["expired"] += 1
                else:
                    stats["failures"] += 1
            except Exception as e:
                stats["failures"] += 1
                _logger.warning(f"IPS reconcile: release failed for {mac}: {e}")


async def _release_orphaned_isolations(
    rows: dict[str, dict[str, Any]], stats: dict[str, int]
) -> None:
    live = {m for m, r in rows.items() if r.get("expires_at")}
    from ..network.zones import zone_manager

    if not zone_manager.is_initialized:
        _logger.debug(
            "IPS reconcile: zone manager not initialised in this process - "
            "orphan pass skipped"
        )
        assignments = []
    else:
        try:
            assignments = await zone_manager.get_zone_devices("isolation")
        except Exception as e:
            _logger.debug(f"IPS reconcile: zone listing unavailable: {e}")
            assignments = []

    for assignment in assignments:
        mac = (getattr(assignment, "device_mac", None) or "").strip().lower()
        if not mac:
            continue
        actor = getattr(assignment, "assigned_by", None)
        owned = actor == IPS_ENFORCER_ACTOR or (
            actor in (None, "")
            and getattr(assignment, "device_name", "") == f"ips-{mac}"
        )
        if not owned or mac in live:
            continue
        _logger.warning(
            "IPS reconcile: %s is isolated by this gate with no live row "
            "(evicted or purged) — releasing to the fallback zone",
            mac,
        )
        try:
            outcome = await release_isolation(mac, reason="orphan_no_row")
            if outcome.get("released") is True and not outcome.get(
                "retry_pending", False
            ):
                stats["orphans_released"] += 1
            else:
                stats["failures"] += 1
        except Exception as e:
            stats["failures"] += 1
            _logger.warning(f"IPS reconcile: orphan release failed for {mac}: {e}")


async def reconcile_ips_enforcement() -> dict[str, int]:
    async with _isolation_mutation_guard() as acquired:
        if not acquired:
            return {"expired": 0, "orphans_released": 0, "failures": 1}
        return await _reconcile_ips_enforcement_locked()


async def _reconcile_ips_enforcement_locked() -> dict[str, int]:
    from ..core.database import db

    stats = {"expired": 0, "orphans_released": 0, "failures": 0}

    try:
        got_lock = await db.set_nx(
            _IPS_RECONCILE_LOCK_KEY, "1", expire=_IPS_RECONCILE_LOCK_TTL
        )
        if not got_lock:
            return stats
    except Exception as e:
        _logger.debug(f"IPS reconcile: lock unavailable ({e}); proceeding")

    try:
        rows = await _scan_isolation_rows()
        now = datetime.now(UTC)

        await _release_expired_isolations(rows, now, stats)
        await _release_orphaned_isolations(rows, stats)

    except Exception as e:
        stats["failures"] += 1
        _logger.warning(f"IPS reconcile: sweep failed: {e}")
    finally:
        try:
            await db.delete(_IPS_RECONCILE_LOCK_KEY)
        except Exception:
            pass

    if stats["expired"] or stats["orphans_released"]:
        _logger.info(
            "IPS reconcile: released %d expired + %d orphaned isolation(s)",
            stats["expired"],
            stats["orphans_released"],
        )
    return stats


def policy_for_type(type_value: str, severity: str = "high") -> EnforcementMode:
    cfg = get_config().security
    mode_str = (getattr(cfg, "IPS_ENFORCEMENT_MODE", "dry_run") or "dry_run").lower()
    try:
        global_mode = EnforcementMode(mode_str)
    except ValueError:
        global_mode = EnforcementMode.DRY_RUN

    if global_mode is EnforcementMode.OFF:
        return EnforcementMode.OFF

    if getattr(cfg, "IPS_AUTO_CRITICAL", True) and severity.lower() == "critical":
        return EnforcementMode.AUTO

    raw_types = getattr(cfg, "IPS_AUTO_TYPES", "") or ""
    auto_types = {t.strip() for t in raw_types.split(",") if t.strip()}
    if type_value in auto_types:
        return EnforcementMode.AUTO

    return global_mode


async def process(alert: AnomalyAlert) -> dict[str, Any] | None:
    decision = should_auto_enforce(alert)
    if decision.mode is EnforcementMode.OFF:
        return None
    return await enforce_alert(alert, decision)
