from __future__ import annotations

import asyncio
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ValidationError

from ..core.config import WPAgentConfig
from ..core.database import db
from ..infrastructure.logging.audit_logger import audit_logger
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.notifications.dispatch import (
    collect_subscription_keys,
    enqueue_push,
    safe_click_path,
)
from . import site_watch, store, vulnerabilities
from .errors import WPAgentForbiddenError, WPAgentNotFoundError
from .models import (
    AgentAlertRecord,
    DBAnomalyItem,
    FIMAlertItem,
    HeartbeatFrame,
    Inventory,
    InventoryItem,
    PostureItem,
    ProcAnomalyItem,
    ReleaseDiffItem,
    ReleaseVerification,
    SitePosture,
    StoredInventory,
    TelemetryBatch,
    WebAnomalyItem,
    WPAgentRecord,
)

_logger = get_module_logger(__name__)

_CLICK_PATH = safe_click_path("/admin/wp-agents") or "/admin/wp-agents"

_RESEND_WINDOW = 64

_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_ALERT_IDS = {
    "fim": "wp_agent_fim",
    "db": "wp_agent_db",
    "release": "wp_agent_release",
    "proc": "wp_agent_proc",
    "seq_anomaly": "wp_agent_fim",
    "health": "wp_agent_health",
    "offline": "wp_agent_offline",
    "vuln": "wp_agent_vuln",
    "web": "wp_agent_web",
    "site": "wp_agent_site",
}

OFFLINE_FIRST_CHECK_SECONDS = 300

_BASELINE_CHANGE_RE = re.compile(
    r"^baseline_recreated prev=[0-9a-f]{16} changed=\d+ unverified=(\d+)"
)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


async def _push_admin_alert(
    *, alert_id: str, title: str, body: str, severity: str
) -> None:
    try:
        target_keys = await collect_subscription_keys(db)
        if not target_keys:
            return
        await enqueue_push(
            db,
            notification_type=alert_id,
            target_keys=target_keys,
            title=title,
            body=body,
            url=_CLICK_PATH,
            alert_id=alert_id,
            severity=severity,
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("wp-agent push enqueue failed: %s", exc)


_ITEM_MODELS: dict[str, type[BaseModel]] = {
    "fim_alerts": FIMAlertItem,
    "db_anomalies": DBAnomalyItem,
    "proc_anomalies": ProcAnomalyItem,
    "web_anomalies": WebAnomalyItem,
}


def _describe(field: str, exc: ValidationError) -> str:
    err = exc.errors(include_input=False, include_url=False, include_context=False)[0]
    where = ".".join(str(p) for p in (field, *err["loc"]))
    return f"{where}: {err['type']}"[:120]


def _keep_valid(
    items: list[Any], model: type[BaseModel], field: str, rejected: list[str]
) -> list[Any]:
    kept = []
    for item in items:
        try:
            kept.append(model.model_validate(item))
        except ValidationError as exc:
            rejected.append(_describe(field, exc))
    return kept


def parse_telemetry(payload: dict[str, Any]) -> tuple[TelemetryBatch, list[str]]:
    data = dict(payload)
    rejected: list[str] = []
    budget = WPAgentConfig().WP_AGENT_MAX_ALERTS_PER_BATCH
    for field, model in _ITEM_MODELS.items():
        items = data.get(field)
        if not isinstance(items, list):
            continue
        kept = _keep_valid(items, model, field, rejected)
        if len(kept) > budget:
            rejected.extend([f"{field}: too_many"] * (len(kept) - budget))
            kept = kept[:budget]
        budget -= len(kept)
        data[field] = kept

    release = data.get("release_verification")
    if isinstance(release, dict):
        release = dict(release)
        diffs = release.get("diff_items")
        if isinstance(diffs, list):
            release["diff_items"] = _keep_valid(
                diffs, ReleaseDiffItem, "diff_items", rejected
            )[:64]
        try:
            data["release_verification"] = ReleaseVerification.model_validate(release)
        except ValidationError as exc:
            rejected.append(_describe("release_verification", exc))
            data["release_verification"] = None

    inventory = data.get("inventory")
    if isinstance(inventory, dict):
        inventory = dict(inventory)
        items = inventory.get("items")
        if isinstance(items, list):
            inventory["items"] = _keep_valid(
                items, InventoryItem, "inventory", rejected
            )
        try:
            data["inventory"] = Inventory.model_validate(inventory)
        except ValidationError as exc:
            rejected.append(_describe("inventory", exc))
            data["inventory"] = None

    sites = data.get("posture")
    if isinstance(sites, list):
        readable = []
        for site in sites:
            if isinstance(site, dict) and isinstance(site.get("items"), list):
                site = dict(site)
                site["items"] = _keep_valid(
                    site["items"], PostureItem, "posture", rejected
                )
            readable.append(site)
        data["posture"] = _keep_valid(readable, SitePosture, "posture", rejected)
    return TelemetryBatch.model_validate(data), rejected


async def _note_frame(
    edit: store.AgentEdit, seq: int, boot_id: str, seen_at: str
) -> list[AgentAlertRecord]:
    record = edit.record
    previous_boot, previous_seq = record.last_boot_id, record.last_seq
    record.last_seen_at = seen_at
    record.offline_alerted = False
    if previous_boot != boot_id:
        record.last_boot_id, record.last_seq = boot_id, seq
        if previous_boot is None:
            return []
        category, reason = "health", "agent_state_recreated"
        summary = (
            f"Agent state on {record.label} was created again; "
            "changes made in between were not checked"
        )
    elif seq > previous_seq or previous_seq - seq < _RESEND_WINDOW:
        record.last_seq = max(previous_seq, seq)
        return []
    else:
        category, reason = "seq_anomaly", "seq_rollback"
        summary = f"Sequence rollback detected on {record.label} (seq={seq})"
    if not await store.acquire_event_cooldown(record.agent_id, reason):
        return []
    return [
        _event_alert(
            record, category, "high", summary, reason, f"{seq}_{_epoch()}", seen_at
        )
    ]


def _epoch() -> int:
    return int(datetime.now(UTC).timestamp())


def _event_alert(
    record: WPAgentRecord,
    category: Any,
    severity: Any,
    summary: str,
    reason: str,
    suffix: str,
    now_iso: str,
    detail: str | None = None,
) -> AgentAlertRecord:
    return AgentAlertRecord(
        event_id=f"{reason}_{record.agent_id[:8]}_{suffix}"[:96],
        agent_id=record.agent_id,
        category=category,
        severity=severity,
        summary=summary,
        reason=reason,
        diff_summary=detail,
        observed_at=now_iso,
        received_at=now_iso,
    )


def _sensor_alerts(
    edit: store.AgentEdit, frame: HeartbeatFrame, now_iso: str
) -> list[AgentAlertRecord]:
    record = edit.record
    if frame.sensors is None:
        return []
    record.sensors = list(frame.sensors)
    alerts: list[AgentAlertRecord] = []
    failed: set[str] = set()
    for sensor in frame.sensors:
        if sensor.state != "error":
            continue
        kind = f"sensor:{sensor.site_id or ''}:{sensor.name}"
        failed.add(kind)
        where = f"{sensor.name} ({sensor.site_id})" if sensor.site_id else sensor.name
        alerts.append(
            AgentAlertRecord(
                event_id=edit.condition_event_id(kind, kind).replace(":", "."),
                agent_id=record.agent_id,
                category="health",
                severity="high",
                summary=f"Monitoring stopped on {record.label}: {where}",
                site_id=sensor.site_id,
                reason=store.SENSOR_ERROR_REASON,
                diff_summary=sensor.detail,
                observed_at=sensor.since or now_iso,
                received_at=now_iso,
            )
        )
    for kind in [k for k in record.conditions if k.startswith("sensor:")]:
        if kind not in failed:
            edit.clear_condition(kind)
    return alerts


def _lost_frame_alerts(
    edit: store.AgentEdit, lost_total: int, now_iso: str
) -> list[AgentAlertRecord]:
    record = edit.record
    lost, record.lost_frames = lost_total - record.lost_frames, lost_total
    if lost <= 0:
        return []
    return [
        _event_alert(
            record,
            "health",
            "high",
            f"{record.label} lost {lost} queued reports before they could be sent",
            "reports_lost",
            f"{lost_total}_{_epoch()}",
            now_iso,
        )
    ]


async def ingest_heartbeat(agent_id: str, frame: HeartbeatFrame) -> None:
    now_iso = _now_iso()
    async with store.edit_agent(agent_id) as edit:
        record = edit.record
        was_down = record.status in ("pending", "offline")
        sensors_before = record.sensors
        alerts = await _note_frame(edit, frame.seq, frame.boot_id, now_iso)
        alerts += _sensor_alerts(edit, frame, now_iso)
        alerts += _lost_frame_alerts(edit, frame.lost_frames, now_iso)
        if frame.agent_version:
            record.agent_version = frame.agent_version
        record.tunnel_enabled = bool(frame.tunnel_enabled)
        accepted = await edit.add_alerts(alerts)
        if was_down or accepted or record.sensors != sensors_before:
            await edit.settle_status()
        label = record.label
    await _announce(agent_id, label, accepted)


def _release_fingerprint(reason: str, rv: ReleaseVerification) -> str:
    items = sorted(f"{d.status}:{d.path}:{d.actual_hash or ''}" for d in rv.diff_items)
    return "\n".join([reason, *items])


def _format_diff_summary(diff_items: list[ReleaseDiffItem]) -> str:
    if not diff_items:
        return ""
    counts: dict[str, int] = {}
    samples: list[str] = []
    for item in diff_items:
        counts[item.status] = counts.get(item.status, 0) + 1
        if len(samples) < 5:
            samples.append(f"{item.status}:{item.path}")
    counts_txt = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    return f"{counts_txt}; " + ", ".join(samples)


def _baseline_change_text(reason: str | None) -> tuple[str, str]:
    match = _BASELINE_CHANGE_RE.match(reason or "")
    if match is None:
        return "high", ""
    return ("medium" if match.group(1) == "0" else "high"), reason or ""


def _failure_reason(rv: ReleaseVerification) -> str:
    if rv.reason and not _BASELINE_CHANGE_RE.match(rv.reason):
        return rv.reason
    if rv.baseline_signed is False:
        return "baseline_signature_invalid"
    if not rv.wp_core_ok:
        return "wp_core_mismatch"
    if rv.plugins_ok is False:
        return "plugin_checksum_mismatch"
    return "manifest_signature_invalid"


def _judge_release(
    edit: store.AgentEdit, rv: ReleaseVerification, observed_at: str, now_iso: str
) -> list[AgentAlertRecord]:
    record = edit.record
    alerts: list[AgentAlertRecord] = []

    seen_before = record.latest_baseline_hash
    if rv.baseline_hash:
        record.latest_baseline_hash = rv.baseline_hash
        record.baseline_signed = rv.baseline_signed
    pinned, latest = record.pinned_baseline_hash, record.latest_baseline_hash
    replaced = bool(
        rv.baseline_hash and seen_before and seen_before != rv.baseline_hash
    )
    pin_ok = pinned is None or latest is None or pinned == latest
    if pin_ok and not (pinned is None and replaced):
        edit.clear_condition("baseline")
    elif rv.baseline_hash:
        severity, change = _baseline_change_text(rv.reason)
        alerts.append(
            AgentAlertRecord(
                event_id=edit.condition_event_id("baseline", rv.baseline_hash),
                agent_id=record.agent_id,
                category="release",
                severity=severity,
                summary=(
                    f"New file baseline on {record.label} waits for approval. "
                    "Approve it only if you created it."
                ),
                reason="baseline_hash_changed",
                diff_summary=(
                    f"pinned={(pinned or 'none')[:16]} got={rv.baseline_hash[:16]} {change}"
                ).strip(),
                observed_at=observed_at,
                received_at=now_iso,
            )
        )

    verdict_ok = rv.wp_core_ok and not any(
        flag is False
        for flag in (rv.manifest_signature_ok, rv.plugins_ok, rv.baseline_signed)
    )
    if rv.diff_items:
        record.last_release_diffs = list(rv.diff_items)
    elif verdict_ok and pin_ok:
        record.last_release_diffs = []
    if rv.manifest_id:
        record.manifest_id = rv.manifest_id

    nothing_checked = (
        verdict_ok
        and rv.wp_core_checked_files == 0
        and rv.manifest_signature_ok is None
        and rv.plugins_ok is None
        and rv.baseline_signed is None
        and not rv.diff_items
    )
    if nothing_checked and pin_ok:
        record.release_ok = None
        return alerts
    record.release_ok = verdict_ok and pin_ok
    if verdict_ok:
        edit.clear_condition("release")
        return alerts
    reason = _failure_reason(rv)
    alerts.append(
        AgentAlertRecord(
            event_id=edit.condition_event_id(
                "release", _release_fingerprint(reason, rv)
            ),
            agent_id=record.agent_id,
            category="release",
            severity="critical",
            summary=f"Release verification failed on {record.label}: {reason}",
            reason=reason,
            diff_summary=_format_diff_summary(rv.diff_items) or None,
            observed_at=observed_at,
            received_at=now_iso,
        )
    )
    return alerts


def _fim_alert(
    agent_id: str, item: FIMAlertItem, observed_at: str, now_iso: str
) -> AgentAlertRecord:
    return AgentAlertRecord(
        event_id=item.event_id,
        agent_id=agent_id,
        category="fim",
        severity=item.severity,
        summary=f"FIM [{item.zone}] {item.reason}: {item.path}",
        site_id=item.site_id,
        path=item.path,
        zone=item.zone,
        reason=item.reason,
        sha256=item.sha256,
        size_bytes=item.size_bytes,
        mode=item.mode,
        uid_name=item.uid_name,
        heuristics=item.heuristics,
        behaviors=item.behaviors,
        diff_summary=item.diff_summary,
        risk_score=item.risk_score,
        diff=item.diff,
        observed_at=item.observed_at or observed_at,
        received_at=now_iso,
    )


def _db_alert(agent_id: str, item: DBAnomalyItem, now_iso: str) -> AgentAlertRecord:
    return AgentAlertRecord(
        event_id=item.event_id,
        agent_id=agent_id,
        category="db",
        severity=item.severity,
        summary=(
            f"DB anomaly {item.type}"
            + (f" ({item.user_login})" if item.user_login else "")
            + (f" [{item.option_name}]" if item.option_name else "")
        ),
        site_id=item.site_id,
        anomaly_type=item.type,
        user_id=item.user_id,
        user_login=item.user_login,
        roles=item.roles,
        email_sha256_16=item.email_sha256_16,
        option_name=item.option_name,
        reason=item.detail,
        observed_at=item.observed_at,
        received_at=now_iso,
    )


def _proc_alert(agent_id: str, item: ProcAnomalyItem, now_iso: str) -> AgentAlertRecord:
    return AgentAlertRecord(
        event_id=item.event_id,
        agent_id=agent_id,
        category="proc",
        severity=item.severity,
        summary=(
            f"PROC {item.type}"
            + (f" ({item.process_name})" if item.process_name else "")
            + (f" -> {item.remote_addr}" if item.remote_addr else "")
        ),
        site_id=item.site_id,
        anomaly_type=item.type,
        path=item.exe_path,
        process_name=item.process_name,
        remote_addr=item.remote_addr,
        reason=item.detail or item.cmdline_summary,
        observed_at=item.observed_at,
        received_at=now_iso,
    )


_WEB_SUMMARIES = {
    "password_guessing": "Somebody is guessing passwords",
    "login_after_guessing": "Successful sign-in after many wrong passwords",
    "sensitive_file_served": "The web server handed out a sensitive file",
    "uploaded_php_ran": "A program in the uploads directory was started",
    "server_error_spike": "The site answers with many errors",
}


def _web_alert(
    agent_id: str, label: str, item: WebAnomalyItem, now_iso: str
) -> AgentAlertRecord:
    what = _WEB_SUMMARIES.get(item.type, f"Web event {item.type}")
    return AgentAlertRecord(
        event_id=item.event_id,
        agent_id=agent_id,
        category="web",
        severity=item.severity,
        summary=f"{what} on {label}" + (f": {item.path}" if item.path else ""),
        site_id=item.site_id,
        anomaly_type=item.type,
        path=item.path,
        remote_addrs=[str(ip) for ip in item.remote_addrs],
        reason=item.detail,
        diff_summary=f"count={item.count}" if item.count else None,
        observed_at=item.observed_at,
        received_at=now_iso,
    )


def _rejected_alert(
    edit: store.AgentEdit, rejected: Sequence[str], now_iso: str
) -> AgentAlertRecord:
    record = edit.record
    kinds = ", ".join(sorted(set(rejected)))
    return AgentAlertRecord(
        event_id=edit.condition_event_id("rejected", kinds),
        agent_id=record.agent_id,
        category="health",
        severity="high",
        summary=f"{len(rejected)} reports from {record.label} were not readable",
        reason="reports_rejected",
        diff_summary=kinds,
        observed_at=now_iso,
        received_at=now_iso,
    )


async def ingest_telemetry_batch(
    agent_id: str, batch: TelemetryBatch, rejected: Sequence[str] = ()
) -> int:
    now_iso = _now_iso()
    async with store.edit_agent(agent_id) as edit:
        record = edit.record
        alerts = await _note_frame(edit, batch.seq, batch.boot_id, now_iso)
        record.hostname = batch.host.hostname
        core_before = record.wp_version
        if batch.host.php_version:
            record.php_source = batch.host.php_source
        for field in ("wp_version", "wp_locale", "php_version", "web_server"):
            setattr(record, field, getattr(batch.host, field) or getattr(record, field))
        if batch.host.ip_addresses:
            record.ip_addresses = [str(ip) for ip in batch.host.ip_addresses]
        if batch.agent_version:
            record.agent_version = batch.agent_version

        if not rejected:
            edit.clear_condition("rejected")
        elif "rejected" in record.conditions or await store.acquire_event_cooldown(
            agent_id, "reports_rejected"
        ):
            alerts.append(_rejected_alert(edit, rejected, now_iso))
        if batch.release_verification is not None:
            record.release_checked_at = batch.timestamp
            alerts += _judge_release(
                edit, batch.release_verification, batch.timestamp, now_iso
            )
        alerts += [
            _fim_alert(agent_id, i, batch.timestamp, now_iso) for i in batch.fim_alerts
        ]
        alerts += [_db_alert(agent_id, i, now_iso) for i in batch.db_anomalies]
        alerts += [_proc_alert(agent_id, i, now_iso) for i in batch.proc_anomalies]
        alerts += [
            _web_alert(agent_id, record.label, i, now_iso) for i in batch.web_anomalies
        ]
        if batch.posture:
            await store.save_posture(agent_id, batch.posture, now_iso)
        core_changed = record.wp_version != core_before
        if batch.inventory is not None:
            await store.save_inventory(
                agent_id,
                StoredInventory(
                    received_at=now_iso,
                    items=batch.inventory.items,
                    omitted=batch.inventory.omitted,
                ),
            )

        accepted = await edit.add_alerts(alerts)
        await edit.settle_status()
        label = record.label
    await _announce(agent_id, label, accepted)
    if batch.inventory is not None or core_changed:
        request_vulnerability_check()
    return len(accepted)


def request_vulnerability_check() -> None:
    vulnerabilities.request_check(_announce)


async def check_vulnerabilities() -> int:
    return await vulnerabilities.run_check(_announce)


async def check_sites() -> int:
    return await site_watch.check_sites(_announce)


_AUDIT_PATHS_MAX = 20


def _audit_details(alert: AgentAlertRecord, label: str) -> dict[str, Any]:
    summary = alert.summary
    if alert.category == "db":
        summary = f"DB anomaly {alert.anomaly_type}"
    return {
        "agent_id": alert.agent_id,
        "label": label,
        "event_id": alert.event_id,
        "summary": summary,
        "path": alert.path,
        "zone": alert.zone,
        "reason": alert.reason,
        "behaviors": alert.behaviors,
        "diff_summary": alert.diff_summary,
        "risk_score": alert.risk_score,
        "process_name": alert.process_name,
        "remote_addr": alert.remote_addr,
        "anomaly_type": alert.anomaly_type,
        "option_name": alert.option_name,
    }


@dataclass
class _HeldPush:

    label: str
    count: int
    worst: AgentAlertRecord


_held: dict[tuple[str, str], _HeldPush] = {}
_held_tasks: set[asyncio.Task[None]] = set()


def _rank(alert: AgentAlertRecord) -> int:
    return _SEVERITY_RANK[alert.severity]


def _hold_push(
    agent_id: str,
    label: str,
    alert_id: str,
    count: int,
    worst: AgentAlertRecord,
    cooldown: int,
) -> None:
    held = _held.get((agent_id, alert_id))
    if held is not None:
        held.count += count
        held.worst = max(held.worst, worst, key=_rank)
        return
    _held[(agent_id, alert_id)] = _HeldPush(label, count, worst)
    task = asyncio.create_task(_send_held(agent_id, alert_id, cooldown))
    _held_tasks.add(task)
    task.add_done_callback(_held_tasks.discard)


async def _send_held(agent_id: str, alert_id: str, cooldown: int) -> None:
    await asyncio.sleep(cooldown)
    held = _held.pop((agent_id, alert_id), None)
    if held is None:
        return
    await store.acquire_push_cooldown(agent_id, alert_id, cooldown, _rank(held.worst))
    noun = "alert" if held.count == 1 else "alerts"
    await _push_admin_alert(
        alert_id=alert_id,
        title=f"WordPress ({held.label})",
        body=f"{held.count} more {noun} — {held.worst.summary}"[:200],
        severity=held.worst.severity,
    )


async def _announce(
    agent_id: str, label: str, alerts: Sequence[AgentAlertRecord]
) -> None:
    by_category: dict[str, list[AgentAlertRecord]] = {}
    for alert in alerts:
        by_category.setdefault(alert.category, []).append(alert)
    for category, batch in by_category.items():
        worst = max(batch, key=_rank)
        details = _audit_details(worst, label)
        if len(batch) > 1:
            details["count"] = len(batch)
            details["severities"] = dict(Counter(a.severity for a in batch))
            details["paths"] = [a.path for a in batch if a.path][:_AUDIT_PATHS_MAX]
        await audit_logger.log_security_event(
            event_type=f"wp_agent_{category}",
            severity=worst.severity,
            details=details,
        )

    groups: dict[str, list[AgentAlertRecord]] = {}
    for alert in alerts:
        if alert.severity in ("high", "critical"):
            groups.setdefault(_ALERT_IDS[alert.category], []).append(alert)

    cooldown = WPAgentConfig().WP_AGENT_PUSH_COOLDOWN_SECONDS
    for alert_id, group in groups.items():
        worst = max(group, key=_rank)
        if not await store.acquire_push_cooldown(
            agent_id, alert_id, cooldown, _rank(worst)
        ):
            _hold_push(agent_id, label, alert_id, len(group), worst, cooldown)
            continue
        body = worst.summary
        if len(group) > 1:
            body = f"{len(group)} alerts — {body}"
        await _push_admin_alert(
            alert_id=alert_id,
            title=f"WordPress ({label})",
            body=body[:200],
            severity=worst.severity,
        )


def _is_silent(record: WPAgentRecord, now: datetime) -> bool:
    if (
        record.status not in ("online", "degraded")
        or record.offline_alerted
        or not record.last_seen_at
    ):
        return False
    try:
        last_seen = datetime.fromisoformat(record.last_seen_at)
    except ValueError:
        return False
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=UTC)
    return (now - last_seen).total_seconds() > record.heartbeat_timeout_s


async def check_offline_agents() -> int:
    if not WPAgentConfig().WP_AGENT_ENABLED:
        return 0
    marked = 0
    for candidate in await store.list_agents():
        now = datetime.now(UTC)
        if not _is_silent(candidate, now):
            continue
        try:
            async with store.edit_agent(candidate.agent_id) as edit:
                record = edit.record
                if not _is_silent(record, now):
                    continue
                record.status = "offline"
                record.offline_alerted = True
                accepted = await edit.add_alerts(
                    [
                        _event_alert(
                            record,
                            "offline",
                            "high",
                            f"Agent {record.label} silent past "
                            f"{record.heartbeat_timeout_s}s",
                            "offline",
                            str(_epoch()),
                            _now_iso(),
                            f"last seen {record.last_seen_at}",
                        )
                    ]
                )
        except (WPAgentForbiddenError, WPAgentNotFoundError):
            continue
        await _announce(candidate.agent_id, candidate.label, accepted)
        marked += 1
    return marked
