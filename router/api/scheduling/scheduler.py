import asyncio
import re
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from api.infrastructure.system.command_executor import CommandExecutionResult

try:
    from apscheduler.events import EVENT_JOB_ERROR, EVENT_JOB_EXECUTED
    from apscheduler.schedulers.asyncio import AsyncIOScheduler
    from apscheduler.triggers.cron import CronTrigger
    from apscheduler.triggers.interval import IntervalTrigger

    APSCHEDULER_AVAILABLE = True
except ImportError:
    APSCHEDULER_AVAILABLE = False
    AsyncIOScheduler = None
    CronTrigger = None
    IntervalTrigger = None
    EVENT_JOB_EXECUTED = None
    EVENT_JOB_ERROR = None

from ..infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)

scheduler: AsyncIOScheduler | None = None


def get_scheduler() -> AsyncIOScheduler | None:
    global scheduler
    if not APSCHEDULER_AVAILABLE:
        return None
    if scheduler is None:
        scheduler = AsyncIOScheduler(
            timezone="UTC",
            job_defaults={
                "coalesce": True,
                "max_instances": 1,
                "misfire_grace_time": 3600,
            },
        )
        _install_tick_tracing(scheduler)
    return scheduler


def ensure_scheduler_started() -> AsyncIOScheduler | None:
    s = get_scheduler()
    if s is None:
        get_module_logger(__name__).warning(
            "APScheduler unavailable - periodic jobs disabled in this process"
        )
        return None
    if not s.running:
        s.start()
        get_module_logger(__name__).info(
            "Scheduler started on demand (this process owns a job set)"
        )
    return s


def warn_if_scheduler_idle(context: str) -> bool:
    s = get_scheduler()
    if s is None:
        return False
    if not s.running:
        get_module_logger(__name__).error(
            "%s registered jobs on a scheduler that is NOT running - they will "
            "never fire. Either call ensure_scheduler_started() first or move "
            "the registration into the process that owns the scheduler.",
            context,
        )
        return False
    return True


def _install_tick_tracing(s: AsyncIOScheduler) -> None:
    from ..infrastructure.observability.scheduler_tick_tracer import wrap_job

    original_add_job = s.add_job

    def _traced_add_job(func, *args, **kwargs):
        job_id = (
            kwargs.get("id")
            or (args[1] if len(args) > 1 else None)
            or getattr(func, "__name__", "anonymous")
        )
        return original_add_job(wrap_job(job_id)(func), *args, **kwargs)

    s.add_job = _traced_add_job


async def regenerate_crls():
    try:
        get_module_logger(__name__).info("Starting scheduled CRL regeneration")

        from ..certificates import InternalCAManager

        ca_manager = InternalCAManager()

        if not await ca_manager._root_ca_exists():
            get_module_logger(__name__).warning(
                "Root CA not found, skipping CRL regeneration"
            )
            return

        if not await ca_manager._intermediate_ca_exists():
            get_module_logger(__name__).warning(
                "Intermediate CA not found, skipping CRL regeneration"
            )
            return

        result = await ca_manager.generate_all_crls()

        if result.get("success"):
            get_module_logger(__name__).info(
                f"CRL regeneration completed successfully. "
                f"Root CRL: {result.get('root_crl_path', 'N/A')}, "
                f"Intermediate CRL: {result.get('intermediate_crl_path', 'N/A')}"
            )
        else:
            get_module_logger(__name__).error(
                f"CRL regeneration failed: {result.get('errors', [])}"
            )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error during CRL regeneration: {e}", exc_info=True
        )


async def periodic_device_discovery():
    try:
        get_module_logger(__name__).debug("Starting periodic device discovery")

        from api.devices.manager import device_manager

        discovered = await device_manager.discover_devices()
        get_module_logger(__name__).debug(
            f"Periodic device discovery completed - found {len(discovered)} devices"
        )

        try:
            from api.core.database import db

            await db.set(
                "device_discovery:last_ts",
                {"ts": datetime.now(UTC).isoformat()},
                expire=3600,
            )
        except Exception as marker_err:
            get_module_logger(__name__).debug(
                f"device_discovery:last_ts write skipped: {marker_err}"
            )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error during periodic device discovery: {e}"
        )


async def check_certificate_expiration():
    try:
        get_module_logger(__name__).debug("Starting certificate expiration check")

        warnings = []

        try:
            from ..certificates.expiration_monitor import cert_expiration_monitor

            await cert_expiration_monitor.run_check_once()
        except Exception as e:
            get_module_logger(__name__).error(
                f"Certificate expiration monitor pass failed: {e}", exc_info=True
            )

        try:
            from ..certificates.local_issuer import get_local_cert_issuer

            issuer = get_local_cert_issuer()
            outcome = await issuer.auto_renew_due(actor="scheduler")
            if outcome["renewed"]:
                get_module_logger(__name__).info(
                    "Auto-renewed local certs: %s",
                    ", ".join(outcome["renewed"]),
                )
                for domain in outcome["renewed"]:
                    warnings.append(
                        f"Local cert for {domain} was renewed for the device's "
                        "existing key; download it from Certificates and "
                        "install it on the device"
                    )
            if outcome["flagged_needs_renew"]:
                for domain in outcome["flagged_needs_renew"]:
                    warnings.append(
                        f"Local cert for {domain} is in the renewal window "
                        "but auto_renew is disabled"
                    )
            if outcome["failed"]:
                get_module_logger(__name__).error(
                    "Auto-renew failed for local certs: %s",
                    ", ".join(outcome["failed"]),
                )
        except Exception as e:
            get_module_logger(__name__).error(
                f"Local-cert auto-renewal step failed: {e}", exc_info=True
            )

        for warning in warnings:
            get_module_logger(__name__).warning(
                f"Certificate expiration warning: {warning}"
            )

        if not warnings:
            get_module_logger(__name__).debug(
                "Certificate expiration check completed - no issues"
            )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error during certificate expiration check: {e}", exc_info=True
        )


def _format_remaining(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds >= 172800:
        return f"{seconds // 86400} days"
    if seconds >= 7200:
        return f"{seconds // 3600} hours"
    if seconds >= 120:
        return f"{seconds // 60} minutes"
    return f"{seconds} seconds"


_PASSKEY_EXPIRY_THRESHOLDS: list[tuple[int, str]] = [
    (95, "critical"),
    (90, "high"),
    (75, "medium"),
    (50, "low"),
]
_PASSKEY_ALERT_RESEND_SECONDS = 86400


async def check_passkey_expiration() -> None:
    try:
        from ..core.config import get_config
        from ..core.database import db

        max_age = get_config().security.WEBAUTHN_MAX_CREDENTIAL_AGE
        if max_age <= 0:
            return

        try:
            cred_keys = await db.keys("user_webauthn_creds:*")
        except Exception as scan_err:
            get_module_logger(__name__).warning(
                f"Passkey expiry scan: Redis SCAN failed: {scan_err}"
            )
            return

        if not cred_keys:
            return

        now = datetime.now(UTC)
        for credentials in await db.mget(cred_keys):
            if isinstance(credentials, list):
                for credential in credentials:
                    if isinstance(credential, dict):
                        await _check_passkey_expiry_reminder(credential, now, max_age)
    except Exception as exc:
        get_module_logger(__name__).warning(f"Passkey expiration check failed: {exc}")


def _parse_passkey_timestamp(value: object) -> datetime:
    timestamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return timestamp.replace(tzinfo=UTC) if timestamp.tzinfo is None else timestamp


async def _check_passkey_expiry_reminder(
    credential: dict[str, Any], now: datetime, max_age: int
) -> None:
    from ..core.database import db

    created_raw = credential.get("created_at")
    credential_id = credential.get("credential_id")
    if credential.get("is_active") is False or not created_raw or not credential_id:
        return
    try:
        created = _parse_passkey_timestamp(created_raw)
    except Exception:
        return

    age = (now - created).total_seconds()
    remaining = max_age - age
    if remaining <= 0:
        return
    percent_elapsed = (age / max_age) * 100
    crossed = next(
        (
            (pct, severity)
            for pct, severity in _PASSKEY_EXPIRY_THRESHOLDS
            if percent_elapsed >= pct
        ),
        None,
    )
    if crossed is None:
        return

    threshold_pct, severity = crossed
    alert_key = f"last_alert:passkey:{credential_id}:{threshold_pct}"
    try:
        last_sent = await db.get(alert_key)
        if last_sent:
            last_dt = _parse_passkey_timestamp(last_sent)
            if (now - last_dt).total_seconds() < _PASSKEY_ALERT_RESEND_SECONDS:
                return
    except Exception:
        pass

    await _publish_passkey_expiry_reminder(
        credential,
        str(credential_id)[:16],
        severity,
        percent_elapsed,
        remaining,
        created + timedelta(seconds=max_age),
    )
    try:
        await db.set(alert_key, now.isoformat(), expire=_PASSKEY_ALERT_RESEND_SECONDS)
    except Exception:
        pass


async def _publish_passkey_expiry_reminder(
    cred: dict[str, Any],
    credential_label: str,
    severity: str,
    percent_elapsed: float,
    remaining: float,
    expires_at: datetime,
) -> None:
    from ..infrastructure.logging.audit_logger import audit_logger

    username = cred.get("user_id") or "admin"
    credential_name = cred.get("name") or "passkey"
    remaining_human = _format_remaining(remaining)
    expires_at_iso = expires_at.isoformat()
    remediation = (
        "Register a replacement passkey now (Admin → Security "
        "Keys) so rotation completes before this one expires, and "
        "keep a recovery seed (Admin → Recovery) as a break-glass. "
        "When it expires you will lose admin access until recovery."
    )

    try:
        await audit_logger.log_security_event(
            event_type="passkey_expiring_soon",
            username=username,
            severity=severity,
            details={
                "credential_id": credential_label,
                "credential_name": credential_name,
                "percent_elapsed": round(percent_elapsed, 1),
                "remaining": remaining_human,
                "expires_at": expires_at_iso,
                "remediation": remediation,
            },
        )
    except Exception as audit_err:
        get_module_logger(__name__).warning(
            f"passkey_expiring_soon emit failed for " f"{credential_label}: {audit_err}"
        )

    if severity in ("high", "critical"):
        try:
            from ..infrastructure.notifications.notification_system import (  # noqa: E501
                notification_system,
            )

            await notification_system.send_admin_security_alert(
                alert_id="credential_expiring",
                title=f"Passkey '{credential_name}' expires in {remaining_human}",
                message=(
                    f"Your admin passkey will be rejected at login in "
                    f"{remaining_human} ({round(percent_elapsed)}% of its "
                    f"configured lifetime elapsed). {remediation}"
                ),
                data={
                    "credential_id": credential_label,
                    "expires_at": expires_at_iso,
                },
                severity=severity,
            )
        except Exception as notify_err:
            get_module_logger(__name__).warning(
                f"passkey expiry admin notification failed: {notify_err}"
            )


_redis_slowlog_seen: set[tuple[int, int]] = set()


async def _scrape_redis_slowlog(client: Any) -> None:
    from ..monitoring.metrics import (
        redis_slowlog_entries_total,
        redis_slowlog_max_duration_seconds,
    )

    entries = await client.execute_command("SLOWLOG", "GET", 128)
    current: set[tuple[int, int]] = set()
    max_duration_s = 0.0
    for entry in entries or ():
        try:
            event_id = (int(entry[0]), int(entry[1]))
            duration_us = int(entry[2])
            command = entry[3][0]
            if not isinstance(command, (str, bytes)):
                continue
            cmd_name = (
                command.decode() if isinstance(command, bytes) else command
            ).upper()
        except (IndexError, TypeError, ValueError):
            continue
        if duration_us < 0 or event_id in current:
            continue
        current.add(event_id)
        if event_id in _redis_slowlog_seen:
            continue
        redis_slowlog_entries_total.labels(command=cmd_name).inc()
        max_duration_s = max(max_duration_s, duration_us / 1_000_000.0)
        get_module_logger(__name__).info(
            "redis_slowlog command=%s duration_ms=%.2f entry_id=%s",
            cmd_name,
            duration_us / 1000,
            event_id[0],
        )
    _redis_slowlog_seen.clear()
    _redis_slowlog_seen.update(current)
    redis_slowlog_max_duration_seconds.set(max_duration_s)


async def _scrape_redis_latency(client: Any) -> None:
    from ..monitoring.metrics import redis_latency_event_seconds

    for sample in await client.execute_command("LATENCY", "LATEST") or ():
        try:
            event = sample[0]
            if not isinstance(event, (str, bytes)):
                continue
            event_name = event.decode() if isinstance(event, bytes) else event
            latency_ms = int(sample[2])
        except (IndexError, TypeError, ValueError):
            continue
        if latency_ms >= 0:
            redis_latency_event_seconds.labels(event=event_name).set(
                latency_ms / 1000.0
            )


async def scrape_redis_observability() -> None:
    from redis.exceptions import NoPermissionError

    from ..core.database import get_db
    from ..monitoring.redis_memory import check_redis_memory

    try:
        backend = get_db().redis_backend
    except Exception as exc:
        get_module_logger(__name__).warning(f"Redis observability scrape failed: {exc}")
        return
    client = getattr(backend, "client", None)
    if client is None:
        return

    for collect in (check_redis_memory, _scrape_redis_slowlog, _scrape_redis_latency):
        try:
            await collect(client)
        except NoPermissionError:
            continue
        except Exception as exc:
            get_module_logger(__name__).warning(
                f"Redis observability scrape failed ({collect.__name__}): {exc}"
            )


async def sweep_ipv6_cross_bridge_rules():
    try:
        from ..auth.services.zone_assigner import ZoneAssigner

        removed = await ZoneAssigner.sweep_stale_ipv6_cross_bridge_rules()
        if removed:
            get_module_logger(__name__).info(
                f"F-09 sweeper: removed {removed} stale ip6tables cross-bridge rules"
            )
    except Exception as e:
        get_module_logger(__name__).warning(f"IPv6 cross-bridge sweeper failed: {e}")


async def cleanup_captive_portal_pending():
    try:
        from ..network.captive_portal.portal import captive_portal_manager

        await captive_portal_manager.cleanup_expired_devices()
    except Exception as e:
        get_module_logger(__name__).warning(
            f"Captive-portal pending cleanup failed: {e}"
        )


async def reconcile_ips_isolation():
    try:
        from ..detection.enforcement_gate import reconcile_ips_enforcement

        await reconcile_ips_enforcement()
    except Exception as e:
        get_module_logger(__name__).warning(f"IPS isolation reconcile failed: {e}")


async def cleanup_expired_firewall_rules():
    try:
        from ..network.firewall import firewall_manager

        await firewall_manager.cleanup_expired_rules()
    except Exception as e:
        get_module_logger(__name__).warning(
            f"Expired firewall-rule cleanup failed: {e}"
        )


async def cleanup_expired_encrypted_files() -> None:
    try:
        from api.core.config import _get_system_value
        from api.core.database import db

        if db.file_backend is None:
            return
        budget = _get_system_value("ENCRYPTED_EXPIRY_SWEEP_BUDGET_SEC", 20, int)
        await db.file_backend.cleanup_expired_keys(budget_seconds=max(1, budget))
    except Exception as exc:
        get_module_logger(__name__).warning(
            "Expired encrypted file sweep failed: %s", type(exc).__name__
        )


async def scan_dsar_sla_warnings():
    try:
        from datetime import datetime as _dt

        from ..core.database import db
        from ..infrastructure.logging.audit_logger import audit_logger

        now = _dt.now(UTC)
        warning_threshold = timedelta(days=25)

        try:
            request_keys = await db.keys("gdpr_request:*")
        except Exception as scan_err:
            get_module_logger(__name__).warning(
                f"DSAR SLA scan: Redis SCAN failed: {scan_err}"
            )
            return

        if not request_keys:
            return

        records = await db.mget(request_keys)
        for key, record in zip(request_keys, records, strict=False):
            if not record or not isinstance(record, dict):
                continue
            status = (record.get("status") or "").lower()
            if status == "completed":
                continue
            ts_raw = (
                record.get("timestamp")
                or record.get("requested_at")
                or record.get("request_ts")
            )
            if not ts_raw:
                continue
            try:
                request_ts = _dt.fromisoformat(str(ts_raw).replace("Z", "+00:00"))
                if request_ts.tzinfo is None:
                    request_ts = request_ts.replace(tzinfo=UTC)
                age = now - request_ts
            except Exception:
                continue
            if age < warning_threshold:
                continue
            try:
                await audit_logger.log_security_event(
                    event_type="dsar_sla_warning",
                    severity="high",
                    details={
                        "request_key": key,
                        "status": status or "unknown",
                        "age_days": age.days,
                        "remediation": (
                            "GDPR Art. 12(3) requires action within 30 days. "
                            "Action the request via `gadnet gdpr {export|erase}` "
                            "or update its status to completed."
                        ),
                    },
                )
            except Exception as audit_err:
                get_module_logger(__name__).warning(
                    f"DSAR SLA warning emission failed for {key}: {audit_err}"
                )
    except Exception as e:
        get_module_logger(__name__).warning(f"DSAR SLA scan failed: {e}")


async def snapshot_audit_chain_anchor() -> None:
    try:
        from datetime import UTC as _UTC
        from datetime import datetime as _dt
        from pathlib import Path as _Path

        from api.core.config import _get_system_value
        from api.core.database import db as _db

        head_key = _get_system_value("AUDIT_CHAIN_HEAD_KEY", "audit_chain:head")
        anchor_dir = _get_system_value(
            "AUDIT_CHAIN_ANCHOR_DIR", "/var/lib/gadnet/audit"
        )
        head = await _db.get(head_key)
        if not head:
            get_module_logger(__name__).warning(
                "Audit chain anchor: chain head empty — skipping snapshot"
            )
            return
        anchor_path = _Path(anchor_dir)
        anchor_path.mkdir(parents=True, exist_ok=True)
        today = _dt.now(_UTC).strftime("%Y-%m-%d")
        out = anchor_path / f"chain-head-{today}.txt"
        staged = anchor_path / f".{out.name}.tmp"
        staged.unlink(missing_ok=True)
        staged.write_text(
            f"{head}\n{_dt.now(_UTC).isoformat()}\n",
            encoding="utf-8",
        )
        staged.chmod(0o644)
        staged.replace(out)
        get_module_logger(__name__).info(
            "Audit chain anchored to %s (head=%s)",
            out,
            head[:16] + "...",
        )
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"Audit chain daily anchor failed: {exc}", exc_info=True
        )


async def retrain_persist_anomaly_model() -> None:
    try:
        from api.detection import anomaly_detector as ad

        retrained = await ad.retrain_model()
        if retrained:
            await ad.persist_model()
            get_module_logger(__name__).info(
                "Tier 2 anomaly model retrained and persisted"
            )
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"Anomaly model retrain/persist failed: {exc}", exc_info=True
        )


async def rotate_vapid_keypair_if_due() -> None:
    try:
        from datetime import UTC, datetime, timedelta

        from api.core.config import _get_system_value
        from api.core.database import db
        from api.infrastructure.crypto.vapid import (
            VAPID_KEYPAIR_KEY,
            rotate_keypair,
        )

        record = await db.get(VAPID_KEYPAIR_KEY)
        if not isinstance(record, dict):
            return

        try:
            rotation_days = int(_get_system_value("VAPID_ROTATION_DAYS", "365"))
        except (TypeError, ValueError):
            rotation_days = 365

        created_raw = record.get("created_at")
        if created_raw:
            try:
                created_at = datetime.fromisoformat(created_raw)
            except (TypeError, ValueError):
                created_at = None
        else:
            created_at = None

        if created_at is not None and (
            datetime.now(UTC) - created_at < timedelta(days=rotation_days)
        ):
            return

        await rotate_keypair()
        get_module_logger(__name__).info(
            f"VAPID keypair rotated (cadence {rotation_days}d)"
        )
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"VAPID rotation check failed: {exc}", exc_info=True
        )


async def sample_metrics_history() -> None:
    from ..monitoring import metrics_history

    try:
        from ..monitoring.system_info import system_info_collector

        info = await system_info_collector.get_system_info()
        cpu = (info.get("cpu") or {}).get("usage_percent")
        if cpu is not None:
            await metrics_history.record("cpu_percent", cpu)
        ram = (info.get("memory") or {}).get("usage_percent")
        if ram is not None:
            await metrics_history.record("ram_percent", ram)
        temp = (info.get("cpu_temperature") or {}).get("celsius")
        if temp is not None:
            await metrics_history.record("cpu_temp", temp)
    except Exception as exc:
        get_module_logger(__name__).debug(f"metrics sample (system) failed: {exc}")

    try:
        from ..network.dns_filter.dns_stats import dns_stats_aggregator

        dns: dict | None = await dns_stats_aggregator.read_snapshot_from_redis()
        if dns is None and not dns_stats_aggregator.is_empty():
            dns = await dns_stats_aggregator.get_stats()
        if dns is not None:
            await metrics_history.record("dns_qps", dns.get("qps"))
            await metrics_history.record(
                "dns_blocked_per_min", dns.get("blocked_per_min")
            )
    except Exception as exc:
        get_module_logger(__name__).debug(f"metrics sample (dns) failed: {exc}")

    try:
        from api.detection import anomaly_detector as ad

        stats = await ad.get_detection_stats()
        active = stats.get("active_alerts")
        if isinstance(active, (int, float)) and not isinstance(active, bool):
            await metrics_history.record("threats_blocked", active)
    except Exception as exc:
        get_module_logger(__name__).debug(f"metrics sample (threats) failed: {exc}")

    try:
        from ..cache.advanced_cache import advanced_cache

        panel = await advanced_cache.get("cache:admin:dashboard:panel:security_summary")
        if isinstance(panel, dict):
            failed_auth = panel.get("failed_auth_24h")
            if isinstance(failed_auth, (int, float)):
                await metrics_history.record("failed_auth", failed_auth)
    except Exception as exc:
        get_module_logger(__name__).debug(f"metrics sample (failed_auth) failed: {exc}")


def _scheduled_time_due(current) -> str | None:
    from datetime import datetime as _dt

    from api.updates.models import UpdatePhase

    raw = current.scheduled_apply_at
    if not raw or current.phase_enum is not UpdatePhase.PENDING_APPROVAL:
        return None
    try:
        at = _dt.fromisoformat(raw)
    except ValueError:
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    return raw if at <= _dt.now(UTC) else None


async def maybe_apply_scheduled_update() -> None:
    from datetime import datetime as _dt

    from api.core.config import get_config
    from api.updates import applier, state
    from api.updates.models import UpdatePhase
    from api.updates.planner import in_maintenance_window

    cfg = get_config().updates
    if not cfg.ENABLED:
        return

    current = state.load(cfg.STAGING_DIR)
    due_at = _scheduled_time_due(current)
    if due_at is not None:
        if current.scheduled_target != current.available_version:
            state.set_phase(
                cfg.STAGING_DIR,
                current.phase_enum,
                scheduled_apply_at="",
                scheduled_target="",
            )
            return
        state.set_phase(
            cfg.STAGING_DIR,
            UpdatePhase.SCHEDULED,
            last_apply_at=_dt.now(UTC).isoformat(),
            last_error="",
            scheduled_apply_at="",
            scheduled_target="",
        )
        get_module_logger(__name__).info(
            "Installing %s at the time the admin chose (%s)",
            current.available_version,
            due_at,
        )
    elif current.phase_enum is not UpdatePhase.SCHEDULED or not in_maintenance_window(
        _dt.now(), cfg.WINDOW_START, cfg.WINDOW_END
    ):
        return

    try:
        applier.preflight(cfg.STAGING_DIR)
        applier.spawn(cfg.STAGING_DIR, track="app")
    except applier.ApplyRefused as exc:
        state.set_phase(
            cfg.STAGING_DIR,
            (UpdatePhase.PENDING_APPROVAL if exc.permanent else UpdatePhase.SCHEDULED),
            last_error=str(exc),
        )
        get_module_logger(__name__).warning(
            "Scheduled update refused (%s): %s",
            "permanent" if exc.permanent else "transient",
            exc,
        )


def job_listener(event):
    exc = event.exception
    if exc:
        if isinstance(exc, asyncio.CancelledError):
            get_module_logger(__name__).info(
                f"Scheduled job {event.job_id} cancelled (shutdown)"
            )
            return
        get_module_logger(__name__).error(
            f"Scheduled job {event.job_id} failed: {exc}",
            exc_info=(type(exc), exc, exc.__traceback__),
        )
    else:
        get_module_logger(__name__).debug(
            f"Scheduled job {event.job_id} completed successfully"
        )


def _register_certificate_jobs(job_scheduler: AsyncIOScheduler) -> None:
    from api.core.worker_mode import is_separate_worker_mode

    _worker_owns_scheduler = is_separate_worker_mode()
    job_scheduler.add_job(
        regenerate_crls,
        trigger=CronTrigger(hour="2,14", minute=0),
        id="crl_regeneration",
        name="CRL Regeneration",
        replace_existing=True,
    )
    get_module_logger(__name__).info(
        "Scheduled CRL regeneration job (every 12h at 02:00 and 14:00 UTC)"
    )

    job_scheduler.add_job(
        check_certificate_expiration,
        trigger=CronTrigger(hour=6, minute=0),
        id="cert_expiration_check",
        name="Certificate Expiration Check",
        replace_existing=True,
    )
    get_module_logger(__name__).info(
        "Scheduled certificate expiration check (daily at 06:00 UTC)"
    )

    if not _worker_owns_scheduler:
        from ..certificates.household_cert import (
            renew_household_certificate_job,
        )

        job_scheduler.add_job(
            renew_household_certificate_job,
            trigger=CronTrigger(hour=6, minute=10),
            id="household_cert_renewal",
            name="Household certificate renewal",
            replace_existing=True,
        )

    try:
        from api.core.config import get_config

        if get_config().security.WEBAUTHN_MAX_CREDENTIAL_AGE > 0:
            job_scheduler.add_job(
                check_passkey_expiration,
                trigger=CronTrigger(hour=6, minute=15),
                id="passkey_expiration_check",
                name="WebAuthn Passkey Expiration Reminder",
                replace_existing=True,
            )
            get_module_logger(__name__).info(
                "Scheduled passkey expiration reminder (daily at 06:15 UTC)"
            )
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"Could not schedule passkey expiration reminder: {exc}"
        )


def _register_device_discovery_jobs(job_scheduler: AsyncIOScheduler) -> None:
    job_scheduler.add_job(
        periodic_device_discovery,
        trigger=IntervalTrigger(seconds=60, jitter=5),
        id="device_discovery",
        name="Periodic Device Discovery",
        replace_existing=True,
    )
    get_module_logger(__name__).info(
        "Scheduled periodic device discovery (every 60 seconds)"
    )

    async def _check_silent_browsers() -> None:
        from api.browser.heartbeat import (
            check_silent_browsers,
            check_silent_call_protection,
        )

        await check_silent_browsers()
        await check_silent_call_protection()

    job_scheduler.add_job(
        _check_silent_browsers,
        trigger=IntervalTrigger(minutes=5, jitter=20),
        id="browser_silent_check",
        name="GADNET Browser silent-at-home check",
        replace_existing=True,
    )


def _register_threat_and_alert_jobs(job_scheduler: AsyncIOScheduler) -> None:
    from api.core.worker_mode import is_separate_worker_mode

    _worker_owns_scheduler = is_separate_worker_mode()

    async def _run_threat_ip_refresh() -> None:
        from api.network.threat_ip import run_refresh_tick

        await run_refresh_tick()

    async def _run_threat_ip_hits() -> None:
        from api.network.threat_ip import run_hit_tick

        await run_hit_tick()

    job_scheduler.add_job(
        _run_threat_ip_refresh,
        trigger=IntervalTrigger(minutes=10, jitter=60),
        id="threat_ip_refresh",
        name="Threat-intel IP blocklist refresh",
        replace_existing=True,
        next_run_time=datetime.now(UTC) + timedelta(minutes=2),
    )
    job_scheduler.add_job(
        _run_threat_ip_hits,
        trigger=IntervalTrigger(seconds=60, jitter=7),
        id="threat_ip_hits",
        name="Threat-intel IP blocklist hits",
        replace_existing=True,
    )

    async def _run_alert_watch() -> None:
        from api.infrastructure.notifications.alert_watch import run_alert_watch

        await run_alert_watch()

    job_scheduler.add_job(
        _run_alert_watch,
        trigger=IntervalTrigger(seconds=60, jitter=7),
        id="admin_alert_watch",
        name="Admin alerts: update outcome and DNS fail-open",
        replace_existing=True,
    )

    if not _worker_owns_scheduler:

        async def _run_post_update_reboot() -> None:
            from api.updates.post_update_reboot import run_job

            await run_job()

        job_scheduler.add_job(
            _run_post_update_reboot,
            trigger=IntervalTrigger(seconds=60, jitter=5),
            id="post_update_reboot",
            name="Reboot to finish an update that asked for it",
            replace_existing=True,
        )

    job_scheduler.add_job(
        scrape_redis_observability,
        trigger=IntervalTrigger(seconds=60, jitter=5),
        id="redis_observability_scrape",
        name="Redis SLOWLOG / LATENCY scrape",
        replace_existing=True,
    )
    get_module_logger(__name__).info(
        "Scheduled Redis observability scrape (every 60 seconds, jitter +/-5s)"
    )


def _register_key_rotation_jobs(job_scheduler: AsyncIOScheduler) -> None:
    from api.core.worker_mode import is_separate_worker_mode

    if is_separate_worker_mode():
        return
    job_scheduler.add_job(
        auto_rotate_expired_keys,
        trigger=CronTrigger(hour=3, minute=0),
        id="key_rotation",
        name="Automatic Key Rotation",
        replace_existing=True,
    )
    get_module_logger(__name__).info(
        "Scheduled automatic key rotation (daily at 03:00 UTC)"
    )

    job_scheduler.add_job(
        cleanup_old_keys,
        trigger=IntervalTrigger(hours=6, jitter=300),
        id="old_key_cleanup",
        name="Old Key Cleanup",
        replace_existing=True,
    )
    get_module_logger(__name__).info("Scheduled old key cleanup (every 6 hours)")


def _register_retention_jobs(job_scheduler: AsyncIOScheduler) -> None:

    async def _printer_job_retention_sweep() -> None:
        try:
            from api.core.database import get_db
            from api.network.printing.job_retention import sweep_expired

            db = get_db()
            if not db.use_redis or not db.redis_backend or not db.redis_backend.client:
                return
            client = db.redis_backend.client
            purged, errors = await sweep_expired(redis_client=client)
            if purged or errors:
                get_module_logger(__name__).info(
                    f"printer retention sweep: purged={purged} errors={errors}"
                )
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"printer retention sweep failed: {exc!r}"
            )

    job_scheduler.add_job(
        _printer_job_retention_sweep,
        trigger=IntervalTrigger(hours=1, jitter=120),
        id="printer_job_retention_sweep",
        name="Printer audit-mode job retention sweep",
        replace_existing=True,
    )
    get_module_logger(__name__).info(
        "Scheduled printer audit-mode job retention sweep (hourly)"
    )

    async def _device_policy_retention_sweep() -> None:
        try:
            from api.devices.policies import policy_manager

            result = await policy_manager.cleanup_expired_policies(
                inactive_days=90, grace_period_days=7, dry_run=False
            )
            if result.get("cleaned") or not result.get("success", True):
                get_module_logger(__name__).info(
                    "device policy retention sweep: checked=%s cleaned=%s "
                    "skipped=%s success=%s",
                    result.get("total_checked", 0),
                    result.get("cleaned", 0),
                    result.get("skipped", 0),
                    result.get("success"),
                )
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"device policy retention sweep failed: {exc!r}"
            )

    job_scheduler.add_job(
        _device_policy_retention_sweep,
        trigger=IntervalTrigger(days=7, jitter=3600),
        id="device_policy_retention_sweep",
        name="Device policy retention sweep",
        replace_existing=True,
    )
    get_module_logger(__name__).info("Scheduled device policy retention sweep (weekly)")


def _register_update_jobs(job_scheduler: AsyncIOScheduler) -> None:
    from api.core.worker_mode import is_separate_worker_mode

    if is_separate_worker_mode():
        return
    try:
        from api.core.config import get_config

        _upd = get_config().updates
        _upd_enabled = _upd.ENABLED
        _upd_interval = _upd.CHECK_INTERVAL_HOURS
    except Exception:
        _upd_enabled = False
        _upd_interval = 6

    if _upd_enabled:

        async def _run_update_check() -> None:
            from api.updates.checker import run_update_check

            await run_update_check(triggered_by="scheduler")

        job_scheduler.add_job(
            _run_update_check,
            trigger=IntervalTrigger(hours=_upd_interval),
            id="update_check",
            name="Signed update check",
            replace_existing=True,
            misfire_grace_time=60 * 30,
        )

        job_scheduler.add_job(
            maybe_apply_scheduled_update,
            trigger=IntervalTrigger(minutes=1, jitter=10),
            id="update_window_apply",
            name="Apply scheduled update in the maintenance window",
            replace_existing=True,
        )
        get_module_logger(__name__).info(
            f"Scheduled update check (every {_upd_interval}h) and "
            "maintenance-window applier (every minute)"
        )
    else:
        get_module_logger(__name__).info(
            "System updates disabled (UPDATE_ENABLED=false) - no jobs scheduled"
        )


def _register_network_reconciliation_jobs(job_scheduler: AsyncIOScheduler) -> None:
    from api.core.worker_mode import is_separate_worker_mode

    _worker_owns_scheduler = is_separate_worker_mode()
    try:
        from api.core.config import get_config

        interval_minutes = get_config().network.IP_RECONCILER_INTERVAL_MINUTES
    except Exception:
        interval_minutes = 3
    job_scheduler.add_job(
        run_ip_reconciler,
        trigger=IntervalTrigger(minutes=interval_minutes),
        id="ip_zone_reconciler",
        name="IP Zone Reconciler",
        replace_existing=True,
    )
    get_module_logger(__name__).info(
        f"Scheduled IP zone reconciler (every {interval_minutes} minutes)"
    )

    try:
        from api.core.config import get_config

        lbu_interval_minutes = get_config().network.LBU_COMMIT_INTERVAL_MINUTES
    except Exception:
        lbu_interval_minutes = 15
    if not _worker_owns_scheduler:
        job_scheduler.add_job(
            run_lbu_commit_if_dirty,
            trigger=IntervalTrigger(minutes=lbu_interval_minutes, jitter=30),
            id="lbu_commit_if_dirty",
            name="Periodic LBU commit (if dirty)",
            replace_existing=True,
        )
        get_module_logger(__name__).info(
            "Scheduled periodic LBU commit-if-dirty "
            f"(every {lbu_interval_minutes} minutes)"
        )

    job_scheduler.add_job(
        cleanup_stale_devices,
        trigger=CronTrigger(hour=4, minute=0),
        id="stale_device_cleanup",
        name="Stale Device Cleanup",
        replace_existing=True,
    )
    get_module_logger(__name__).info(
        "Scheduled stale device cleanup (daily at 04:00 UTC)"
    )

    job_scheduler.add_job(
        scan_dsar_sla_warnings,
        trigger=CronTrigger(hour=5, minute=0),
        id="dsar_sla_scan",
        name="GDPR DSAR 25-day SLA scan",
        replace_existing=True,
    )
    get_module_logger(__name__).info(
        "Scheduled DSAR 25-day SLA warning scan (daily at 05:00 UTC)"
    )

    job_scheduler.add_job(
        sweep_ipv6_cross_bridge_rules,
        trigger=IntervalTrigger(hours=1, jitter=120),
        id="ipv6_xbridge_sweeper",
        name="IPv6 cross-bridge stale-rule sweeper",
        replace_existing=True,
    )
    get_module_logger(__name__).info(
        "Scheduled IPv6 cross-bridge stale-rule sweeper (every 1 h)"
    )


def _register_encrypted_store_jobs(job_scheduler: AsyncIOScheduler) -> None:
    from api.core.config import _get_system_value

    minutes = int(_get_system_value("ENCRYPTED_EXPIRY_SWEEP_MINUTES", 10, int))
    if minutes <= 0:
        return
    job_scheduler.add_job(
        cleanup_expired_encrypted_files,
        trigger=IntervalTrigger(minutes=minutes, jitter=30),
        id="encrypted_expiry_sweep",
        name="Expired Encrypted File Sweep",
        max_instances=1,
        coalesce=True,
        replace_existing=True,
    )


def _register_firewall_maintenance_jobs(job_scheduler: AsyncIOScheduler) -> None:
    from api.core.config import _get_system_value as _sysval

    _fw_cleanup_sec = max(
        30, int(_sysval("FIREWALL_EXPIRED_RULE_CLEANUP_SEC", 300, int))
    )
    job_scheduler.add_job(
        cleanup_expired_firewall_rules,
        trigger=IntervalTrigger(seconds=_fw_cleanup_sec, jitter=15),
        id="firewall_expired_rule_cleanup",
        name="Expired Firewall Rule Cleanup",
        replace_existing=True,
    )
    get_module_logger(__name__).info(
        "Scheduled expired firewall-rule cleanup (every %ss)", _fw_cleanup_sec
    )

    _ips_reconcile_sec = int(_sysval("IPS_RECONCILE_INTERVAL_SEC", 60, int))
    if _ips_reconcile_sec > 0:
        job_scheduler.add_job(
            reconcile_ips_isolation,
            trigger=IntervalTrigger(seconds=max(15, _ips_reconcile_sec), jitter=5),
            id="ips_isolation_reconcile",
            name="IPS Isolation Reconcile",
            replace_existing=True,
            next_run_time=datetime.now(UTC),
        )
        get_module_logger(__name__).info(
            "Scheduled IPS isolation reconcile (every %ss, first pass now)",
            _ips_reconcile_sec,
        )
    else:
        get_module_logger(__name__).warning(
            "IPS_RECONCILE_INTERVAL_SEC=0 - an IPS isolation will only be "
            "lifted by an admin pressing release"
        )

    _portal_cleanup_sec = max(60, int(_sysval("CAPTIVE_PORTAL_CLEANUP_SEC", 300, int)))
    job_scheduler.add_job(
        cleanup_captive_portal_pending,
        trigger=IntervalTrigger(seconds=_portal_cleanup_sec, jitter=15),
        id="captive_portal_pending_cleanup",
        name="Captive Portal Pending Cleanup",
        replace_existing=True,
        next_run_time=datetime.now(UTC),
    )
    get_module_logger(__name__).info(
        "Scheduled captive-portal pending cleanup (every %ss, first pass now)",
        _portal_cleanup_sec,
    )


def _register_probe_and_anomaly_jobs(job_scheduler: AsyncIOScheduler) -> None:
    job_scheduler.add_job(
        run_arp_conflict_scan,
        trigger=IntervalTrigger(seconds=60, jitter=5),
        id="arp_conflict_scan",
        name="ARP Conflict Detection",
        replace_existing=True,
    )
    get_module_logger(__name__).info(
        "Scheduled ARP conflict detection scan (every 60 seconds)"
    )

    job_scheduler.add_job(
        rotate_vapid_keypair_if_due,
        trigger=CronTrigger(hour=4, minute=30),
        id="vapid_keypair_rotation",
        name="VAPID Keypair Rotation",
        replace_existing=True,
    )
    get_module_logger(__name__).info(
        "Scheduled VAPID keypair rotation check (daily at 04:30 UTC)"
    )

    try:
        from api.core.config import get_config
        from api.detection import ML_TIER2_AVAILABLE

        _mon = get_config().monitoring
        if _mon.ANOMALY_DETECTION_ENABLED and ML_TIER2_AVAILABLE:
            _ml_interval = _mon.ML_ANOMALY_RETRAIN_INTERVAL_MINUTES
            job_scheduler.add_job(
                retrain_persist_anomaly_model,
                trigger=IntervalTrigger(minutes=_ml_interval),
                id="anomaly_model_retrain",
                name="Tier 2 anomaly model retrain + persist",
                replace_existing=True,
            )
            get_module_logger(__name__).info(
                f"Scheduled Tier 2 anomaly model retrain (every {_ml_interval} min)"
            )
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"Could not schedule anomaly model retrain: {exc}"
        )


def _register_traffic_and_dns_jobs(job_scheduler: AsyncIOScheduler) -> None:
    try:
        from api.core.config import get_config
        from api.network.traffic_accounting import traffic_accounting_collector

        _mon = get_config().monitoring
        _ta_interval = _mon.TRAFFIC_ACCT_POLL_INTERVAL_SECONDS
        job_scheduler.add_job(
            traffic_accounting_collector.poll_once,
            trigger=IntervalTrigger(seconds=_ta_interval, jitter=3),
            id="traffic_accounting_poll",
            name="Traffic Accounting Poll",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
        get_module_logger(__name__).info(
            f"Scheduled traffic accounting poll (every {_ta_interval}s; "
            f"mode={_mon.TRAFFIC_ACCT_MODE})"
        )
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"Could not schedule traffic accounting poll: {exc}"
        )

    try:
        from api.core.config import _get_system_value
        from api.network.dns_filter.dns_protocol_manager import (
            dns_protocol_manager,
        )

        try:
            _dnssec_sec = int(_get_system_value("DNSSEC_COUNTERS_SAMPLE_SEC", 300, int))
        except (TypeError, ValueError):
            _dnssec_sec = 300
        job_scheduler.add_job(
            dns_protocol_manager.sample_dnssec_counters,
            trigger=IntervalTrigger(seconds=max(60, _dnssec_sec), jitter=10),
            id="dnssec_counters_sample",
            name="DNSSEC counters sample",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"Could not schedule DNSSEC counters sample: {exc}"
        )


def _register_browser_filter_job(job_scheduler: AsyncIOScheduler) -> None:
    from api.core.worker_mode import is_separate_worker_mode

    if is_separate_worker_mode():
        return
    try:
        from api.browser.filter_lists import refresh_filter_lists

        job_scheduler.add_job(
            refresh_filter_lists,
            trigger=IntervalTrigger(hours=1, jitter=300),
            next_run_time=datetime.now(UTC) + timedelta(minutes=2),
            id="browser_filter_lists_refresh",
            name="GADNET Browser filter lists refresh",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"Could not schedule browser filter list refresh: {exc}"
        )


def _register_browser_and_audit_jobs(job_scheduler: AsyncIOScheduler) -> None:
    _register_browser_filter_job(job_scheduler)

    job_scheduler.add_job(
        snapshot_audit_chain_anchor,
        trigger=CronTrigger(hour=0, minute=5),
        id="audit_chain_daily_anchor",
        name="Audit chain daily anchor (T0-7)",
        replace_existing=True,
    )
    get_module_logger(__name__).info(
        "Scheduled daily audit-chain anchor at 00:05 UTC (PQC-A-ext T0-7)"
    )

    try:
        from api.admin.snapshots import register_snapshot_jobs

        register_snapshot_jobs(job_scheduler)
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"Admin snapshot worker registration failed: {exc}", exc_info=True
        )

    from api.core.worker_mode import is_separate_worker_mode

    if is_separate_worker_mode():
        return
    try:
        from api.core.config import WPAgentConfig
        from api.wp_agent.ingest import (
            OFFLINE_FIRST_CHECK_SECONDS,
            check_offline_agents,
            check_sites,
            check_vulnerabilities,
        )
        from api.wp_agent.vulnerabilities import CHECK_INTERVAL_SECONDS

        wp_cfg = WPAgentConfig()
        job_scheduler.add_job(
            check_offline_agents,
            trigger=IntervalTrigger(
                seconds=wp_cfg.WP_AGENT_OFFLINE_CHECK_INTERVAL_SECONDS
            ),
            id="wp_agent_offline_check",
            name="WordPress agent dead-man's switch",
            next_run_time=datetime.now(UTC)
            + timedelta(seconds=OFFLINE_FIRST_CHECK_SECONDS),
            replace_existing=True,
        )
        job_scheduler.add_job(
            check_vulnerabilities,
            trigger=IntervalTrigger(seconds=CHECK_INTERVAL_SECONDS),
            id="wp_agent_vulnerability_check",
            name="Known vulnerabilities of WordPress plugins",
            replace_existing=True,
        )
        job_scheduler.add_job(
            check_sites,
            trigger=IntervalTrigger(
                seconds=wp_cfg.WP_AGENT_SITE_CHECK_INTERVAL_SECONDS
            ),
            id="wp_agent_site_check",
            name="WordPress sites seen from outside",
            replace_existing=True,
        )
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"WP agent offline-check scheduling failed: {exc}"
        )


def _register_admin_prewarm_jobs(job_scheduler: AsyncIOScheduler) -> None:
    from api.core.worker_mode import is_separate_worker_mode

    _worker_owns_scheduler = is_separate_worker_mode()
    try:
        from api.admin.dashboard_prewarm import (
            prewarm_dashboard,
            prewarm_interval_seconds,
        )

        _prewarm_interval = prewarm_interval_seconds()
        if not _worker_owns_scheduler:
            job_scheduler.add_job(
                prewarm_dashboard,
                trigger=IntervalTrigger(seconds=_prewarm_interval, jitter=3),
                id="dashboard_prewarm",
                name="Dashboard cache refresh-ahead prewarm",
                replace_existing=True,
            )
            get_module_logger(__name__).info(
                "Scheduled dashboard prewarm "
                f"(every {_prewarm_interval} s, jitter +/-3s)"
            )
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"Dashboard prewarm registration failed: {exc}", exc_info=True
        )

    try:
        from api.admin.dashboard_prewarm import (
            admin_prewarm_keepwarm_interval_seconds,
            prewarm_admin_datasets,
        )

        _admin_keepwarm_interval = admin_prewarm_keepwarm_interval_seconds()
        if not _worker_owns_scheduler:
            job_scheduler.add_job(
                prewarm_admin_datasets,
                trigger=IntervalTrigger(seconds=_admin_keepwarm_interval, jitter=3),
                id="admin_datasets_prewarm",
                name="Admin datasets keep-warm (zones/devices/network-map)",
                replace_existing=True,
            )
            get_module_logger(__name__).info(
                "Scheduled admin-datasets keep-warm (every "
                f"{_admin_keepwarm_interval} s, jitter +/-3s)"
            )
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"Admin-datasets keep-warm registration failed: {exc}", exc_info=True
        )


def _register_dashboard_metrics_jobs(job_scheduler: AsyncIOScheduler) -> None:
    try:
        from api.admin.dashboard_panel_refresher import (
            refresh_heavy_panels,
            refresh_interval_seconds,
        )

        _panel_interval = refresh_interval_seconds()
        job_scheduler.add_job(
            refresh_heavy_panels,
            trigger=IntervalTrigger(seconds=_panel_interval, jitter=3),
            id="dashboard_panel_refresh",
            name="Dashboard heavy-panel background refresher",
            replace_existing=True,
        )
        get_module_logger(__name__).info(
            f"Scheduled dashboard heavy-panel refresher "
            f"(every {_panel_interval} s, jitter +/-3s)"
        )
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"Dashboard heavy-panel refresher registration failed: {exc}",
            exc_info=True,
        )

    try:
        from api.core.config import get_config

        _mon = get_config().monitoring
        if _mon.METRICS_HISTORY_ENABLED:
            _mh_interval = _mon.METRICS_HISTORY_SAMPLE_SEC
            job_scheduler.add_job(
                sample_metrics_history,
                trigger=IntervalTrigger(seconds=_mh_interval, jitter=3),
                id="metrics_history_sample",
                name="Dashboard metrics history sampler",
                replace_existing=True,
                max_instances=1,
                coalesce=True,
            )
            get_module_logger(__name__).info(
                f"Scheduled metrics history sampler (every {_mh_interval}s)"
            )
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"Metrics history sampler registration failed: {exc}", exc_info=True
        )


def setup_scheduler():
    global scheduler

    if not APSCHEDULER_AVAILABLE:
        get_module_logger(__name__).warning(
            "APScheduler not available - scheduled tasks disabled"
        )
        return

    try:
        scheduler = get_scheduler()

        scheduler.add_listener(job_listener, EVENT_JOB_EXECUTED | EVENT_JOB_ERROR)

        _register_certificate_jobs(scheduler)
        _register_device_discovery_jobs(scheduler)
        _register_threat_and_alert_jobs(scheduler)
        _register_key_rotation_jobs(scheduler)
        _register_retention_jobs(scheduler)
        _register_update_jobs(scheduler)
        _register_network_reconciliation_jobs(scheduler)
        _register_encrypted_store_jobs(scheduler)
        _register_firewall_maintenance_jobs(scheduler)
        _register_probe_and_anomaly_jobs(scheduler)
        _register_traffic_and_dns_jobs(scheduler)
        _register_browser_and_audit_jobs(scheduler)
        _register_admin_prewarm_jobs(scheduler)
        _register_dashboard_metrics_jobs(scheduler)

        if not scheduler.running:
            scheduler.start()
            get_module_logger(__name__).info("Scheduler started successfully")

    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to setup scheduler: {e}", exc_info=True
        )


def shutdown_scheduler():
    global scheduler

    if not APSCHEDULER_AVAILABLE:
        return

    if scheduler and scheduler.running:
        scheduler.shutdown(wait=True)
        get_module_logger(__name__).info("Scheduler shutdown completed")


async def auto_rotate_expired_keys():
    try:
        get_module_logger(__name__).info("Starting scheduled key rotation check")

        from ..core.database import db

        lock_key = "scheduler:key_rotation_lock"
        lock_acquired = await db.set_nx(lock_key, "locked", expire=3600)
        if not lock_acquired:
            get_module_logger(__name__).info(
                "Key rotation already in progress (lock held), skipping"
            )
            return

        try:
            from ..security.key_manager import key_manager

            rotation_results = await key_manager.auto_rotate_expired_keys()
            rotated_names = [
                entry.get("key_name")
                for entry in rotation_results.get("rotated_keys", [])
            ]
            failed = rotation_results.get("failed_rotations", [])

            get_module_logger(__name__).info(
                "Key manager rotation: %d keys rotated (%s), %d failed",
                len(rotated_names),
                ", ".join(n for n in rotated_names if n) or "-",
                len(failed),
            )

            if "encryption_master" in rotated_names:
                get_module_logger(__name__).critical(
                    "encryption_master was rotated in key_manager but at-rest "
                    "data (Redis via ENCRYPTION_KEY, files via "
                    "ZT_FILE_ENCRYPTION_KEY) still uses the config.env keys - "
                    "no automatic re-encryption is performed (CRY-H-03)."
                )

        finally:
            await db.delete(lock_key)

    except Exception as e:
        get_module_logger(__name__).error(
            f"Scheduled key rotation failed: {e}", exc_info=True
        )


async def cleanup_old_keys():
    try:
        get_module_logger(__name__).debug("Starting old key cleanup")

        from ..security.key_manager import key_manager

        cleanup_results = await key_manager.cleanup_old_keys()

        cleaned = len(cleanup_results.get("cleaned_keys", []))
        if cleaned > 0:
            get_module_logger(__name__).info(
                f"Old key cleanup completed: {cleaned} keys removed"
            )
        else:
            get_module_logger(__name__).debug("Old key cleanup: no keys to remove")

    except Exception as e:
        get_module_logger(__name__).error(f"Old key cleanup failed: {e}", exc_info=True)


async def cleanup_stale_devices():
    try:
        get_module_logger(__name__).debug("Starting stale device cleanup")

        from ..devices.manager import device_manager

        cleaned = await device_manager.cleanup_stale_devices(max_age_days=30)

        if cleaned > 0:
            get_module_logger(__name__).info(
                f"Stale device cleanup completed: {cleaned} devices removed"
            )
        else:
            get_module_logger(__name__).debug(
                "Stale device cleanup: no stale devices found"
            )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Stale device cleanup failed: {e}", exc_info=True
        )


async def run_ip_reconciler(raise_on_error: bool = False):
    try:
        from api.auth.services.ip_reconciler import IPReconciler

        reconciler = IPReconciler()
        await reconciler.run_once()
    except Exception as e:
        get_module_logger(__name__).error(
            f"IP zone reconciler failed: {e}", exc_info=True
        )
        if raise_on_error:
            raise


async def run_lbu_commit_if_dirty():
    try:
        from api.infrastructure.system.lbu_debounce import commit_lbu_if_dirty

        await commit_lbu_if_dirty(reason="periodic safety-net")
    except Exception as e:
        get_module_logger(__name__).error(
            f"Periodic lbu commit failed: {e}", exc_info=True
        )


_arp_conflict_state: dict[str, dict] = {}
_ARP_LOG_INTERVAL = timedelta(minutes=10)
_ARP_RECONCILE_INTERVAL = timedelta(minutes=5)
_ARP_MAX_CONSECUTIVE_FAILURES = 5
_ARP_ESCALATE_AFTER_ATTEMPTS = 3

_ARPING_REPLY_MAC_RE = re.compile(r"\[([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\]")


def _arping_responder_mac(stdout: str) -> str | None:
    if not isinstance(stdout, str) or not stdout:
        return None
    match = _ARPING_REPLY_MAC_RE.search(stdout)
    return match.group(1).lower() if match else None


async def _responder_shares_certificate(cert_key: str, responder_mac: str) -> bool:
    try:
        serial = cert_key.split(":", 1)[1] if ":" in cert_key else ""
        if not serial:
            return False
        from ..core.database import db
        from ..core.db_utils.constants import mac_cert_binding_key

        binding = await db.get(mac_cert_binding_key(responder_mac))
        if not binding or not isinstance(binding, dict):
            return False
        return bool(binding.get("certificate_serial") == serial)
    except Exception as _exc:
        get_module_logger(__name__).debug(
            f"ARP-SCAN: certificate lookup for responder {responder_mac} failed: {_exc}"
        )
        return False


async def _escalate_unresolvable_arp_conflict(
    ip: str, mac: str | None, cert_key: str | None, attempts: int
) -> None:
    remediation = (
        f"A device (mac={mac}) keeps claiming the admin's reserved IP {ip} and "
        "the reconciler cannot evict it. Resolve the DHCP reservation collision "
        "or re-pair the admin device if its network adapter changed."
    )
    try:
        from ..infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="admin_ip_conflict_unresolved",
            severity="high",
            details={
                "ip_address": ip,
                "conflicting_mac": mac,
                "cert_key": cert_key,
                "reconcile_attempts": attempts,
                "remediation": remediation,
            },
        )
    except Exception as audit_err:
        get_module_logger(__name__).warning(
            f"ARP-SCAN: audit emission failed for unresolved conflict {ip}: "
            f"{audit_err}"
        )

    try:
        from ..infrastructure.notifications.notification_system import (
            notification_system,
        )

        await notification_system.send_admin_security_alert(
            alert_id="admin_ip_conflict",
            title="Admin IP conflict cannot be auto-resolved",
            message=remediation,
            data={"ip_address": ip, "conflicting_mac": mac, "attempts": attempts},
            severity="high",
        )
    except Exception as notify_err:
        get_module_logger(__name__).warning(
            f"ARP-SCAN: admin alert failed for unresolved conflict {ip}: "
            f"{notify_err}"
        )


async def _admin_arp_reservation_keys() -> list[str]:
    from api.core.database import db

    try:
        members = await db.smembers("admin_static_ips:index")
        if members:
            return [f"admin_static_ip:{serial}" for serial in members]
    except Exception:
        pass
    return await db.keys("admin_static_ip:*", user_context=None)


_ArpProbe = tuple[str, str, str | None, "CommandExecutionResult"]


async def _probe_admin_arp_reservations(
    keys: list[str], records: list[Any], limit: int
) -> list[_ArpProbe | None]:
    from api.infrastructure.system.command_executor import CommandExecutor

    semaphore = asyncio.Semaphore(limit)

    async def probe(key: str, data: Any) -> _ArpProbe | None:
        if not isinstance(data, dict):
            return None
        ip = data.get("ip_address")
        mac = data.get("mac_address")
        if not ip:
            return None
        async with semaphore:
            try:
                result = await CommandExecutor.execute_validated_command(
                    cmd=["arping", "-D", "-c", "1", "-w", "1", "-I", "br-lan", ip],
                    command_type="network",
                    ignore_errors=True,
                    timeout_seconds=2,
                )
            except Exception as exc:
                _audit_silent_logger.debug(
                    "ARP-SCAN: Probe failed for IP %s", ip, exc_info=exc
                )
                return None
        return key, ip, mac, result

    return await asyncio.gather(
        *(probe(key, data) for key, data in zip(keys, records, strict=False))
    )


async def _record_arp_conflicts(
    probe_results: list[_ArpProbe | None], now: datetime
) -> tuple[set[str], int]:
    logger = get_module_logger(__name__)
    current_ips: set[str] = set()
    logged = 0
    for probed in probe_results:
        if probed is None:
            continue
        key, ip, mac, result = probed
        try:
            if result.return_code != 1:
                continue
            responder = _arping_responder_mac(result.stdout)
            if responder is not None:
                if mac is not None and responder == mac.lower():
                    continue
                if await _responder_shares_certificate(key, responder):
                    continue

            current_ips.add(ip)
            state = _arp_conflict_state.get(ip)
            if state is None:
                _arp_conflict_state[ip] = {
                    "last_logged": now,
                    "last_reconciled": None,
                    "consecutive_failures": 0,
                    "reconcile_attempts": 0,
                    "escalated": False,
                    "mac": mac,
                    "cert_key": key,
                    "suppressed": False,
                }
                logger.warning(
                    f"ARP-SCAN: NEW conflict detected for admin IP {ip} "
                    f"(reserved_mac={mac}, responder_mac={responder}, cert_key={key})"
                )
                logged += 1
            elif not state["suppressed"] and (now - state["last_logged"]) >= (
                _ARP_LOG_INTERVAL
            ):
                state["last_logged"] = now
                logger.warning(
                    f"ARP-SCAN: Ongoing conflict for admin IP {ip} "
                    f"(mac={mac}, failures={state['consecutive_failures']})"
                )
                logged += 1
        except Exception as exc:
            _audit_silent_logger.debug(
                "ARP-SCAN: Could not process result for IP %s", ip, exc_info=exc
            )

    for ip in [
        candidate for candidate in _arp_conflict_state if candidate not in current_ips
    ]:
        del _arp_conflict_state[ip]
        logger.info(f"ARP-SCAN: Conflict resolved for IP {ip}")
    return current_ips, logged


def _arp_reconcile_due(ip: str, now: datetime) -> bool:
    state = _arp_conflict_state.get(ip)
    if not state or state["suppressed"]:
        return False
    last_reconciled = state["last_reconciled"]
    return last_reconciled is None or now - last_reconciled >= _ARP_RECONCILE_INTERVAL


async def _reconcile_arp_conflicts(
    current_ips: set[str], logged: int, now: datetime
) -> None:
    if not any(_arp_reconcile_due(ip, now) for ip in current_ips):
        return

    logger = get_module_logger(__name__)
    if logged:
        logger.info(f"ARP-SCAN: {len(current_ips)} conflict(s), running reconciler")
    try:
        await run_ip_reconciler(raise_on_error=True)
        for ip in current_ips:
            state = _arp_conflict_state.get(ip)
            if not state or state["suppressed"]:
                continue
            state["last_reconciled"] = now
            state["reconcile_attempts"] += 1
            if (
                state["reconcile_attempts"] >= _ARP_ESCALATE_AFTER_ATTEMPTS
                and not state["escalated"]
            ):
                state["escalated"] = True
                await _escalate_unresolvable_arp_conflict(
                    ip,
                    state.get("mac"),
                    state.get("cert_key"),
                    state["reconcile_attempts"],
                )
    except Exception:
        for ip in current_ips:
            state = _arp_conflict_state.get(ip)
            if not state or state["suppressed"]:
                continue
            state["consecutive_failures"] += 1
            if state["consecutive_failures"] >= _ARP_MAX_CONSECUTIVE_FAILURES:
                state["suppressed"] = True
                logger.error(
                    f"ARP-SCAN: Giving up on conflict for IP {ip} "
                    f"after {_ARP_MAX_CONSECUTIVE_FAILURES} "
                    "consecutive reconciler failures. Manual intervention required."
                )


async def run_arp_conflict_scan() -> None:
    try:
        from api.core.config import _get_system_value
        from api.core.database import db

        keys = await _admin_arp_reservation_keys()
        if not keys:
            return
        now = datetime.now(UTC)
        records = await db.mget(keys)
        limit = max(1, int(_get_system_value("ARP_SCAN_MAX_CONCURRENCY", 16, int)))
        probes = await _probe_admin_arp_reservations(keys, records, limit)
        current_ips, logged = await _record_arp_conflicts(probes, now)
        await _reconcile_arp_conflicts(current_ips, logged, now)
    except Exception as exc:
        get_module_logger(__name__).error(
            f"ARP conflict scan failed: {exc}", exc_info=True
        )
