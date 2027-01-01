#!/usr/bin/env python3

import asyncio
import statistics
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import TYPE_CHECKING, Any

from ..cache.advanced_cache import advanced_cache
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger

from .admin_access import AdminAccessDrops
from .alert_exceptions import LEVEL_ATTENTION, assign_level, is_informational
from .tier1 import FastPreFilter, Tier1Evidence, format_metric_value, metric_label

if TYPE_CHECKING:
    from ..core.config import MonitoringConfig
    from .cohort_ml import CohortMLDetector
    from .tier2 import MLAnomalyResult

try:
    from .tier2 import ML_AVAILABLE

    if ML_AVAILABLE:
        from .cohort_ml import CohortMLDetector as IncrementalMLDetector

    ML_TIER2_AVAILABLE = ML_AVAILABLE
except ImportError as e:
    ML_TIER2_AVAILABLE = False
    get_module_logger(__name__).warning(f"Tier 2 ML not available: {e}")

TIER2_HIGH_SEVERITY_MARGIN = 0.1

_CONTEXT_ONLY_FEATURES = frozenset(
    {
        "hour",
        "day_of_week",
        "is_weekend",
        "is_night",
        "is_business_hours",
        "zone",
        "event_type",
        "source_ip_hash",
        "dest_ip_hash",
    }
)


def _drivers_are_context_only(drivers: list[str] | None) -> bool:
    if not drivers:
        return False
    from ..core.config import _get_system_value

    if str(
        _get_system_value("ML_ANOMALY_REPORT_CONTEXT_ONLY", "false")
    ).strip().lower() in ("true", "1", "yes", "on"):
        return False
    return all(str(d) in _CONTEXT_ONLY_FEATURES for d in drivers)


INDEX_ANOMALY_ALERT = "index:anomaly_alert"

ANOMALY_STATS_SNAPSHOT_KEY = "anomaly:stats:snapshot"
ANOMALY_STATE_SNAPSHOT_KEY = "anomaly:state:snapshot"
ANOMALY_CONTROL_CHANNEL = "gadnet:anomaly:control"
ANOMALY_SNAPSHOT_TTL_SEC = 300
_ANOMALY_ACTIVE_ALERTS_READ_CAP = 500
ANOMALY_COUNTERS_KEY = "anomaly:stats:counters"
_ALERT_HISTORY_CAP = 1000
_TRAFFIC_CONFIRMATION_MAX_GAP_SECONDS = 90
_ROUTER_VOLUME_METRICS = frozenset(
    {"connections", "bandwidth_utilization", "router_rx_mibps"}
)


def _tier1_key(event: dict[str, Any]) -> tuple[str, str]:
    src = str(event.get("source_ip") or event.get("ip_address") or "unknown")
    etype = str(event.get("event_type") or event.get("metric_name") or "unknown")
    if etype == "metric":
        etype = str(event.get("metric_name") or etype)
    return (src, etype)


from api.core.anomaly_types import AnomalyType  # noqa: E402, F401


class AnomalySeverity(Enum):

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_TIER1_RULE_LABELS: dict[str, str] = {
    "threshold_breach": "Critical threshold breach",
    "brute_force": "Brute force",
    "port_scan": "Port scan",
    "volumetric_flood": "Volumetric flood",
    "exfiltration_shape": "Exfiltration shape",
    "zscore_outlier": "Statistical outlier",
    "admin_access_dropped": "Repeated attempts at the admin listener",
    "new_destination_long_session": "Long session to a new network",
}

_ADVISORY_ADMIN_ALERT_IDS: dict[str, str] = {
    "admin_access_dropped": "admin_access_dropped",
    "new_destination_long_session": "ml_new_destination_session",
}


def _advisory_severity(evidence: Any) -> "AnomalySeverity":
    detail = getattr(evidence, "detail", None) or {}
    if detail.get("severity") == "high":
        return AnomalySeverity.HIGH
    return AnomalySeverity.MEDIUM


@dataclass
class AnomalyAlert:

    id: str
    type: AnomalyType
    severity: AnomalySeverity
    confidence: float
    description: str
    detected_at: datetime
    source: str
    metadata: dict[str, Any]
    resolved: bool = False
    resolved_at: datetime | None = None


def _counts_toward_security(alert: AnomalyAlert) -> bool:
    if alert.resolved or alert.type == AnomalyType.PERFORMANCE_DEGRADATION:
        return False
    if is_informational(alert):
        return False
    metadata = alert.metadata or {}
    event = metadata.get("event") or {}
    if metadata.get("category") == "performance" or event.get("metric_name") in (
        "cpu_usage",
        "memory_usage",
    ):
        return False
    if alert.source == "tier2_ml":
        if event.get("event_type") == "device_traffic":
            return bool(metadata.get("confirmed_traffic_patterns"))
        if event.get("event_type") == "metric":
            return event.get("metric_name") not in _ROUTER_VOLUME_METRICS
    return True


class StatisticalAnalyzer:

    def __init__(self, window_size: int = 100):
        self.window_size = window_size
        self.data_windows: dict[str, deque] = defaultdict(
            lambda: deque(maxlen=window_size)
        )

    def add_data_point(
        self, metric_name: str, value: float, timestamp: datetime | None = None
    ):
        if timestamp is None:
            timestamp = datetime.now(UTC)

        self.data_windows[metric_name].append(
            {"value": value, "timestamp": timestamp.isoformat()}
        )

    def calculate_z_score(self, metric_name: str, value: float) -> float:
        if (
            metric_name not in self.data_windows
            or len(self.data_windows[metric_name]) < 10
        ):
            return 0.0

        values = [point["value"] for point in self.data_windows[metric_name]]

        try:
            mean = statistics.mean(values)
            stdev = statistics.stdev(values)

            if stdev == 0:
                return 0.0

            z_score = (value - mean) / stdev
            return abs(z_score)

        except statistics.StatisticsError:
            return 0.0

    def detect_trend_change(self, metric_name: str, threshold: float = 0.3) -> bool:
        if (
            metric_name not in self.data_windows
            or len(self.data_windows[metric_name]) < 20
        ):
            return False

        values = [point["value"] for point in self.data_windows[metric_name]]

        mid = len(values) // 2
        first_half = values[:mid]
        second_half = values[mid:]

        try:
            mean1 = statistics.mean(first_half)
            mean2 = statistics.mean(second_half)

            if mean1 == 0:
                return abs(mean2) > threshold

            change_ratio = abs((mean2 - mean1) / mean1)
            return change_ratio > threshold

        except (statistics.StatisticsError, ZeroDivisionError):
            return False

    def detect_outliers_iqr(
        self, metric_name: str, multiplier: float = 1.5
    ) -> list[dict]:
        if (
            metric_name not in self.data_windows
            or len(self.data_windows[metric_name]) < 4
        ):
            return []

        values = [point["value"] for point in self.data_windows[metric_name]]
        timestamps = [point["timestamp"] for point in self.data_windows[metric_name]]

        try:
            q1, _, q3 = statistics.quantiles(values, n=4, method="inclusive")
            iqr = q3 - q1

            lower_bound = q1 - multiplier * iqr
            upper_bound = q3 + multiplier * iqr

            outliers = []
            for i, (value, timestamp) in enumerate(zip(values, timestamps)):
                if value < lower_bound or value > upper_bound:
                    outliers.append(
                        {
                            "value": value,
                            "timestamp": timestamp,
                            "index": i,
                            "bounds": [lower_bound, upper_bound],
                        }
                    )

            return outliers

        except Exception as e:
            get_module_logger(__name__).debug(f"IQR outlier detection error: {e}")
            return []


class BehavioralAnalyzer:

    def __init__(self):
        self.user_patterns: dict[str, dict] = {}
        self.device_patterns: dict[str, dict] = {}
        self.learning_period = timedelta(days=7)

    async def save(self, path: str) -> bool:
        try:
            import json
            import os
            import tempfile
            from pathlib import Path

            payload = {
                "schema": 1,
                "saved_at": datetime.now(UTC).isoformat(),
                "user_patterns": {
                    uid: self._serialize_user_pattern(p)
                    for uid, p in self.user_patterns.items()
                },
                "device_patterns": {
                    did: self._serialize_device_pattern(p)
                    for did, p in self.device_patterns.items()
                },
            }
            target = Path(path)
            target.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                dir=str(target.parent),
                prefix=".tier3-behavioral.",
                suffix=".tmp",
                delete=False,
                encoding="utf-8",
            ) as tmp:
                json.dump(payload, tmp, separators=(",", ":"))
                tmp_path = tmp.name
            os.replace(tmp_path, str(target))
            return True
        except Exception as exc:
            get_module_logger(__name__).warning(
                f"BehavioralAnalyzer save failed at {path}: {exc}"
            )
            return False

    async def load(self, path: str) -> bool:
        try:
            import json
            from pathlib import Path

            target = Path(path)
            if not target.exists():
                return False
            with target.open(encoding="utf-8") as fh:
                payload = json.load(fh)
            if not isinstance(payload, dict):
                return False
            for uid, p in (payload.get("user_patterns") or {}).items():
                if not isinstance(p, dict):
                    continue
                rehydrated = self._deserialize_user_pattern(p)
                if rehydrated is not None:
                    self.user_patterns[uid] = rehydrated
            for did, p in (payload.get("device_patterns") or {}).items():
                if not isinstance(p, dict):
                    continue
                rehydrated = self._deserialize_device_pattern(p)
                if rehydrated is not None:
                    self.device_patterns[did] = rehydrated
            return True
        except Exception as exc:
            get_module_logger(__name__).warning(
                f"BehavioralAnalyzer load failed at {path}: {exc}"
            )
            return False

    @staticmethod
    def _serialize_user_pattern(p: dict) -> dict:
        last_updated = p.get("last_updated")
        return {
            "login_times": list(p.get("login_times") or []),
            "session_durations": list(p.get("session_durations") or []),
            "access_patterns": dict(p.get("access_patterns") or {}),
            "device_preferences": dict(p.get("device_preferences") or {}),
            "last_updated": (
                last_updated.isoformat() if isinstance(last_updated, datetime) else None
            ),
        }

    @staticmethod
    def _serialize_device_pattern(p: dict) -> dict:
        last_updated = p.get("last_updated")
        conn_raw = p.get("connection_patterns") or {}
        return {
            "traffic_patterns": list(p.get("traffic_patterns") or []),
            "connection_patterns": {str(k): list(v) for k, v in conn_raw.items()},
            "resource_usage": list(p.get("resource_usage") or []),
            "last_updated": (
                last_updated.isoformat() if isinstance(last_updated, datetime) else None
            ),
        }

    @staticmethod
    def _deserialize_user_pattern(p: dict) -> dict | None:
        try:
            return {
                "login_times": list(p.get("login_times") or []),
                "session_durations": list(p.get("session_durations") or []),
                "access_patterns": defaultdict(int, p.get("access_patterns") or {}),
                "device_preferences": defaultdict(
                    int, p.get("device_preferences") or {}
                ),
                "last_updated": (
                    datetime.fromisoformat(p["last_updated"])
                    if p.get("last_updated")
                    else datetime.now(UTC)
                ),
            }
        except Exception as exc:
            get_module_logger(__name__).debug(
                f"BehavioralAnalyzer: dropping malformed user pattern: {exc}"
            )
            return None

    @staticmethod
    def _deserialize_device_pattern(p: dict) -> dict | None:
        try:
            conn: dict[int, list] = defaultdict(list)
            for k, v in (p.get("connection_patterns") or {}).items():
                try:
                    conn[int(k)] = list(v) if isinstance(v, list) else []
                except (TypeError, ValueError):
                    continue
            return {
                "traffic_patterns": deque(p.get("traffic_patterns") or [], maxlen=1000),
                "connection_patterns": conn,
                "resource_usage": deque(p.get("resource_usage") or [], maxlen=500),
                "last_updated": (
                    datetime.fromisoformat(p["last_updated"])
                    if p.get("last_updated")
                    else datetime.now(UTC)
                ),
            }
        except Exception as exc:
            get_module_logger(__name__).debug(
                f"BehavioralAnalyzer: dropping malformed device pattern: {exc}"
            )
            return None

    async def analyze_user_behavior(
        self, user_id: str, activity: dict[str, Any]
    ) -> float:
        try:
            if user_id not in self.user_patterns:
                self.user_patterns[user_id] = {
                    "login_times": [],
                    "session_durations": [],
                    "access_patterns": defaultdict(int),
                    "device_preferences": defaultdict(int),
                    "last_updated": datetime.now(UTC),
                }

            pattern = self.user_patterns[user_id]
            anomaly_score = 0.0

            current_hour = datetime.now(UTC).hour
            if pattern["login_times"]:
                avg_hour = statistics.mean(pattern["login_times"])
                hour_deviation = abs(current_hour - avg_hour)
                if hour_deviation > 6:
                    anomaly_score += 0.3

            if "session_duration" in activity:
                duration = activity["session_duration"]
                if pattern["session_durations"]:
                    avg_duration = statistics.mean(pattern["session_durations"])
                    if duration > avg_duration * 3:
                        anomaly_score += 0.4

            if "accessed_resources" in activity:
                for resource in activity["accessed_resources"]:
                    if pattern["access_patterns"][resource] == 0:
                        anomaly_score += 0.1

            pattern["login_times"].append(current_hour)
            if len(pattern["login_times"]) > 100:
                pattern["login_times"] = pattern["login_times"][-100:]

            if "session_duration" in activity:
                pattern["session_durations"].append(activity["session_duration"])
                if len(pattern["session_durations"]) > 50:
                    pattern["session_durations"] = pattern["session_durations"][-50:]

            pattern["last_updated"] = datetime.now(UTC)

            return min(anomaly_score, 1.0)

        except Exception as e:
            get_module_logger(__name__).error(
                f"User behavior analysis error for {user_id}: {e}"
            )
            return 0.0

    async def analyze_device_behavior(
        self, device_id: str, metrics: dict[str, Any]
    ) -> float:
        try:
            if device_id not in self.device_patterns:
                self.device_patterns[device_id] = {
                    "traffic_patterns": deque(maxlen=1000),
                    "connection_patterns": defaultdict(list),
                    "resource_usage": deque(maxlen=500),
                    "last_updated": datetime.now(UTC),
                }

            pattern = self.device_patterns[device_id]
            anomaly_score = 0.0

            if "bytes_sent" in metrics and "bytes_received" in metrics:
                current_traffic = metrics["bytes_sent"] + metrics["bytes_received"]

                if pattern["traffic_patterns"]:
                    avg_traffic = statistics.mean(pattern["traffic_patterns"])
                    if current_traffic > avg_traffic * 5:
                        anomaly_score += 0.5

                pattern["traffic_patterns"].append(current_traffic)

            if "connections" in metrics:
                connections = metrics["connections"]
                current_hour = datetime.now(UTC).hour

                hourly_connections = pattern["connection_patterns"][current_hour]
                if hourly_connections:
                    avg_connections = statistics.mean(hourly_connections)
                    if connections > avg_connections * 3:
                        anomaly_score += 0.3

                pattern["connection_patterns"][current_hour].append(connections)
                if len(pattern["connection_patterns"][current_hour]) > 30:
                    pattern["connection_patterns"][current_hour] = pattern[
                        "connection_patterns"
                    ][current_hour][-30:]

            pattern["last_updated"] = datetime.now(UTC)

            return min(anomaly_score, 1.0)

        except Exception as e:
            get_module_logger(__name__).error(
                f"Device behavior analysis error for {device_id}: {e}"
            )
            return 0.0


def _create_tier2_detector(mon: "MonitoringConfig") -> "CohortMLDetector | None":
    log = get_module_logger(__name__)
    if not ML_TIER2_AVAILABLE:
        log.info("Tier 2 (ML Detector) disabled - scikit-learn not available")
        return None
    try:
        detector = IncrementalMLDetector(
            contamination=mon.ML_ANOMALY_CONTAMINATION,
            max_cohorts=mon.ML_ANOMALY_MAX_COHORTS,
            score_threshold=mon.ML_ANOMALY_SCORE_THRESHOLD,
            min_training_samples=mon.ML_ANOMALY_MIN_TRAINING_SAMPLES,
            drift_psi_threshold=mon.ML_ANOMALY_DRIFT_PSI_THRESHOLD,
            score_history_size=mon.ML_ANOMALY_SCORE_HISTORY_SIZE,
            pre_serve_drift_multiple=mon.ML_ANOMALY_PRE_SERVE_DRIFT_MULTIPLE,
            psi_bins=mon.ML_ANOMALY_DRIFT_PSI_BINS,
            max_consecutive_drift_refusals=(
                mon.ML_ANOMALY_MAX_CONSECUTIVE_DRIFT_REFUSALS
            ),
            baseline_blend=mon.ML_ANOMALY_BASELINE_BLEND,
            normal_buffer_size=mon.ML_ANOMALY_NORMAL_BUFFER_SIZE,
        )
        log.info("Tier 2 (ML Detector) initialized - ML ENABLED")
        return detector
    except Exception as exc:
        log.error("Tier 2 initialization failed: %s", exc)
        return None


class EnhancedAnomalyDetector:

    def __init__(self):
        from ..core.config import get_config

        mon = get_config().monitoring
        self._admin_access_drops: AdminAccessDrops | None = None
        self._router_rx_sample: tuple[float, int] | None = None
        self._router_rx_rate: float | None = None
        self._last_router_rx_event: tuple[float, int] | None = None
        self._model_path = mon.ML_ANOMALY_MODEL_PATH
        self._behavioral_path = mon.ML_ANOMALY_BEHAVIORAL_PATH
        self._behavioral_save_interval_cycles = max(
            0, int(getattr(mon, "ML_BEHAVIORAL_SAVE_INTERVAL_CYCLES", 0))
        )
        self._staleness_hours = mon.ML_ANOMALY_STALENESS_HOURS
        self._high_severity_margin = mon.ML_ANOMALY_HIGH_SEVERITY_MARGIN
        self._last_staleness_alert_age: float | None = None

        self.tier1 = FastPreFilter(
            timezone_name=self._detection_timezone(),
            zone_thresholds=mon.ML_TIER1_ZONE_OVERRIDES,
            time_thresholds=getattr(mon, "ML_TIER1_TIME_OVERRIDES", None) or {},
            device_type_thresholds=getattr(mon, "ML_TIER1_DEVICE_TYPE_OVERRIDES", None)
            or {},
            unique_ports_threshold=mon.ML_TIER1_UNIQUE_PORTS_THRESHOLD,
            brute_force_window_seconds=mon.ML_TIER1_BRUTE_FORCE_WINDOW_SECONDS,
            zscore_threshold=mon.ML_TIER1_ZSCORE_THRESHOLD,
            zscore_min_samples=mon.ML_TIER1_ZSCORE_MIN_SAMPLES,
            critical_multiplier=mon.ML_TIER1_CRITICAL_MULTIPLIER,
            exfil_upload_floor_mibps=mon.ML_TIER1_EXFIL_UPLOAD_FLOOR_MIBPS,
            new_dest_high_session_minutes=mon.ML_DEST_NOVELTY_HIGH_SESSION_MINUTES,
            base_thresholds={
                "cpu_usage": mon.ML_TIER1_CPU_USAGE_THRESHOLD,
                "memory_usage": mon.ML_TIER1_MEMORY_USAGE_THRESHOLD,
            },
        )
        get_module_logger(__name__).info("Tier 1 (Fast Pre-Filter) initialized")

        self.tier2 = _create_tier2_detector(mon)

        self.statistical_analyzer = StatisticalAnalyzer()
        self.behavioral_analyzer = BehavioralAnalyzer()

        self.active_alerts: dict[str, AnomalyAlert] = {}
        self.alert_history: list[AnomalyAlert] = []

        self._model_lock = asyncio.Lock()
        self._detection_task = None
        self._running = False

        self.stats = {
            "total_events": 0,
            "tier1_normal": 0,
            "tier1_suspicious": 0,
            "tier1_critical": 0,
            "tier2_anomalies": 0,
            "tier2_normal": 0,
            "model_drift_alerts": 0,
        }

        self._log_rate_limit: dict[str, datetime] = {}
        self._log_suppressed_count: dict[str, int] = defaultdict(int)
        self._security_seen: dict[str, datetime] = {}
        self._resource_since: dict[str, datetime] = {}
        self._traffic_patterns: set[tuple[str, str]] = set()
        self._traffic_patterns_at = float("-inf")
        self._min_log_interval = timedelta(seconds=60)

        get_module_logger(__name__).info(
            f"EnhancedAnomalyDetector initialized (ML: {'ENABLED' if self.tier2 else 'DISABLED'})"
        )

    async def start(self):
        get_module_logger(__name__).info(
            "Starting enhanced anomaly detection system..."
        )

        if self.tier2 is not None:
            try:
                self.tier2.load(self._model_path)
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Could not load persisted ML model: {e}"
                )

        try:
            loaded = await self.behavioral_analyzer.load(self._behavioral_path)
            if loaded:
                get_module_logger(__name__).info(
                    f"Tier 3 behavioral baselines restored from "
                    f"{self._behavioral_path}"
                )
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Could not load Tier 3 behavioral baselines: {e}"
            )

        await self._restore_persisted_state()

        from ..core.config import get_config

        self._admin_access_drops = AdminAccessDrops(
            str(get_config().monitoring.KERNEL_LOG_PATH)
        )
        self._running = True
        self._detection_task = asyncio.create_task(self._detection_loop())

        get_module_logger(__name__).info("Enhanced anomaly detection system started")

    async def stop(self):
        get_module_logger(__name__).info(
            "Stopping enhanced anomaly detection system..."
        )

        self._running = False

        if self._detection_task:
            self._detection_task.cancel()
            await asyncio.gather(self._detection_task, return_exceptions=True)
        if self._admin_access_drops is not None:
            await asyncio.to_thread(self._admin_access_drops.close)
            self._admin_access_drops = None

        await self.persist_model()
        await self.persist_counters()

        try:
            await self.behavioral_analyzer.save(self._behavioral_path)
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Could not persist Tier 3 behavioral baselines: {e}"
            )

        get_module_logger(__name__).info("Enhanced anomaly detection system stopped")

    @staticmethod
    def _detection_timezone() -> str:
        from ..core.config import _get_system_value

        return str(_get_system_value("TIMEZONE", "UTC"))

    async def apply_detection_settings(self, settings) -> None:
        async with self._model_lock:
            await self._apply_detection_settings_unlocked(settings)

    async def _apply_detection_settings_unlocked(self, settings) -> None:
        from ..core.config import get_config
        from .settings import runtime_values

        mon = get_config().monitoring
        for key, value in runtime_values(settings).items():
            setattr(mon, key, value)
        self.tier1.zscore_threshold = settings.zscore_threshold
        self.tier1.thresholds["cpu_usage"] = settings.cpu_threshold_percent / 100
        self.tier1.thresholds["memory_usage"] = settings.memory_threshold_percent / 100
        self.tier1.exfil_upload_floor_mibps = settings.upload_threshold_mibps
        self._resource_since.clear()
        self._traffic_patterns.clear()
        if self.tier2 is not None:
            self.tier2.apply_settings(settings)
        from apscheduler.triggers.interval import IntervalTrigger

        from ..scheduling.scheduler import get_scheduler

        scheduler = get_scheduler()
        if (
            scheduler is not None
            and scheduler.get_job("anomaly_model_retrain") is not None
        ):
            scheduler.reschedule_job(
                "anomaly_model_retrain",
                trigger=IntervalTrigger(minutes=settings.retrain_interval_minutes),
            )
        await db.set("anomaly:settings:applied", settings.model_dump(), expire=86400)

    async def retrain_model(self) -> bool:
        async with self._model_lock:
            return await self._retrain_model_unlocked()

    async def _retrain_model_unlocked(self) -> bool:
        if self.tier2 is None:
            return False
        retrained = await asyncio.to_thread(self.tier2.maybe_retrain)
        try:
            drift = self.tier2.get_drift_status()
            if drift.get("drift_detected"):
                await self._emit_drift_signal(drift)
        except Exception as e:
            get_module_logger(__name__).warning(f"Drift signal emit failed: {e}")
        try:
            await self._check_model_staleness()
        except Exception as e:
            get_module_logger(__name__).warning(f"Staleness check failed: {e}")
        return retrained

    async def _check_model_staleness(self) -> None:
        if self.tier2 is None:
            return
        info = self.tier2.get_model_info()
        age_hours = info.get("model_age_hours")
        if not isinstance(age_hours, (int, float)):
            return
        if age_hours <= self._staleness_hours:
            self._last_staleness_alert_age = None
            for alert in list(self.active_alerts.values()):
                if alert.source == "tier2_stale" and not alert.resolved:
                    await self.resolve_alert(alert.id)
            return

        previous = self._last_staleness_alert_age
        if previous is not None and (age_hours - previous) < self._staleness_hours:
            return
        self._last_staleness_alert_age = age_hours

        get_module_logger(__name__).warning(
            "Tier 2 model is stale: %.2f h old, budget %s h",
            age_hours,
            self._staleness_hours,
        )
        stale_event = {
            "event_type": "ml_model_stale",
            "metric_name": "model_age_hours",
            "value": age_hours,
            "zone": "management",
        }
        alert = self._create_alert_from_event(
            stale_event,
            AnomalySeverity.MEDIUM,
            confidence=1.0,
            source="tier2_stale",
            metadata={
                "model_age_hours": age_hours,
                "staleness_budget_hours": self._staleness_hours,
                "samples_seen": info.get("samples_seen"),
                "normal_buffer_size": info.get("normal_buffer_size"),
            },
        )
        self.active_alerts[alert.id] = alert
        self.alert_history.append(alert)
        await self._store_alert(alert)

        try:
            from ..infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="ml_model_stale",
                details={
                    "model_age_hours": age_hours,
                    "staleness_budget_hours": self._staleness_hours,
                },
                severity="medium",
            )
        except Exception as e:
            get_module_logger(__name__).error(f"Staleness audit mirror failed: {e}")

    async def _emit_drift_signal(self, drift: dict[str, Any]) -> None:
        psi = drift.get("drift_psi", 0.0)
        threshold = drift.get("threshold", 0.0)
        get_module_logger(__name__).warning(
            f"Tier 2 baseline drift detected: PSI={psi:.3f} > {threshold:.3f}"
        )
        self.stats["model_drift_alerts"] += 1

        try:
            from ..infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="ml_model_drift",
                details={"drift_psi": psi, "drift_threshold": threshold},
                severity="medium",
            )
        except Exception as e:
            get_module_logger(__name__).error(f"Drift audit mirror failed: {e}")

    async def record_anomaly_feedback(
        self, alert_id: str, *, false_positive: bool
    ) -> bool:
        from api.core.worker_mode import is_separate_worker_mode

        if is_separate_worker_mode() and not self._running:
            rec = await db.get(f"anomaly_alert:{alert_id}")
            if not isinstance(rec, dict):
                return False
            await self._publish_anomaly_control(
                "feedback", alert_id, false_positive=false_positive
            )
            return True

        if self.tier2 is None:
            return False
        if alert_id not in self.active_alerts and not any(
            a.id == alert_id for a in self.alert_history[-1000:]
        ):
            return False
        self.tier2.record_feedback(false_positive=false_positive)
        try:
            from ..infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="ml_alert_feedback",
                details={
                    "alert_id": alert_id,
                    "classification": (
                        "false_positive" if false_positive else "true_positive"
                    ),
                },
                severity="low",
            )
        except Exception as e:
            get_module_logger(__name__).error(f"Feedback audit mirror failed: {e}")
        return True

    async def persist_model(self) -> bool:
        if self.tier2 is None:
            return False
        try:
            async with self._model_lock:
                return await asyncio.to_thread(self.tier2.save, self._model_path)
        except Exception as e:
            get_module_logger(__name__).warning(f"Model persist failed: {e}")
            return False

    async def persist_counters(self) -> bool:
        try:
            await db.set(
                ANOMALY_COUNTERS_KEY,
                {k: int(v) for k, v in self.stats.items()},
            )
            return True
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Could not persist anomaly counters: {e}"
            )
            return False

    async def _restore_persisted_state(self) -> None:
        try:
            saved = await db.get(ANOMALY_COUNTERS_KEY)
            if isinstance(saved, dict):
                for key, value in saved.items():
                    if isinstance(value, int) and not isinstance(value, bool):
                        self.stats[str(key)] = self.stats.get(str(key), 0) + value
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Could not restore anomaly counters: {e}"
            )
        alerts = await self._load_alerts_from_redis(None, _ALERT_HISTORY_CAP)
        if not alerts:
            return
        known = {a.id for a in self.alert_history}
        restored = [a for a in reversed(alerts) if a.id not in known]
        self.alert_history = (restored + self.alert_history)[-_ALERT_HISTORY_CAP:]
        for alert in restored:
            self.active_alerts.setdefault(alert.id, alert)
        await self._cleanup_old_alerts()
        get_module_logger(__name__).info(
            f"Restored {len(restored)} anomaly alerts from Redis"
        )

    async def _detection_loop(self):
        save_interval = self._behavioral_save_interval_cycles
        cycles_since_save = 0
        while self._running:
            try:
                await asyncio.sleep(30)

                await self._run_detection_cycle()

                cycles_since_save += 1
                if save_interval > 0 and cycles_since_save >= save_interval:
                    cycles_since_save = 0
                    try:
                        await self.behavioral_analyzer.save(self._behavioral_path)
                    except Exception as e:
                        get_module_logger(__name__).debug(
                            f"Tier 3 periodic save raised: {e}"
                        )
                    await self.persist_counters()

            except asyncio.CancelledError:
                break
            except Exception as e:
                get_module_logger(__name__).error(f"Detection loop error: {e}")

    async def _run_detection_cycle(self):
        try:
            from ..core.config import get_config

            if not get_config().monitoring.ANOMALY_DETECTION_ENABLED:
                return
            all_events = await self._collect_all_events()

            alerts = await self._process_with_3tier(all_events)
            for alert in alerts:
                if self._alert_enabled(alert):
                    await self._process_alert(alert)

            await self._cleanup_old_alerts()

        except Exception as e:
            get_module_logger(__name__).error(f"Detection cycle error: {e}")

    async def _collect_all_events(self) -> list[dict[str, Any]]:
        events = []

        try:
            network_metrics = await self._collect_network_metrics()
            if network_metrics:
                _metric_to_feature = {
                    "router_rx_mibps": "bandwidth",
                    "connection_count": "connections",
                    "latency": "latency",
                    "interface_errors": "packet_loss",
                }
                _metric_to_threshold_key = {
                    "connection_count": "connections",
                }
                for metric_name, value in network_metrics.items():
                    if metric_name == "router_rx_mibps":
                        if self._router_rx_sample == self._last_router_rx_event:
                            continue
                        self._last_router_rx_event = self._router_rx_sample
                    if metric_name in ("cpu_usage", "memory_usage"):
                        if value < self.tier1.thresholds[metric_name]:
                            self._resource_since.pop(metric_name, None)
                    threshold_name = _metric_to_threshold_key.get(
                        metric_name, metric_name
                    )
                    event = {
                        "metric_name": threshold_name,
                        "event_type": "metric",
                        "zone": "management",
                        "value": value,
                        "timestamp": datetime.now(UTC),
                        "source": "network_monitor",
                    }
                    feature_field = _metric_to_feature.get(metric_name)
                    if feature_field:
                        event[feature_field] = value
                    events.append(event)

            security_events = await self._collect_security_events()
            if security_events:
                events.extend(security_events)

            if self._admin_access_drops is not None:
                try:
                    events.extend(
                        await asyncio.to_thread(self._admin_access_drops.poll)
                    )
                except Exception as exc:
                    get_module_logger(__name__).warning(
                        "Could not read admin listener drops: %s", exc
                    )

            try:
                from .volumetric import drain_volumetric_events

                events.extend(drain_volumetric_events())
            except Exception as vexc:  # pragma: no cover
                get_module_logger(__name__).debug(f"volumetric drain skipped: {vexc}")

            await self._enrich_events_with_device_identity(events)
            events = self._drop_router_own_events(events)

        except Exception as e:
            get_module_logger(__name__).error(f"Event collection error: {e}")

        return events

    @staticmethod
    def _drop_router_own_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        try:
            from ..network.traffic_accounting.classify import own_addresses

            own = own_addresses()
        except Exception:  # noqa: BLE001
            return events
        if not own:
            return events
        kept = [
            e for e in events if (e.get("source_ip") or e.get("ip_address")) not in own
        ]
        dropped = len(events) - len(kept)
        if dropped:
            get_module_logger(__name__).debug(
                f"anomaly detector: skipped {dropped} event(s) about the router's "
                "own addresses"
            )
        return kept

    async def _enrich_events_with_device_identity(
        self, events: list[dict[str, Any]]
    ) -> None:
        try:
            from ..core.database_keys import DatabaseKeys

            resolved: dict[str, dict[str, str] | None] = {}
            for event in events:
                ip = event.get("source_ip") or event.get("ip_address")
                if not ip or ip in ("unknown", "127.0.0.1"):
                    continue
                if not event.get("source_ip"):
                    event["source_ip"] = ip
                if ip not in resolved:
                    resolved[ip] = await self._identity_for_ip(ip, DatabaseKeys)
                identity = resolved.get(ip)
                if not identity:
                    continue
                for field_name, event_key in (
                    ("device_type", "device_type"),
                    ("mac", "source_mac"),
                    ("hostname", "hostname"),
                    ("zone", "device_zone"),
                    ("zone", "zone"),
                ):
                    value = identity.get(field_name)
                    if value and not event.get(event_key):
                        event[event_key] = value
        except Exception as e:  # pragma: no cover
            get_module_logger(__name__).debug(
                f"device identity enrichment skipped (fail-open): {e}"
            )

    async def _identity_for_ip(
        self, ip: str, database_keys: Any
    ) -> dict[str, str] | None:
        try:
            from ..devices.identity import resolve_identity_by_ip

            resolved = await resolve_identity_by_ip(ip)
            if resolved is None:
                return None
            identity: dict[str, str] = {}
            if resolved.mac:
                identity["mac"] = str(resolved.mac)
            if resolved.device_type and resolved.device_type != "unknown":
                identity["device_type"] = str(resolved.device_type)
            if resolved.name_source not in ("mac_fallback", "unnamed") and (
                resolved.name not in ("unknown", ip)
            ):
                identity["hostname"] = str(resolved.name)
            if resolved.zone:
                identity["zone"] = str(resolved.zone)
            if resolved.os:
                identity["os"] = str(resolved.os)
            if not identity.get("mac") and not identity.get("hostname"):
                return None
            return identity
        except Exception:
            return None

    def _classify_tier1_batch(
        self, events: list[dict[str, Any]], alerts: list[AnomalyAlert]
    ) -> tuple[
        list[dict[str, Any]],
        list[tuple[dict[str, Any], Tier1Evidence | None]],
        set[tuple[str, str]],
    ]:
        normal_events = []
        suspicious_events = []
        critical_count = 0
        tier1_critical_keys: set[tuple[str, str]] = set()

        for event in events:
            category, tier1_evidence = self.tier1.classify(event)

            self.stats["total_events"] += 1

            if category == "invalid":
                self.stats["tier1_invalid"] = self.stats.get("tier1_invalid", 0) + 1
                continue

            if category == "critical":
                critical_count += 1
                self.stats["tier1_critical"] += 1
                tier1_critical_keys.add(_tier1_key(event))

                alerts.append(
                    self._create_alert_from_event(
                        event,
                        AnomalySeverity.CRITICAL,
                        confidence=1.0,
                        source="tier1_critical",
                        metadata=(
                            {"tier1": tier1_evidence.as_dict()}
                            if tier1_evidence is not None
                            else None
                        ),
                    )
                )

            elif category == "advisory":
                self.stats["tier1_advisory"] = self.stats.get("tier1_advisory", 0) + 1
                rule = tier1_evidence.rule if tier1_evidence else ""
                advisory_md: dict[str, Any] = {
                    "enforcement_advisory": True,
                    "admin_alert_id": _ADVISORY_ADMIN_ALERT_IDS.get(rule, "ips_threat"),
                }
                if tier1_evidence is not None:
                    advisory_md["tier1"] = tier1_evidence.as_dict()
                alerts.append(
                    self._create_alert_from_event(
                        event,
                        _advisory_severity(tier1_evidence),
                        confidence=0.6,
                        source="tier1_advisory",
                        metadata=advisory_md,
                    )
                )

            elif category == "suspicious":
                suspicious_events.append((event, tier1_evidence))
                self.stats["tier1_suspicious"] += 1

            else:
                normal_events.append(event)
                self.stats["tier1_normal"] += 1

        get_module_logger(__name__).debug(
            f"Tier 1 filtered: {len(normal_events)} normal, "
            f"{len(suspicious_events)} suspicious, {critical_count} critical"
        )
        return normal_events, suspicious_events, tier1_critical_keys

    def _append_ml_alert(
        self,
        candidate: tuple[dict[str, Any], Tier1Evidence | None],
        result: "MLAnomalyResult",
        score_threshold: float,
        previous_patterns: set[tuple[str, str]],
        tier1_critical_keys: set[tuple[str, str]],
        alerts: list[AnomalyAlert],
    ) -> None:
        event, tier1_evidence = candidate
        self.stats["tier2_anomalies"] += 1

        if _drivers_are_context_only(result.feature_drivers):
            self.stats["tier2_context_only_suppressed"] = (
                self.stats.get("tier2_context_only_suppressed", 0) + 1
            )
            get_module_logger(__name__).debug(
                "Tier 2 anomaly suppressed (context-only " "drivers %s, score %.3f)",
                result.feature_drivers,
                result.anomaly_score,
            )
            return

        event_type = event.get("event_type")
        patterns = []
        if event_type == "device_traffic":
            identity = event.get("source_mac") or event.get("source_ip")
            if identity and tier1_evidence is not None:
                for pattern in tier1_evidence.detail.get("traffic_patterns", ()):
                    key = (str(identity), pattern)
                    self._traffic_patterns.add(key)
                    if key in previous_patterns:
                        patterns.append(pattern)
        if (event_type == "device_traffic" and not patterns) or (
            event_type == "metric"
            and event.get("metric_name") in _ROUTER_VOLUME_METRICS
        ):
            self.stats["tier2_traffic_suppressed"] = (
                self.stats.get("tier2_traffic_suppressed", 0) + 1
            )
            return

        high_cut = score_threshold - (self._high_severity_margin)
        severity = (
            AnomalySeverity.HIGH
            if result.anomaly_score < high_cut
            else AnomalySeverity.MEDIUM
        )

        corroborated = _tier1_key(event) in tier1_critical_keys
        ml_metadata: dict[str, Any] = {
            "anomaly_score": result.anomaly_score,
            "model_version": result.model_version,
            "features_used": result.features_used,
            "feature_drivers": result.feature_drivers,
            "feature_evidence": result.feature_evidence,
            "evidence_method": "baseline_deviation",
            "confidence_kind": "uncalibrated",
            "cohort": result.cohort,
            "score_threshold": result.score_threshold,
            "high_severity_cut": high_cut,
            "tier1_confirmation": corroborated,
        }
        if tier1_evidence is not None:
            ml_metadata["tier1"] = tier1_evidence.as_dict()
        if patterns:
            ml_metadata["confirmed_traffic_patterns"] = patterns
        alerts.append(
            self._create_alert_from_event(
                event,
                severity,
                confidence=result.confidence,
                source="tier2_ml",
                metadata=ml_metadata,
            )
        )

    async def _score_suspicious_batch(
        self,
        suspicious_events: list[tuple[dict[str, Any], Tier1Evidence | None]],
        previous_patterns: set[tuple[str, str]],
        tier1_critical_keys: set[tuple[str, str]],
        alerts: list[AnomalyAlert],
    ) -> None:
        model = self.tier2
        if model is None:
            return

        async with self._model_lock:
            ml_results = await model.score([event for event, _ in suspicious_events])

        for (event, tier1_evidence), result in zip(suspicious_events, ml_results):
            status = result.assessment_status
            if status != "scored":
                counter = f"tier2_{status}"
                self.stats[counter] = self.stats.get(counter, 0) + 1
                continue
            if result.is_anomaly:
                self._append_ml_alert(
                    (event, tier1_evidence),
                    result,
                    model.score_threshold,
                    previous_patterns,
                    tier1_critical_keys,
                    alerts,
                )
            else:
                self.stats["tier2_normal"] += 1
                async with self._model_lock:
                    model.learn_normal([event])

        get_module_logger(__name__).debug(
            f"Tier 2 detected: {self.stats['tier2_anomalies']} anomalies"
        )

    async def _process_with_3tier(
        self, events: list[dict[str, Any]]
    ) -> list[AnomalyAlert]:
        alerts: list[AnomalyAlert] = []
        cycle_time = asyncio.get_running_loop().time()
        previous_patterns = self._traffic_patterns
        if (
            cycle_time - self._traffic_patterns_at
            > _TRAFFIC_CONFIRMATION_MAX_GAP_SECONDS
        ):
            previous_patterns = set()
        self._traffic_patterns = set()
        self._traffic_patterns_at = cycle_time

        try:
            normal_events, suspicious_events, tier1_critical_keys = (
                self._classify_tier1_batch(events, alerts)
            )
            if self.tier2 and normal_events:
                async with self._model_lock:
                    await asyncio.to_thread(self.tier2.learn_normal, normal_events)
            if self.tier2 and suspicious_events:
                try:
                    await self._score_suspicious_batch(
                        suspicious_events,
                        previous_patterns,
                        tier1_critical_keys,
                        alerts,
                    )
                except Exception as exc:
                    get_module_logger(__name__).error(
                        "Tier 2 ML detection failed: %s", exc
                    )
        except Exception as exc:
            get_module_logger(__name__).error("3-tier processing error: %s", exc)
        return alerts

    def _create_alert_from_event(
        self,
        event: dict[str, Any],
        severity: AnomalySeverity,
        confidence: float,
        source: str,
        metadata: dict[str, Any] | None = None,
    ) -> AnomalyAlert:
        event_type = event.get("event_type", event.get("metric_name", "unknown"))

        from .mitre_mapping import lookup_technique

        resource = event.get("metric_name") in ("cpu_usage", "memory_usage")
        operational = resource or (
            source == "tier2_ml"
            and event_type == "metric"
            and event.get("metric_name") in _ROUTER_VOLUME_METRICS
        )
        technique_id, tactic = (
            (None, "operational")
            if operational
            else lookup_technique(source, event_type)
        )
        if resource:
            severity = AnomalySeverity.HIGH
        alert_metadata: dict[str, Any] = {"event": event, **(metadata or {})}
        if "internet_upload" in alert_metadata.get(
            "confirmed_traffic_patterns", ()
        ) and event.get("upload_country"):
            alert_metadata["destination_country"] = event["upload_country"]
        alert_metadata.setdefault(
            "confidence_kind",
            "rule_match" if source.startswith("tier1") else "uncalibrated",
        )
        if operational:
            alert_metadata.update(
                {"category": "performance", "enforcement_advisory": True}
            )
        if technique_id is not None:
            alert_metadata.setdefault("technique_id", technique_id)
        if tactic is not None:
            alert_metadata.setdefault("tactic", tactic)
        alert_metadata.setdefault("subject", self._build_alert_subject(event))

        return AnomalyAlert(
            id=(
                f"{source}_{event_type}_{int(datetime.now(UTC).timestamp())}"
                f"_{uuid.uuid4().hex[:8]}"
            ),
            type=(
                AnomalyType.PERFORMANCE_DEGRADATION
                if operational
                else (
                    AnomalyType.SECURITY_THREAT
                    if "failed_login" in event_type
                    or event_type == "admin_access_dropped"
                    else AnomalyType.NETWORK_ANOMALY
                )
            ),
            severity=severity,
            confidence=confidence,
            description=self._build_alert_description(
                source, event_type, alert_metadata
            ),
            detected_at=datetime.now(UTC),
            source=source,
            metadata=alert_metadata,
        )

    @staticmethod
    def _build_alert_subject(event: dict[str, Any]) -> dict[str, Any]:
        ip = event.get("source_ip") or event.get("ip_address")
        mac = event.get("source_mac") or event.get("mac_address")
        hostname = event.get("hostname")
        zone = event.get("device_zone") or event.get("zone")

        if not ip and not mac:
            subject: dict[str, Any] = {"kind": "router", "label": "router"}
            if zone:
                subject["zone"] = zone
            return subject

        subject = {
            "kind": "device",
            "label": str(hostname or mac or ip),
        }
        for key, value in (
            ("ip", ip),
            ("mac", mac),
            ("hostname", hostname),
            ("zone", zone),
            ("device_type", event.get("device_type")),
        ):
            if value:
                subject[key] = value
        return subject

    @staticmethod
    def _describe_tier1(tier1: dict[str, Any]) -> str:
        label = _TIER1_RULE_LABELS.get(str(tier1.get("rule")), str(tier1.get("rule")))
        summary = tier1.get("summary")
        return f"{label}: {summary}" if summary else label

    @staticmethod
    def _describe_tier2(metadata: dict[str, Any]) -> str | None:
        evidence = metadata.get("feature_evidence")
        if not evidence:
            return None
        parts = []
        event = metadata.get("event") or {}
        for entry in evidence:
            try:
                feature = entry["feature"]
                metric = (
                    event.get("metric_name", "value") if feature == "value" else feature
                )
                if not isinstance(metric, str):
                    continue
                observed = format_metric_value(metric, entry["observed"])
                usual = format_metric_value(metric, entry["baseline_mean"])
                deviation = entry.get("sigma")
                detail = (
                    f" (deviation {deviation:.1f})"
                    if isinstance(deviation, (int, float))
                    else ""
                )
                parts.append(
                    f"{metric_label(metric)} {observed} vs usual {usual}{detail}"
                )
            except (KeyError, TypeError, ValueError):
                continue
        if not parts:
            return None
        score = metadata.get("anomaly_score")
        threshold = metadata.get("score_threshold")
        score_text = ""
        if isinstance(score, (int, float)):
            score_text = f" (score {score:.2f}"
            if isinstance(threshold, (int, float)):
                score_text += f", alerts below {threshold:.2f}"
            score_text += ")"
        country = metadata.get("destination_country") or {}
        code = country.get("destination_country_code")
        location = ""
        share = country.get("upload_share")
        if code and isinstance(share, (int, float)):
            name = country.get("destination_country_name") or code
            location = f". {share:.0%} of internet upload to {name} [{code}], unfamiliar for this device"
        return f"ML outlier{score_text}: " + "; ".join(parts) + location

    @staticmethod
    def _build_alert_description(
        source: str, event_type: str, metadata: dict[str, Any]
    ) -> str:
        subject = metadata.get("subject") or {}
        subject_label = subject.get("label")
        where = ""
        if subject_label:
            where = (
                " on the router"
                if subject.get("kind") == "router"
                else f" on {subject_label}"
            )

        def _with_subject(text: str) -> str:
            if where and subject_label and str(subject_label) in text:
                return text
            return text + where

        tier2_text = EnhancedAnomalyDetector._describe_tier2(metadata)
        if tier2_text:
            return _with_subject(tier2_text)

        tier1 = metadata.get("tier1")
        if isinstance(tier1, dict) and tier1.get("rule"):
            return _with_subject(EnhancedAnomalyDetector._describe_tier1(tier1))

        drivers = metadata.get("feature_drivers")
        if drivers:
            driver_text = ", ".join(str(d) for d in drivers)
            score = metadata.get("anomaly_score")
            score_suffix = (
                f" (score {score:.2f})" if isinstance(score, (int, float)) else ""
            )
            return (
                f"ML anomaly in {event_type}: unusual {driver_text}"
                f"{score_suffix}{where}"
            )
        return f"{source.upper()}: {event_type} anomaly detected{where}"

    async def analyze_current_state(self) -> dict[str, Any]:
        from api.core.worker_mode import is_separate_worker_mode

        if is_separate_worker_mode() and not self._running:
            snap = await db.get(ANOMALY_STATE_SNAPSHOT_KEY)
            if isinstance(snap, dict):
                return snap
            return {
                "cpu_anomaly_score": 0.0,
                "memory_anomaly_score": 0.0,
                "network_anomaly_score": 0.0,
                "connection_anomaly_score": 0.0,
                "security_anomaly_score": 0.0,
            }

        try:
            metrics = await self._collect_network_metrics()
            if not metrics:
                return {
                    "cpu_anomaly_score": 0.0,
                    "memory_anomaly_score": 0.0,
                    "network_anomaly_score": 0.0,
                    "connection_anomaly_score": 0.0,
                    "security_anomaly_score": 0.0,
                }

            cpu_z = self.statistical_analyzer.calculate_z_score(
                "cpu_usage", metrics.get("cpu_usage", 0)
            )
            cpu_score = min(1.0, cpu_z / 3.0)

            memory_z = self.statistical_analyzer.calculate_z_score(
                "memory_usage", metrics.get("memory_usage", 0)
            )
            memory_score = min(1.0, memory_z / 3.0)

            network_z = self.statistical_analyzer.calculate_z_score(
                "bandwidth", metrics.get("router_rx_mibps", 0)
            )
            network_score = min(1.0, network_z / 3.0)

            connection_z = self.statistical_analyzer.calculate_z_score(
                "connections", metrics.get("connection_count", 0)
            )
            connection_score = min(1.0, connection_z / 3.0)

            active_alert_count = sum(
                _counts_toward_security(alert) for alert in self.active_alerts.values()
            )
            security_score = min(1.0, active_alert_count / 10.0)

            return {
                "cpu_anomaly_score": cpu_score,
                "memory_anomaly_score": memory_score,
                "network_anomaly_score": network_score,
                "connection_anomaly_score": connection_score,
                "security_anomaly_score": security_score,
            }

        except Exception as e:
            get_module_logger(__name__).error(f"Error analyzing current state: {e}")
            return {
                "cpu_anomaly_score": 0.0,
                "memory_anomaly_score": 0.0,
                "network_anomaly_score": 0.0,
                "connection_anomaly_score": 0.0,
                "security_anomaly_score": 0.0,
            }

    async def _collect_network_metrics(self) -> dict[str, Any] | None:
        try:
            cached_metrics = await advanced_cache.get("network:router_status:current")

            if cached_metrics:
                system_stats = cached_metrics.get("system_stats", {})
                network_stats = cached_metrics.get("network_stats", {})

                metrics = {
                    "connection_count": network_stats.get("active_connections", 0),
                    "cpu_usage": system_stats.get("cpu_usage", 0)
                    / 100.0,
                    "memory_usage": system_stats.get("memory_percent", 0) / 100.0,
                    "interface_errors": sum(
                        interface.get("errors", 0)
                        for interface in network_stats.get("interfaces", [])
                    ),
                }
                rate = self._router_received_mibps(
                    cached_metrics.get("last_updated"),
                    network_stats.get("total_bandwidth_in"),
                )
                if rate is not None:
                    metrics["router_rx_mibps"] = rate
                return metrics

        except Exception as e:
            get_module_logger(__name__).debug(f"Network metrics collection error: {e}")

        return None

    def _router_received_mibps(self, stamp: Any, received: Any) -> float | None:
        if isinstance(stamp, str):
            try:
                stamp = datetime.fromisoformat(stamp)
            except ValueError:
                return None
        if (
            not isinstance(stamp, datetime)
            or not isinstance(received, int)
            or received < 0
        ):
            return None
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=UTC)
        current = (stamp.timestamp(), received)
        previous = self._router_rx_sample
        if previous == current:
            return self._router_rx_rate
        if previous is not None and current[0] <= previous[0]:
            return None
        self._router_rx_sample = current
        self._router_rx_rate = None
        if previous is not None and received >= previous[1]:
            self._router_rx_rate = (
                (received - previous[1]) / (current[0] - previous[0]) / (1024 * 1024)
            )
        return self._router_rx_rate

    _SECURITY_EVENT_TYPES = frozenset(
        {
            "failed_login",
            "port_scan_attempt",
            "volumetric_flood",
            "admin_access_dropped",
            "new_destination_long_session",
            "certificate_pin_failed",
            "setup_pin_validation_failed",
            "admin_emergency_recovery_failed",
            "webauthn_recovery_code_invalid",
            "ssh_login_failures",
            "account_lockout",
            "brute_force",
        }
    )

    async def _collect_security_events(self) -> list[dict[str, Any]]:
        try:
            current_time = datetime.now(UTC)
            cutoff_time = current_time - timedelta(minutes=5)

            import time as _t

            from ..infrastructure.logging.audit_logger import AUDIT_INDEX_SECURITY

            cutoff_ns = float(_t.time_ns() - 5 * 60 * 1_000_000_000)
            keys = await db.zrevrangebyscore(
                AUDIT_INDEX_SECURITY, cutoff_ns, float("inf"), count=2000
            )
            if not keys:
                return []

            events = []
            self._security_seen = {
                k: t for k, t in self._security_seen.items() if t >= cutoff_time
            }
            for key, event_data in zip(keys, await db.mget(keys)):
                if len(events) >= 100:
                    break
                if key in self._security_seen or not isinstance(event_data, dict):
                    continue
                ev_type = event_data.get("event_type") or event_data.get("type")
                if ev_type not in self._SECURITY_EVENT_TYPES:
                    continue
                raw_ts = event_data.get("timestamp")
                if not raw_ts:
                    continue
                try:
                    event_time = datetime.fromisoformat(str(raw_ts))
                    if event_time.tzinfo is None:
                        event_time = event_time.replace(tzinfo=UTC)
                except (ValueError, TypeError):
                    continue
                if event_time >= cutoff_time:
                    events.append(event_data)
                    self._security_seen[key] = event_time

            return events

        except Exception as e:
            get_module_logger(__name__).warning(
                f"Security events collection error: {e}"
            )
            return []

    def _alert_enabled(self, alert: AnomalyAlert) -> bool:
        from ..core.config import get_config

        mon = get_config().monitoring
        md = alert.metadata or {}
        evidence = md.get("tier1") or {}
        metric = evidence.get("metric")
        rule = evidence.get("rule")
        if metric in ("cpu_usage", "memory_usage"):
            if not mon.ML_ALERT_RESOURCES_ENABLED:
                return False
            now = alert.detected_at
            since = self._resource_since.setdefault(metric, now)
            return (
                now - since
            ).total_seconds() >= mon.ML_ALERT_RESOURCE_SUSTAIN_SECONDS
        if rule == "exfiltration_shape":
            return mon.ML_ALERT_UPLOAD_ENABLED
        if patterns := md.get("confirmed_traffic_patterns"):
            return (
                "local_fanout" in patterns and mon.ML_ALERT_CONNECTIONS_ENABLED
            ) or ("internet_upload" in patterns and mon.ML_ALERT_BANDWIDTH_ENABLED)
        if rule == "zscore_outlier" and isinstance(metric, str):
            measure = metric.removeprefix("local_").removeprefix("internet_")
            if measure in ("connections", "connections_per_second", "destinations"):
                return mon.ML_ALERT_CONNECTIONS_ENABLED
            if measure in (
                "bandwidth_utilization",
                "router_rx_mibps",
                "download_rate_mibps",
                "upload_rate_mibps",
            ):
                return mon.ML_ALERT_BANDWIDTH_ENABLED
        return True

    @staticmethod
    def _incident_key(alert: AnomalyAlert) -> tuple | None:
        md = alert.metadata or {}
        event = md.get("event") or {}
        subject = md.get("subject") or {}
        evidence = md.get("tier1") or {}
        if not evidence.get("rule"):
            return None
        return (
            alert.source,
            evidence.get("rule"),
            evidence.get("metric"),
            subject.get("mac")
            or subject.get("ip")
            or event.get("source_ip")
            or "router",
            event.get("dest_tag")
            or event.get("dest_ip")
            or event.get("destination_ip"),
        )

    def _coalesce_alert(self, alert: AnomalyAlert) -> bool:
        from ..core.config import get_config

        window = get_config().monitoring.ML_ALERT_GROUP_WINDOW_SECONDS
        key = self._incident_key(alert)
        if key is None:
            return False
        levels = {s: i for i, s in enumerate(AnomalySeverity)}
        candidates = (
            a
            for a in self.active_alerts.values()
            if not a.resolved
            and self._incident_key(a) == key
            and 0 <= (alert.detected_at - a.detected_at).total_seconds() <= window
        )
        previous = max(candidates, key=lambda a: a.detected_at, default=None)
        if previous is None:
            alert.metadata["occurrences"] = 1
            alert.metadata["first_detected_at"] = alert.detected_at.isoformat()
            return False
        alert.id = previous.id
        alert.metadata["occurrences"] = int(previous.metadata.get("occurrences", 1)) + 1
        alert.metadata["first_detected_at"] = previous.metadata.get(
            "first_detected_at", previous.detected_at.isoformat()
        )
        alert.metadata["last_detected_at"] = alert.detected_at.isoformat()
        escalated = levels[alert.severity] > levels[previous.severity]
        if not escalated:
            alert.severity = previous.severity
            if "enforcement" in previous.metadata:
                alert.metadata["enforcement"] = previous.metadata["enforcement"]
        return not escalated

    async def _store_alert(self, alert: AnomalyAlert) -> None:
        alert_key = f"anomaly_alert:{alert.id}"
        stored = await db.set(
            alert_key,
            {
                "id": alert.id,
                "type": alert.type.value,
                "severity": alert.severity.value,
                "confidence": alert.confidence,
                "description": alert.description,
                "detected_at": alert.detected_at.isoformat(),
                "source": alert.source,
                "metadata": alert.metadata,
                "resolved": alert.resolved,
            },
            expire=86400 * 7,
        )
        if stored:
            await db.zadd(INDEX_ANOMALY_ALERT, alert_key, alert.detected_at.timestamp())
        else:
            get_module_logger(__name__).warning("Could not persist anomaly alert")

    async def _process_alert(self, alert: AnomalyAlert):
        repeated = self._coalesce_alert(alert)
        previous = self.active_alerts.get(alert.id)
        await assign_level(alert)
        if previous and is_informational(previous) and not is_informational(alert):
            repeated = False
        try:
            try:
                from .enforcement_gate import process as _ips_process

                enforcement = None if repeated else await _ips_process(alert)
                if enforcement is not None:
                    alert.metadata = {
                        **(alert.metadata or {}),
                        "enforcement": enforcement,
                    }
                    if enforcement.get("applied"):
                        alert.metadata["level"] = LEVEL_ATTENTION
                        alert.metadata.pop("level_reason", None)
            except Exception as gate_err:
                get_module_logger(__name__).warning(
                    f"IPS enforcement gate raised: {gate_err}"
                )

            exists = alert.id in self.active_alerts
            self.active_alerts[alert.id] = alert
            if exists:
                self.alert_history = [
                    alert if a.id == alert.id else a for a in self.alert_history
                ]
            else:
                self.alert_history.append(alert)

            await self._store_alert(alert)

            rate_key = f"{alert.type.value}:{alert.severity.value}"
            now = datetime.now(UTC)
            last_log = self._log_rate_limit.get(rate_key)

            should_log = (
                last_log is None
                or (now - last_log) >= self._min_log_interval
                or alert.severity == AnomalySeverity.CRITICAL
            )

            if should_log:
                suppressed = self._log_suppressed_count[rate_key]
                suffix = f" (+{suppressed} suppressed)" if suppressed > 0 else ""
                self._log_suppressed_count[rate_key] = 0
                self._log_rate_limit[rate_key] = now

                if is_informational(alert):
                    get_module_logger(__name__).info(
                        f"INFORMATIONAL ANOMALY: {alert.description}{suffix}"
                    )
                elif alert.severity == AnomalySeverity.CRITICAL:
                    get_module_logger(__name__).critical(
                        f"CRITICAL ANOMALY: {alert.description}{suffix}"
                    )
                elif alert.severity == AnomalySeverity.HIGH:
                    get_module_logger(__name__).error(
                        f"HIGH ANOMALY: {alert.description}{suffix}"
                    )
                elif alert.severity == AnomalySeverity.MEDIUM:
                    get_module_logger(__name__).warning(
                        f"MEDIUM ANOMALY: {alert.description}{suffix}"
                    )
                else:
                    get_module_logger(__name__).info(
                        f"LOW ANOMALY: {alert.description}{suffix}"
                    )
            else:
                self._log_suppressed_count[rate_key] += 1

            from api.cache import cache_invalidation_manager

            await cache_invalidation_manager.invalidate_on_event(
                "anomaly_detected",
                {"alert_id": alert.id, "severity": alert.severity.value},
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Alert processing error: {e}")

    async def _cleanup_old_alerts(self):
        try:
            now = datetime.now(UTC)
            resolved_cutoff = now - timedelta(hours=24)
            unresolved_cutoff = now - timedelta(days=7)

            old_alert_ids = [
                alert_id
                for alert_id, alert in self.active_alerts.items()
                if (
                    alert.resolved
                    and alert.resolved_at
                    and alert.resolved_at < resolved_cutoff
                )
                or (not alert.resolved and alert.detected_at < unresolved_cutoff)
            ]

            for alert_id in old_alert_ids:
                self.active_alerts.pop(alert_id, None)

            max_active = 1000
            if len(self.active_alerts) > max_active:
                keep = sorted(
                    self.active_alerts.values(),
                    key=lambda a: a.detected_at,
                    reverse=True,
                )[:max_active]
                self.active_alerts = {a.id: a for a in keep}

            if len(self.alert_history) > _ALERT_HISTORY_CAP:
                self.alert_history = self.alert_history[-_ALERT_HISTORY_CAP:]

            await db.zremrangebyscore(
                INDEX_ANOMALY_ALERT, 0, unresolved_cutoff.timestamp()
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Alert cleanup error: {e}")

    async def get_active_alerts(
        self, severity_filter: AnomalySeverity | None = None
    ) -> list[AnomalyAlert]:
        from api.core.worker_mode import is_separate_worker_mode

        if is_separate_worker_mode() and not self._running:
            return await self._get_active_alerts_from_redis(severity_filter)

        alerts = [a for a in self.active_alerts.values() if not a.resolved]

        if severity_filter:
            alerts = [alert for alert in alerts if alert.severity == severity_filter]

        alerts.sort(key=lambda x: x.detected_at, reverse=True)

        return alerts

    async def _get_active_alerts_from_redis(
        self, severity_filter: AnomalySeverity | None
    ) -> list[AnomalyAlert]:
        alerts = await self._load_alerts_from_redis(
            severity_filter, _ANOMALY_ACTIVE_ALERTS_READ_CAP
        )
        return [a for a in alerts if not a.resolved]

    async def _load_alerts_from_redis(
        self, severity_filter: AnomalySeverity | None, limit: int
    ) -> list[AnomalyAlert]:
        alerts: list[AnomalyAlert] = []
        try:
            keys = await db.zrevrangebyscore(
                INDEX_ANOMALY_ALERT,
                0,
                float("inf"),
                count=limit,
            )
            if not keys:
                return []
            for rec in await db.mget(keys):
                if not isinstance(rec, dict):
                    continue
                try:
                    alert = AnomalyAlert(
                        id=rec["id"],
                        type=AnomalyType(rec["type"]),
                        severity=AnomalySeverity(rec["severity"]),
                        confidence=float(rec.get("confidence", 0.0)),
                        description=rec.get("description", ""),
                        detected_at=datetime.fromisoformat(rec["detected_at"]),
                        source=rec.get("source", ""),
                        metadata=rec.get("metadata") or {},
                        resolved=bool(rec.get("resolved", False)),
                        resolved_at=(
                            datetime.fromisoformat(rec["resolved_at"])
                            if rec.get("resolved_at")
                            else None
                        ),
                    )
                except Exception:
                    continue
                if severity_filter and alert.severity != severity_filter:
                    continue
                alerts.append(alert)
        except Exception as e:
            get_module_logger(__name__).warning(f"Redis active-alerts read failed: {e}")
            return []
        alerts.sort(key=lambda x: x.detected_at, reverse=True)
        return alerts

    async def resolve_alert(self, alert_id: str) -> bool:
        from api.core.worker_mode import is_separate_worker_mode

        if is_separate_worker_mode() and not self._running:
            return await self._resolve_alert_cross_process(alert_id)

        if alert_id not in self.active_alerts:
            return False

        alert = self.active_alerts[alert_id]
        alert.resolved = True
        alert.resolved_at = datetime.now(UTC)

        try:
            await db.set(
                f"anomaly_alert:{alert_id}",
                {
                    "id": alert.id,
                    "type": alert.type.value,
                    "severity": alert.severity.value,
                    "confidence": alert.confidence,
                    "description": alert.description,
                    "detected_at": alert.detected_at.isoformat(),
                    "source": alert.source,
                    "metadata": alert.metadata,
                    "resolved": alert.resolved,
                    "resolved_at": alert.resolved_at.isoformat(),
                },
                expire=86400 * 7,
            )
            await db.zadd(
                INDEX_ANOMALY_ALERT,
                f"anomaly_alert:{alert_id}",
                alert.detected_at.timestamp(),
            )
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Alert {alert_id} resolved in memory but persistence failed: {e}"
            )

        get_module_logger(__name__).info(f"Resolved anomaly alert: {alert_id}")
        return True

    @staticmethod
    def _control_client() -> Any:
        try:
            return db.redis_backend.client
        except Exception:
            return None

    async def _publish_anomaly_control(
        self, action: str, alert_id: str = "", **extra
    ) -> None:
        client = self._control_client()
        if client is None:
            return
        try:
            import json as _json

            payload = _json.dumps({"action": action, "id": alert_id, **extra})
            await client.publish(ANOMALY_CONTROL_CHANNEL, payload)
        except Exception as e:
            get_module_logger(__name__).warning(
                f"anomaly control publish ({action}) failed: {e}"
            )

    async def _resolve_alert_cross_process(self, alert_id: str) -> bool:
        rec = await db.get(f"anomaly_alert:{alert_id}")
        if not isinstance(rec, dict):
            return False
        if not rec.get("resolved"):
            rec["resolved"] = True
            rec["resolved_at"] = datetime.now(UTC).isoformat()
            try:
                await db.set(f"anomaly_alert:{alert_id}", rec, expire=86400 * 7)
                await db.zadd(
                    INDEX_ANOMALY_ALERT,
                    f"anomaly_alert:{alert_id}",
                    datetime.fromisoformat(rec["detected_at"]).timestamp(),
                )
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"cross-process resolve persistence failed for {alert_id}: {e}"
                )
        await self._publish_anomaly_control("resolve", alert_id)
        get_module_logger(__name__).info(
            f"Resolved anomaly alert (cross-process): {alert_id}"
        )
        return True

    async def get_detection_stats(self) -> dict[str, Any]:
        from api.core.worker_mode import is_separate_worker_mode

        _separate = is_separate_worker_mode()
        if _separate and not self._running:
            snap = await db.get(ANOMALY_STATS_SNAPSHOT_KEY)
            if isinstance(snap, dict):
                return snap
            return {}

        try:
            alerts = self._alert_distributions()
            model = self._model_detection_stats()
            result = {
                **alerts,
                "snapshot_timestamp": datetime.now(UTC).isoformat(),
                **model,
                "system_status": "running" if self._running else "stopped",
            }
            if _separate and self._running:
                await self._publish_detection_snapshots(result)
            return result
        except Exception as e:
            get_module_logger(__name__).error(f"Stats calculation error: {e}")
            return {}

    def _alert_distributions(self) -> dict[str, Any]:
        severity_counts: dict[str, int] = defaultdict(int)
        type_counts: dict[str, int] = defaultdict(int)
        for alert in self.alert_history:
            severity_counts[alert.severity.value] += 1
            type_counts[alert.type.value] += 1

        active_severity: dict[str, int] = defaultdict(int)
        security_severity: dict[str, int] = defaultdict(int)
        resolved = informational = 0
        for alert in self.active_alerts.values():
            if alert.resolved:
                resolved += 1
                continue
            if is_informational(alert):
                informational += 1
                continue
            severity = alert.severity.value
            active_severity[severity] += 1
            if _counts_toward_security(alert):
                security_severity[severity] += 1

        return {
            "total_alerts": len(self.alert_history),
            "active_alerts": len(self.active_alerts) - resolved - informational,
            "informational_alerts": informational,
            "resolved_alerts": resolved,
            "severity_distribution": dict(severity_counts),
            "active_severity_distribution": dict(active_severity),
            "active_security_severity_distribution": dict(security_severity),
            "type_distribution": dict(type_counts),
        }

    def _model_detection_stats(self) -> dict[str, Any]:
        tier2 = self.tier2
        info = tier2.get_model_info() if tier2 is not None else {}
        model_age_hours = info.get("model_age_hours")
        score_dist = info.get("score_distribution") or {}
        latency_dist = info.get("score_latency_distribution") or {}
        feedback_fp = int(info.get("feedback_false_positives", 0))
        feedback_tp = int(info.get("feedback_true_positives", 0))
        total_feedback = feedback_fp + feedback_tp
        return {
            "ml_enabled": tier2 is not None,
            "model_trained": bool(info.get("trained_on_real", False)),
            "model_samples_seen": int(info.get("samples_seen", 0)),
            "tier2_anomalies": self.stats.get("tier2_anomalies", 0),
            "tier2_normal": self.stats.get("tier2_normal", 0),
            "tier2_traffic_suppressed": self.stats.get("tier2_traffic_suppressed", 0),
            "tier2_unassessed": sum(
                self.stats.get(f"tier2_{status}", 0)
                for status in ("warming_up", "error", "unsupported", "invalid")
            ),
            "model_cohorts_total": info.get("cohorts_total", 0),
            "model_cohorts_trained": info.get("cohorts_trained", 0),
            "model_cohorts_warming": info.get("cohorts_warming", 0),
            "model_cohort_evictions": int(info.get("cohort_evictions", 0)),
            "model_max_cohorts": info.get("max_cohorts"),
            "model_cohorts_evicting": bool(info.get("cohorts_evicting", False)),
            "model_cohorts": info.get("cohorts", {}),
            "model_last_update": info.get("last_update"),
            "model_age_hours": model_age_hours,
            "model_stale": model_age_hours is not None
            and model_age_hours > self._staleness_hours,
            "model_drift_psi": info.get("drift_psi"),
            "model_drift_detected": bool(info.get("drift_detected", False)),
            "model_score_mean": score_dist.get("mean"),
            "model_score_samples": score_dist.get("count"),
            "model_score_p50": score_dist.get("p50"),
            "model_score_p95": score_dist.get("p95"),
            "model_score_latency_p50_ms": latency_dist.get("p50_ms"),
            "model_score_latency_p95_ms": latency_dist.get("p95_ms"),
            "model_drift_alerts": self.stats.get("model_drift_alerts", 0),
            "feedback_false_positives": feedback_fp,
            "feedback_rate": (
                round(feedback_fp / total_feedback, 4) if total_feedback else 0.0
            ),
        }

    async def _publish_detection_snapshots(self, result: dict[str, Any]) -> None:
        try:
            await db.set(
                ANOMALY_STATS_SNAPSHOT_KEY,
                result,
                expire=ANOMALY_SNAPSHOT_TTL_SEC,
            )
            state = await self.analyze_current_state()
            await db.set(
                ANOMALY_STATE_SNAPSHOT_KEY,
                state,
                expire=ANOMALY_SNAPSHOT_TTL_SEC,
            )
        except Exception as e:
            get_module_logger(__name__).debug(f"anomaly snapshot publish failed: {e}")


anomaly_detector = EnhancedAnomalyDetector()


_WORKER_CONFIG_KEYS: dict[str, str] = {
    "IPS_ENFORCEMENT_ZONES": "security",
    "IPS_ENFORCEMENT_MODE": "security",
    "IPS_AUTO_TYPES": "security",
    "IPS_AUTO_CRITICAL": "security",
    "IPS_AUTO_EXPIRE_HOURS": "security",
    "IPS_REQUIRE_TIER_AGREEMENT": "security",
    "PORTSCAN_DETECTION_ENABLED": "monitoring",
    "PORTSCAN_ALLOW_SOURCES": "monitoring",
    "BRUTE_FORCE_DETECTION_ENABLED": "monitoring",
}


async def _apply_config_in_worker(values: dict) -> list[str]:
    from api.core.config import get_config

    cfg = get_config()
    applied: list[str] = []
    for key, value in values.items():
        section = _WORKER_CONFIG_KEYS.get(str(key))
        if section is None:
            get_module_logger(__name__).warning(f"apply_config: refused key {key!r}")
            continue
        setattr(getattr(cfg, section), key, value)
        applied.append(key)
    if any(k.startswith("PORTSCAN_") for k in applied):
        from .portscan_tail import portscan_producer

        await portscan_producer.reconfigure()
    if "BRUTE_FORCE_DETECTION_ENABLED" in applied:
        from .auth_failures import brute_force_producer

        await brute_force_producer.reconfigure()
    if applied:
        get_module_logger(__name__).info(f"apply_config: {', '.join(applied)}")
    return applied


async def anomaly_control_subscriber() -> None:
    import asyncio
    import json as _json

    backoff = 1.0
    while True:
        client = EnhancedAnomalyDetector._control_client()
        if client is None:
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30.0)
            continue

        pubsub = None
        try:
            pubsub = client.pubsub()
            await pubsub.subscribe(ANOMALY_CONTROL_CHANNEL)
            backoff = 1.0
            get_module_logger(__name__).info(
                "anomaly control subscriber listening on %s", ANOMALY_CONTROL_CHANNEL
            )
            from api.core.pubsub_utils import iter_pubsub_messages

            async for message in iter_pubsub_messages(pubsub):
                try:
                    raw = message.get("data")
                    if isinstance(raw, bytes):
                        raw = raw.decode("utf-8")
                    payload = _json.loads(raw)
                    action = payload.get("action")
                    if action == "apply_detection_settings":
                        from .settings import DetectionSettings

                        await anomaly_detector.apply_detection_settings(
                            DetectionSettings.model_validate(payload.get("settings"))
                        )
                        continue
                    if action == "apply_config":
                        await _apply_config_in_worker(payload.get("values") or {})
                        continue
                    if action == "retrain":
                        retrained = await anomaly_detector.retrain_model()
                        if retrained:
                            await anomaly_detector.persist_model()
                        continue
                    alert_id = payload.get("id")
                    if not alert_id:
                        continue
                    if action == "resolve":
                        await anomaly_detector.resolve_alert(alert_id)
                        await anomaly_detector.get_detection_stats()
                    elif action == "feedback":
                        await anomaly_detector.record_anomaly_feedback(
                            alert_id,
                            false_positive=bool(payload.get("false_positive")),
                        )
                except Exception:
                    get_module_logger(__name__).warning(
                        "anomaly control apply failed", exc_info=True
                    )
        except asyncio.CancelledError:
            get_module_logger(__name__).debug("anomaly control subscriber cancelled")
            raise
        except Exception:
            get_module_logger(__name__).warning(
                "anomaly control subscriber error; reconnecting", exc_info=True
            )
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30.0)
        finally:
            if pubsub is not None:
                try:
                    await pubsub.aclose()
                except Exception:
                    try:
                        await pubsub.close()
                    except Exception:
                        get_module_logger(__name__).debug(
                            "anomaly control pubsub close failed", exc_info=True
                        )
