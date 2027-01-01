#!/usr/bin/env python3

import math
from collections import OrderedDict, defaultdict, deque
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from ..infrastructure.logging.logger_factory import get_module_logger
from .admin_access import ADMIN_ACCESS_MIN_ATTEMPTS, ADMIN_ACCESS_WINDOW_SECONDS
from .volumetric import device_destination_features

TIER1_BANDWIDTH_MBPS_THRESHOLD = 1000
TIER1_CONNECTIONS_THRESHOLD = 500
TIER1_FAILED_LOGINS_THRESHOLD = 10
TIER1_PACKET_LOSS_THRESHOLD = 0.1
TIER1_CPU_USAGE_THRESHOLD = 0.98
TIER1_MEMORY_USAGE_THRESHOLD = 0.98

TIER1_FRACTION_METRICS = frozenset({"cpu_usage", "memory_usage", "packet_loss_rate"})
TIER1_CRITICAL_MULTIPLIER = 10
TIER1_ROLLING_WINDOW_SIZE = 100
TIER1_RATE_COUNTER_SIZE = 60
TIER1_RATE_COUNTER_MAX_SIZE = 10_000
TIER1_UNIQUE_PORTS_THRESHOLD = 20
TIER1_BRUTE_FORCE_WINDOW_SECONDS = 60
TIER1_ZSCORE_THRESHOLD = 3.0
TIER1_ZSCORE_MIN_SAMPLES = 10

TIER1_CORRELATION_BANDWIDTH_FLOOR = 0.8
TIER1_CORRELATION_CONNECTIONS_CEILING = 5
TIER1_EXFIL_UPLOAD_FLOOR_MIBPS = 4.0

TIER1_NEW_DEST_HIGH_SESSION_MINUTES = 120
TIER1_ADVISORY_SEVERITIES = frozenset({"medium", "high"})


def format_metric_value(metric: str, value: float) -> str:
    if metric.endswith("_mibps") or metric == "upload_rate":
        value *= 8 * 1024 * 1024 / 1_000_000
        return f"{value:.2f} Mb/s"
    if metric == "bytes_per_second":
        return f"{value * 8 / 1_000_000:.4f} Mb/s"
    if metric == "bandwidth_mbps":
        return f"{value:.2f} Mb/s"
    if metric in {"cpu_usage", "memory_usage", "bandwidth_utilization"}:
        return f"{value:.1%}"
    if metric.endswith("connections_per_second"):
        return f"{value:.2f}/s"
    return f"{value:g}"


def metric_label(metric: str) -> str:
    scope, _, measure = metric.partition("_")
    labels = {
        "upload_rate": "Upload",
        "connections": "Active connections",
        "connections_per_second": "New connections",
        "destinations": "Destinations",
        "download_rate_mibps": "Download",
        "upload_rate_mibps": "Upload",
        "router_rx_mibps": "Router receive rate",
        "cpu_usage": "CPU usage",
        "memory_usage": "Memory usage",
    }
    if scope in {"local", "internet"} and measure in labels:
        return f"{scope.capitalize()} {labels[measure].lower()}"
    return labels.get(metric, metric)


@dataclass(slots=True)
class Tier1Evidence:

    rule: str
    summary: str
    metric: str | None = None
    observed: float | None = None
    threshold: float | None = None
    comparison: str = ">="
    window_seconds: int | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rule": self.rule,
            "summary": self.summary,
            "comparison": self.comparison,
        }
        if self.metric is not None:
            out["metric"] = self.metric
        if self.observed is not None:
            out["observed"] = self.observed
        if self.threshold is not None:
            out["threshold"] = self.threshold
        if self.window_seconds is not None:
            out["window_seconds"] = self.window_seconds
        if self.detail:
            out["detail"] = dict(self.detail)
        return out


class FastPreFilter:

    def __init__(
        self,
        zone_thresholds: dict[str, dict[str, float]] | None = None,
        time_thresholds: dict[str, dict[str, float]] | None = None,
        device_type_thresholds: dict[str, dict[str, float]] | None = None,
        *,
        unique_ports_threshold: int = TIER1_UNIQUE_PORTS_THRESHOLD,
        brute_force_window_seconds: int = TIER1_BRUTE_FORCE_WINDOW_SECONDS,
        zscore_threshold: float = TIER1_ZSCORE_THRESHOLD,
        zscore_min_samples: int = TIER1_ZSCORE_MIN_SAMPLES,
        critical_multiplier: int = TIER1_CRITICAL_MULTIPLIER,
        base_thresholds: dict[str, float] | None = None,
        exfil_upload_floor_mibps: float = TIER1_EXFIL_UPLOAD_FLOOR_MIBPS,
        new_dest_high_session_minutes: float = TIER1_NEW_DEST_HIGH_SESSION_MINUTES,
        timezone_name: str = "UTC",
        max_tracked_keys: int = 4096,
        state_ttl_seconds: int = 86400,
    ):
        self.rolling_windows = defaultdict(
            lambda: deque(maxlen=TIER1_ROLLING_WINDOW_SIZE)
        )
        self.timezone = ZoneInfo(timezone_name)
        self.max_tracked_keys = max(1, max_tracked_keys)
        self.state_ttl_seconds = state_ttl_seconds
        self._window_seen: OrderedDict = OrderedDict()
        self._rate_seen: OrderedDict = OrderedDict()

        self.thresholds = {
            "bandwidth_mbps": TIER1_BANDWIDTH_MBPS_THRESHOLD,
            "connections": TIER1_CONNECTIONS_THRESHOLD,
            "failed_logins": TIER1_FAILED_LOGINS_THRESHOLD,
            "packet_loss_rate": TIER1_PACKET_LOSS_THRESHOLD,
            "cpu_usage": TIER1_CPU_USAGE_THRESHOLD,
            "memory_usage": TIER1_MEMORY_USAGE_THRESHOLD,
        }
        self.zone_thresholds = zone_thresholds or {}
        self.device_type_thresholds = device_type_thresholds or {}
        self.time_thresholds = time_thresholds or {}

        self.unique_ports_threshold = unique_ports_threshold
        self.brute_force_window_seconds = brute_force_window_seconds
        self.zscore_threshold = zscore_threshold
        self.zscore_min_samples = zscore_min_samples
        self.critical_multiplier = critical_multiplier
        self.exfil_upload_floor_mibps = exfil_upload_floor_mibps
        self.new_dest_high_session_minutes = new_dest_high_session_minutes

        if base_thresholds:
            self.thresholds.update(base_thresholds)

        highest_threshold = max(self._failed_login_thresholds(), default=0)
        self.rate_counter_size = min(
            max(TIER1_RATE_COUNTER_SIZE, highest_threshold),
            TIER1_RATE_COUNTER_MAX_SIZE,
        )

        self._warn_unreachable_thresholds()

        self.rate_counters = defaultdict(lambda: deque(maxlen=self.rate_counter_size))

        self.stats = {
            "total_events": 0,
            "normal_events": 0,
            "suspicious_events": 0,
            "critical_events": 0,
            "advisory_events": 0,
        }

    def quick_filter(self, event: dict[str, Any]) -> str:
        return self.classify(event)[0]

    def classify(self, event: dict[str, Any]) -> tuple[str, "Tier1Evidence | None"]:
        self.stats["total_events"] += 1
        if event.get("metric_name"):
            try:
                numeric = float(event.get("value", 0))
                if not math.isfinite(numeric):
                    raise ValueError("Non-finite measurement")
            except (TypeError, ValueError, OverflowError):
                self.stats["invalid_events"] = self.stats.get("invalid_events", 0) + 1
                return "invalid", None
            event = {**event, "value": numeric}

        evidence = self._check_advisory_patterns(event)
        if evidence is not None:
            self.stats["advisory_events"] += 1
            return "advisory", evidence

        evidence = self._check_critical_thresholds(event)
        if evidence is not None:
            self.stats["critical_events"] += 1
            return "critical", evidence

        evidence = self._check_correlated_anomalies(event)
        if evidence is not None:
            evidence.detail["severity"] = "medium"
            self.stats["advisory_events"] += 1
            return "advisory", evidence

        evidence = self._check_statistical_anomalies(event)
        if evidence is not None:
            self.stats["suspicious_events"] += 1
            return "suspicious", evidence

        self.stats["normal_events"] += 1
        return "normal", None

    def _critical_level(
        self, metric_name: str, base_threshold: float
    ) -> tuple[float, int]:
        if metric_name in TIER1_FRACTION_METRICS:
            return float(base_threshold), 1
        return (
            float(base_threshold) * self.critical_multiplier,
            self.critical_multiplier,
        )

    def _failed_login_thresholds(self) -> list[int]:
        values: list[int] = []
        layers = [
            self.thresholds,
            *self.zone_thresholds.values(),
            *self.device_type_thresholds.values(),
            *self.time_thresholds.values(),
        ]
        for layer in layers:
            if not isinstance(layer, dict) or "failed_logins" not in layer:
                continue
            try:
                values.append(int(layer["failed_logins"]))
            except (TypeError, ValueError):
                continue
        return values

    def _warn_unreachable_thresholds(self) -> None:
        for metric_name, base in self.thresholds.items():
            critical, _ = self._critical_level(metric_name, base)
            if metric_name in TIER1_FRACTION_METRICS and critical > 1.0:
                get_module_logger(__name__).warning(
                    "Tier 1 threshold '%s' is unreachable: critical level %s "
                    "is above the 0..1 fraction domain of this metric",
                    metric_name,
                    critical,
                )
        for threshold in self._failed_login_thresholds():
            if threshold > self.rate_counter_size:
                get_module_logger(__name__).warning(
                    "Tier 1 failed_logins threshold %s is unreachable: at most "
                    "%s failed logins are kept per source",
                    threshold,
                    self.rate_counter_size,
                )

    def _check_correlated_anomalies(self, event: dict) -> "Tier1Evidence | None":
        per_device = event.get("upload_rate") is not None
        bandwidth = (
            event.get("upload_rate")
            if per_device
            else event.get("bandwidth_utilization")
        )
        connections = (
            event.get("active_connections")
            if per_device
            else event.get("connection_count")
        )
        if connections is None and not per_device:
            connections = event.get("connections")

        if bandwidth is None or connections is None:
            return None

        bw_floor: float = (
            self.exfil_upload_floor_mibps
            if per_device
            else TIER1_CORRELATION_BANDWIDTH_FLOOR
        )
        floor_key = (
            "exfil_upload_floor_mibps" if per_device else "correlation_bandwidth_floor"
        )
        conn_ceiling: float = TIER1_CORRELATION_CONNECTIONS_CEILING
        zone = event.get("zone")
        device_type = event.get("device_type")
        for override in (
            self.zone_thresholds.get(zone) if zone else None,
            self.device_type_thresholds.get(device_type) if device_type else None,
        ):
            if override:
                bw_floor = float(override.get(floor_key, bw_floor))
                conn_ceiling = float(
                    override.get("correlation_connections_ceiling", conn_ceiling)
                )

        if bandwidth > bw_floor and connections < conn_ceiling:
            metric = "upload_rate" if per_device else "bandwidth_utilization"
            rate = format_metric_value(metric, bandwidth)
            floor = format_metric_value(metric, bw_floor)
            get_module_logger(__name__).warning(
                "ADVISORY: %s with %s active connections (limits %s, %s connections)",
                rate,
                connections,
                floor,
                conn_ceiling,
            )
            return Tier1Evidence(
                rule="exfiltration_shape",
                summary=(
                    f"{'Upload' if per_device else 'Link use'} {rate} "
                    f"(threshold {floor}) with {connections} active connections"
                ),
                metric=metric,
                observed=float(bandwidth),
                threshold=float(bw_floor),
                comparison=">",
                detail={
                    "connections": connections,
                    "connections_ceiling": conn_ceiling,
                    "zone": event.get("zone"),
                    "device_type": event.get("device_type"),
                },
            )
        return None

    def _thresholds_for(self, event: dict) -> dict[str, float]:
        zone = event.get("zone")
        zone_override = self.zone_thresholds.get(zone) if zone else None
        device_type = event.get("device_type")
        dt_override = (
            self.device_type_thresholds.get(device_type) if device_type else None
        )
        time_override = self._time_override_for_now(event)
        if not zone_override and not dt_override and not time_override:
            return self.thresholds
        merged = dict(self.thresholds)
        if zone_override:
            merged.update(zone_override)
        if dt_override:
            merged.update(dt_override)
        if time_override:
            merged.update(time_override)
        return merged

    def _time_override_for_now(
        self, event: dict | None = None
    ) -> dict[str, float] | None:
        if not self.time_thresholds:
            return None
        timestamp = (event or {}).get("timestamp") or datetime.now(UTC)
        if isinstance(timestamp, str):
            timestamp = datetime.fromisoformat(timestamp)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        now_hour = timestamp.astimezone(self.timezone).hour
        for bucket, override in self.time_thresholds.items():
            try:
                start_s, end_s = bucket.split("-", 1)
                start = int(start_s)
                end = int(end_s)
            except (ValueError, AttributeError):
                continue
            if not (0 <= start <= 23 and 0 <= end <= 23):
                continue
            in_bucket = (
                start <= now_hour < end
                if start < end
                else now_hour >= start or now_hour < end
            )
            if in_bucket:
                return override
        return None

    def _check_critical_thresholds(self, event: dict) -> "Tier1Evidence | None":
        metric_name = event.get("metric_name")
        value = event.get("value", 0)

        thresholds = self._thresholds_for(event)

        if metric_name in thresholds:
            base_threshold = thresholds[metric_name]
            critical_threshold, multiplier = self._critical_level(
                str(metric_name), base_threshold
            )
            if value >= critical_threshold:
                get_module_logger(__name__).warning(
                    f"CRITICAL: {metric_name}={value} at or above critical "
                    f"threshold ({critical_threshold})"
                )
                summary = (
                    f"{metric_name} is {value}, at or above the critical "
                    f"threshold {critical_threshold}"
                )
                if multiplier != 1:
                    summary += f" ({multiplier}x the limit of {base_threshold})"
                return Tier1Evidence(
                    rule="threshold_breach",
                    summary=summary,
                    metric=str(metric_name),
                    observed=float(value),
                    threshold=float(critical_threshold),
                    comparison=">=",
                    detail={
                        "base_threshold": base_threshold,
                        "multiplier": multiplier,
                        "zone": event.get("zone"),
                        "device_type": event.get("device_type"),
                    },
                )

        if event.get("event_type") == "failed_login":
            source = event.get("source_ip", "unknown")
            self._touch_state(self.rate_counters, self._rate_seen, source)
            now = datetime.now(UTC)
            self.rate_counters[source].append(now)
            cutoff = now - timedelta(seconds=self.brute_force_window_seconds)
            recent_count = sum(t > cutoff for t in self.rate_counters[source])

            failed_login_threshold = int(
                thresholds.get("failed_logins", TIER1_FAILED_LOGINS_THRESHOLD)
            )
            if recent_count >= failed_login_threshold:
                get_module_logger(__name__).warning(
                    f"CRITICAL: Brute force attack from {source} "
                    f"({recent_count} failed logins in "
                    f"{self.brute_force_window_seconds}s)"
                )
                return Tier1Evidence(
                    rule="brute_force",
                    summary=(
                        f"{recent_count} failed logins from {source} within "
                        f"{self.brute_force_window_seconds}s "
                        f"(threshold {failed_login_threshold})"
                    ),
                    metric="failed_logins",
                    observed=float(recent_count),
                    threshold=float(failed_login_threshold),
                    comparison=">=",
                    window_seconds=self.brute_force_window_seconds,
                    detail={"source": source},
                )

        if event.get("event_type") == "port_scan_attempt":
            source = event.get("source_ip", "unknown")
            unique_ports = event.get("unique_ports", 0)

            if unique_ports >= self.unique_ports_threshold:
                get_module_logger(__name__).warning(
                    f"CRITICAL: Port scanning from {source} "
                    f"({unique_ports} ports scanned)"
                )
                return Tier1Evidence(
                    rule="port_scan",
                    summary=(
                        f"{unique_ports} distinct destination ports probed by "
                        f"{source} (threshold {self.unique_ports_threshold})"
                    ),
                    metric="unique_ports",
                    observed=float(unique_ports),
                    threshold=float(self.unique_ports_threshold),
                    comparison=">=",
                    detail={"source": source},
                )

        if event.get("event_type") == "volumetric_flood":
            source = event.get("source_ip", "unknown")
            connections = event.get("connections")
            bytes_per_second = event.get("bytes_per_second")
            get_module_logger(__name__).warning(
                "CRITICAL: volumetric flood from %s "
                "(connections=%s, bytes_per_s=%s)",
                source,
                connections,
                bytes_per_second,
            )
            return Tier1Evidence(
                rule="volumetric_flood",
                summary=(
                    f"volumetric flood from {source}: {connections} connections, "
                    f"{bytes_per_second} bytes/s "
                    f"(tripped by {event.get('reason') or 'rate ceiling'})"
                ),
                metric=str(event.get("metric_name") or "volumetric"),
                observed=(
                    float(event["value"])
                    if isinstance(event.get("value"), (int, float))
                    else None
                ),
                comparison=">",
                detail={
                    "source": source,
                    "connections": connections,
                    "bytes_per_second": bytes_per_second,
                    "connections_per_second": event.get("connections_per_second"),
                    "reason": event.get("reason"),
                },
            )

        return None

    def _check_advisory_patterns(self, event: dict) -> "Tier1Evidence | None":
        event_type = event.get("event_type")
        if event_type == "admin_access_dropped":
            attempts = event.get("dropped_attempts", 0)
            if isinstance(attempts, int) and attempts >= ADMIN_ACCESS_MIN_ATTEMPTS:
                return Tier1Evidence(
                    rule="admin_access_dropped",
                    summary=f"The firewall dropped {attempts} separate TCP attempts at the admin listener",
                    metric="dropped_attempts",
                    observed=float(attempts),
                    threshold=float(ADMIN_ACCESS_MIN_ATTEMPTS),
                    comparison=">=",
                    window_seconds=ADMIN_ACCESS_WINDOW_SECONDS,
                    detail={"severity": "medium"},
                )
        if event_type != "new_destination_long_session":
            return None
        try:
            minutes = float(event.get("session_minutes") or 0.0)
        except (TypeError, ValueError):
            minutes = 0.0
        high = minutes >= float(self.new_dest_high_session_minutes)
        source = event.get("source_ip", "unknown")
        rate = event.get("bytes_per_second")
        rate_text = (
            f" at {format_metric_value('bytes_per_second', rate)}"
            if isinstance(rate, (int, float))
            else ""
        )
        country = event.get("destination_country_code")
        country_name = event.get("destination_country_name")
        location = ""
        if country:
            location = (
                f" in {country_name} [{country}]" if country_name else f" in {country}"
            )
        if country and event.get("destination_country_unfamiliar") is True:
            days = event.get("country_baseline_days")
            location += (
                f" (country absent from this device's last {days:g} days of history)"
                if isinstance(days, (int, float))
                else " (country unfamiliar for this device)"
            )
        return Tier1Evidence(
            rule="new_destination_long_session",
            summary=(
                f"TCP connection from {source} to an unfamiliar network{location}, "
                f"open {minutes:g} min{rate_text} (port {event.get('dest_port')})"
            ),
            metric="session_minutes",
            observed=minutes,
            threshold=float(self.new_dest_high_session_minutes),
            comparison=">=",
            detail={
                "severity": "high" if high else "medium",
                "source": source,
                "dest_port": event.get("dest_port"),
                "dest_tag": event.get("dest_tag"),
                "session_bytes": event.get("session_bytes"),
                "bytes_per_second": event.get("bytes_per_second"),
                "novel_sessions": event.get("novel_sessions"),
                "new_destinations": event.get("new_destinations"),
            },
        )

    def _check_statistical_anomalies(self, event: dict) -> "Tier1Evidence | None":
        device_key = None
        if event.get("event_type") == "device_traffic":
            device_key = event.get("source_mac") or event.get("source_ip")
        if device_key and "traffic_by_destination" in event:
            try:
                measurements = device_destination_features(event)
            except (ValueError, TypeError, KeyError, OverflowError):
                return None
            findings = [
                evidence
                for name, value in measurements.items()
                if (evidence := self._check_measurement(name, value, str(device_key)))
                is not None
            ]
            strongest = max(findings, key=lambda e: e.detail["z_score"], default=None)
            if strongest is not None:
                outliers = {e.metric for e in findings}
                upload_floor = self._thresholds_for(event).get(
                    "exfil_upload_floor_mibps", self.exfil_upload_floor_mibps
                )
                patterns = []
                if {"local_connections_per_second", "local_destinations"} <= outliers:
                    patterns.append("local_fanout")
                upload = measurements["internet_upload_rate_mibps"]
                if (
                    "internet_upload_rate_mibps" in outliers
                    and upload > upload_floor
                    and upload > measurements["internet_download_rate_mibps"]
                ):
                    patterns.append("internet_upload")
                strongest.detail["traffic_patterns"] = patterns
                strongest.detail["outlying_metrics"] = sorted(
                    name for name in outliers if name is not None
                )
            return strongest

        metric_name = event.get("metric_name")
        try:
            value = float(event.get("value", 0))
        except (TypeError, ValueError, OverflowError):
            return None

        if not metric_name or not math.isfinite(value):
            return None

        return self._check_measurement(metric_name, value, device_key)

    def _check_measurement(
        self, metric_name: str, value: float, device_key: str | None
    ) -> "Tier1Evidence | None":
        window_key = f"{metric_name}@{device_key}" if device_key else metric_name

        self._touch_state(self.rolling_windows, self._window_seen, window_key)
        window = self.rolling_windows[window_key]
        values = list(window)
        window.append(value)

        if len(values) < max(2, self.zscore_min_samples):
            return None

        try:
            n = len(values)
            mean = sum(values) / n
            variance = sum((v - mean) ** 2 for v in values) / (n - 1)
            stdev = math.sqrt(variance)

            delta = value - mean
            measure = metric_name.removeprefix("local_").removeprefix("internet_")
            volume_metric = measure in {
                "connections",
                "connections_per_second",
                "destinations",
                "download_rate_mibps",
                "upload_rate_mibps",
                "bandwidth_utilization",
                "bandwidth_mbps",
                "router_rx_mibps",
            }
            if volume_metric and delta <= 0:
                return None
            floor = {
                "connections": 5.0,
                "connections_per_second": 0.3,
                "destinations": 3.0,
                "download_rate_mibps": 0.1,
                "upload_rate_mibps": 0.1,
                "router_rx_mibps": 0.1,
                "cpu_usage": 0.02,
                "memory_usage": 0.02,
            }.get(measure, 0.0)
            if abs(delta) < floor or (volume_metric and abs(delta) < abs(mean) * 0.2):
                return None
            scale = stdev if stdev > 1e-9 else max(abs(mean) * 0.1, floor, 0.01)
            z_score = abs(delta) / scale

            if z_score > self.zscore_threshold:
                get_module_logger(__name__).debug(
                    "SUSPICIOUS: %s %s vs usual %s (deviation %.1f)",
                    metric_label(metric_name),
                    format_metric_value(metric_name, value),
                    format_metric_value(metric_name, mean),
                    z_score,
                )
                return Tier1Evidence(
                    rule="zscore_outlier",
                    summary=(
                        f"{metric_label(metric_name)} "
                        f"{format_metric_value(metric_name, value)} vs usual "
                        f"{format_metric_value(metric_name, mean)} "
                        f"(deviation {z_score:.1f}, {n} samples)"
                    ),
                    metric=str(metric_name),
                    observed=float(value),
                    threshold=float(self.zscore_threshold),
                    comparison=">",
                    detail={
                        "z_score": round(z_score, 3),
                        "statistic": "z_score" if stdev > 1e-9 else "scaled_deviation",
                        "baseline_mean": round(mean, 4),
                        "baseline_stdev": round(stdev, 4),
                        "scale_used": round(scale, 4),
                        "baseline_includes_sample": False,
                        "sample_count": n,
                    },
                )

        except (ValueError, ZeroDivisionError) as e:
            get_module_logger(__name__).debug(
                f"Statistics error for {metric_name}: {e}"
            )
            return None

        return None

    def _touch_state(self, mapping, seen, key):
        now = datetime.now(UTC).timestamp()
        cutoff = now - self.state_ttl_seconds
        while seen and next(iter(seen.values())) < cutoff:
            stale, _ = seen.popitem(last=False)
            mapping.pop(stale, None)
        if key not in seen and len(seen) >= self.max_tracked_keys:
            stale, _ = seen.popitem(last=False)
            mapping.pop(stale, None)
        seen[key] = now
        seen.move_to_end(key)

    def get_stats(self) -> dict[str, Any]:
        total = self.stats["total_events"]

        return {
            "total_events": total,
            "normal_events": self.stats["normal_events"],
            "suspicious_events": self.stats["suspicious_events"],
            "critical_events": self.stats["critical_events"],
            "normal_rate": self.stats["normal_events"] / total if total > 0 else 0,
            "suspicious_rate": (
                self.stats["suspicious_events"] / total if total > 0 else 0
            ),
            "critical_rate": self.stats["critical_events"] / total if total > 0 else 0,
            "advisory_events": self.stats.get("advisory_events", 0),
            "invalid_events": self.stats.get("invalid_events", 0),
            "metrics_tracked": len(self.rolling_windows),
            "sources_tracked": len(self.rate_counters),
            "memory_estimate_mb": self._estimate_memory_usage(),
        }

    def _estimate_memory_usage(self) -> float:
        rolling_memory = len(self.rolling_windows) * 100 * 8
        rate_memory = (
            len(self.rate_counters) * self.rate_counter_size * 24
        )

        total_bytes = rolling_memory + rate_memory
        total_mb = total_bytes / (1024 * 1024)

        return round(total_mb, 2)

    def reset_stats(self):
        self.stats = {
            "total_events": 0,
            "normal_events": 0,
            "suspicious_events": 0,
            "critical_events": 0,
            "advisory_events": 0,
        }

    def clear(self):
        self.rolling_windows.clear()
        self.rate_counters.clear()
        self._window_seen.clear()
        self._rate_seen.clear()
        self.reset_stats()
