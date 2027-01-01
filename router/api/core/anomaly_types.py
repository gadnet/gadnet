from __future__ import annotations

from enum import Enum


class AnomalyType(Enum):

    TRAFFIC_SPIKE = "traffic_spike"
    UNUSUAL_PATTERN = "unusual_pattern"
    BEHAVIORAL_CHANGE = "behavioral_change"
    DEVICE_ANOMALY = "device_anomaly"
    NETWORK_ANOMALY = "network_anomaly"
    SECURITY_THREAT = "security_threat"
    PERFORMANCE_DEGRADATION = "performance_degradation"
    TLS_FINGERPRINT_BLOCKED = "tls_fingerprint_blocked"
