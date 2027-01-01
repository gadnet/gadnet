#!/usr/bin/env python3

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger

try:
    import numpy as np

    NUMPY_AVAILABLE = True
except ImportError:
    NUMPY_AVAILABLE = False
    get_module_logger(__name__).warning(
        "NumPy not available - feature engineering disabled"
    )


_EVENT_TYPE_MAP = {
    "login": 1.0,
    "logout": 2.0,
    "failed_login": 3.0,
    "port_scan": 4.0,
    "connection": 5.0,
    "device_traffic": 6.0,
    "volumetric_flood": 7.0,
    "unknown": 0.0,
}
_SEVERITY_MAP = {
    "low": 1.0,
    "medium": 2.0,
    "high": 3.0,
    "critical": 4.0,
}
_ZONE_MAP = {
    "management": 1.0,
    "trusted": 2.0,
    "guest": 3.0,
    "iot": 4.0,
    "isolation": 5.0,
    "unknown": 0.0,
}


class FeatureExtractor:

    def __init__(self):
        if not NUMPY_AVAILABLE:
            raise RuntimeError("NumPy required for feature engineering")

        self.feature_cache = {}
        self.cache_hits = 0
        self.cache_misses = 0

    def extract_temporal_features(self, timestamp: datetime) -> dict[str, float]:
        return {
            "hour": float(timestamp.hour),
            "day_of_week": float(timestamp.weekday()),
            "is_weekend": float(timestamp.weekday() >= 5),
            "is_night": float(timestamp.hour < 6 or timestamp.hour > 22),
            "is_business_hours": float(9 <= timestamp.hour < 17),
        }

    def extract_network_features(self, event: dict[str, Any]) -> dict[str, float]:
        source_ip = event.get("source_ip", "unknown")
        dest_ip = event.get("dest_ip", "unknown")

        source_hash = (
            int(
                hashlib.md5(source_ip.encode(), usedforsecurity=False).hexdigest()[:8],
                16,
            )
            % 1000
        )
        dest_hash = (
            int(
                hashlib.md5(dest_ip.encode(), usedforsecurity=False).hexdigest()[:8], 16
            )
            % 1000
        )

        return {
            "source_ip_hash": float(source_hash),
            "dest_ip_hash": float(dest_hash),
            "bandwidth": float(event.get("bandwidth", 0)),
            "connections": float(event.get("connections", 0)),
            "packet_loss": float(event.get("packet_loss", 0)),
            "latency": float(event.get("latency", 0)),
        }

    def extract_event_features(self, event: dict[str, Any]) -> dict[str, float]:
        return {
            "event_type": _EVENT_TYPE_MAP.get(event.get("event_type", "unknown"), 0.0),
            "severity": _SEVERITY_MAP.get(event.get("severity", "low"), 1.0),
            "zone": _ZONE_MAP.get(event.get("zone", "unknown"), 0.0),
            "value": float(event.get("value", 0)),
            "duration": float(event.get("duration", 0)),
        }

    def extract_all_features(self, event: dict[str, Any]) -> np.ndarray:
        timestamp = event.get("timestamp", datetime.now(UTC))
        if isinstance(timestamp, str):
            timestamp = datetime.fromisoformat(timestamp)

        temporal = self.extract_temporal_features(timestamp)
        network = self.extract_network_features(event)
        event_features = self.extract_event_features(event)

        all_features = {**temporal, **network, **event_features}

        names = self.get_feature_names()
        feature_vector = np.array(
            [all_features[name] for name in names], dtype=np.float32
        )

        return feature_vector

    def extract_batch_features(self, events: list[dict[str, Any]]) -> np.ndarray:
        feature_names = self.get_feature_names()
        n_features = len(feature_names)

        n_events = len(events)
        if n_events == 0:
            return np.empty((0, n_features), dtype=np.float32)

        out = np.empty((n_events, n_features), dtype=np.float32)
        for i, event in enumerate(events):
            row = self.extract_all_features(event)
            if row.shape[0] == n_features:
                out[i] = row
            else:
                out[i, : row.shape[0]] = row[:n_features]
                if row.shape[0] < n_features:
                    out[i, row.shape[0] :] = 0.0
        return out

    def get_feature_names(self) -> list[str]:
        return [
            "hour",
            "day_of_week",
            "is_weekend",
            "is_night",
            "is_business_hours",
            "source_ip_hash",
            "dest_ip_hash",
            "bandwidth",
            "connections",
            "packet_loss",
            "latency",
            "event_type",
            "severity",
            "zone",
            "value",
            "duration",
        ]

    def get_stats(self) -> dict[str, Any]:
        return {
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "cache_hit_rate": (
                self.cache_hits / (self.cache_hits + self.cache_misses)
                if (self.cache_hits + self.cache_misses) > 0
                else 0
            ),
            "feature_count": len(self.get_feature_names()),
        }


class FeatureNormalizer:

    def __init__(self):
        self.feature_mins = {}
        self.feature_maxs = {}
        self.fitted = False

    def fit(self, X: np.ndarray):
        self.feature_mins = X.min(axis=0)
        self.feature_maxs = X.max(axis=0)
        self.fitted = True

        get_module_logger(__name__).info(f"Normalizer fitted on {X.shape[0]} samples")

    def transform(self, X: np.ndarray) -> np.ndarray:
        if not self.fitted:
            get_module_logger(__name__).warning(
                "Normalizer not fitted, returning original data"
            )
            return X

        ranges = self.feature_maxs - self.feature_mins
        ranges[ranges == 0] = 1.0

        X_normalized = (X - self.feature_mins) / ranges

        return X_normalized

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        self.fit(X)
        return self.transform(X)


class FeatureExtractorStub:

    def __init__(self):
        get_module_logger(__name__).warning(
            "FeatureExtractor not available (NumPy missing)"
        )

    def extract_all_features(self, event: dict[str, Any]) -> list[float]:
        return []

    def extract_batch_features(self, events: list[dict[str, Any]]) -> list[list[float]]:
        return []

    def get_feature_names(self) -> list[str]:
        return []

    def get_stats(self) -> dict[str, Any]:
        return {"error": "NumPy not available"}


class FeatureNormalizerStub:

    def __init__(self):
        self.fitted = False

    def fit(self, X):
        return None

    def transform(self, X):
        return X

    def fit_transform(self, X):
        return X


if NUMPY_AVAILABLE:
    __all__ = ["NUMPY_AVAILABLE", "FeatureExtractor", "FeatureNormalizer"]
else:
    FeatureExtractor = FeatureExtractorStub  # type: ignore[misc]
    FeatureNormalizer = FeatureNormalizerStub  # type: ignore[misc]
    __all__ = ["NUMPY_AVAILABLE", "FeatureExtractor", "FeatureNormalizer"]
