#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import copy
import os
import stat
import time
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ..core.config import _resolve_data_dir
from ..infrastructure.logging.logger_factory import get_module_logger
from .feature_engineering import FeatureExtractor

try:
    import joblib
    import numpy as np
    from sklearn.base import clone
    from sklearn.ensemble import IsolationForest

    ML_AVAILABLE = True
except ImportError as e:
    ML_AVAILABLE = False
    get_module_logger(__name__).warning(f"ML libraries not available: {e}")
    get_module_logger(__name__).warning(
        "Tier 2 disabled. Install scikit-learn to enable ML anomaly scoring."
    )

_PSI_BINS = 10
_PRE_SERVE_GATE_MULTIPLE = 2.0
_MAX_CONSECUTIVE_DRIFT_REFUSALS = 6


@dataclass(slots=True)
class MLAnomalyResult:

    is_anomaly: bool
    confidence: float
    anomaly_score: float
    features_used: int
    model_version: str
    timestamp: datetime | None = None
    feature_drivers: list[str] | None = None
    feature_evidence: list[dict[str, Any]] | None = None
    score_threshold: float | None = None
    assessment_status: str = "scored"
    cohort: str | None = None

    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now(UTC)


class IncrementalMLDetector:

    MODEL_VERSION = "v3.0"

    def __init__(
        self,
        *,
        contamination: float = 0.02,
        score_threshold: float = 0.0,
        min_training_samples: int = 200,
        normal_buffer_size: int = 2000,
        drift_psi_threshold: float = 0.2,
        score_history_size: int = 500,
        pre_serve_drift_multiple: float = _PRE_SERVE_GATE_MULTIPLE,
        psi_bins: int = _PSI_BINS,
        max_consecutive_drift_refusals: int = _MAX_CONSECUTIVE_DRIFT_REFUSALS,
        baseline_blend: float = 0.5,
        extractor: FeatureExtractor | None = None,
    ):
        if not ML_AVAILABLE:
            raise RuntimeError(
                "ML libraries not available. Install scikit-learn to enable Tier 2."
            )

        self.contamination = contamination
        self.score_threshold = score_threshold
        self.min_training_samples = min_training_samples
        self.drift_psi_threshold = drift_psi_threshold
        self.pre_serve_drift_multiple = pre_serve_drift_multiple
        self.psi_bins = psi_bins
        self.max_consecutive_drift_refusals = max_consecutive_drift_refusals
        self.baseline_blend = min(1.0, max(0.0, float(baseline_blend)))
        self.consecutive_drift_refusals = 0

        self.extractor = extractor or FeatureExtractor()
        self.feature_names = self.extractor.get_feature_names()
        self.n_features = len(self.feature_names)

        self.normal_buffer: deque = deque(maxlen=normal_buffer_size)

        self.detector = self._init_detector()
        self.model_version = self.MODEL_VERSION
        self.last_update = datetime.now(UTC)
        self.samples_seen = 0
        self.predictions_made = 0
        self._trained_on_real = False

        self._baseline_features = None
        self._baseline_mean = None
        self._baseline_std = None
        self.recent_scores: deque = deque(maxlen=score_history_size)
        self.recent_score_latencies_ms: deque = deque(maxlen=score_history_size)
        self.last_drift_psi = 0.0
        self.drift_detected = False
        self.feedback_false_positives = 0
        self.feedback_true_positives = 0

        self._bootstrap()

        get_module_logger(__name__).info(
            f"IncrementalMLDetector initialized: n_features={self.n_features}, "
            f"contamination={contamination}, min_training_samples={min_training_samples}"
        )

    def _init_detector(self) -> IsolationForest:
        return IsolationForest(
            n_estimators=50,
            max_samples="auto",
            contamination=self.contamination,
            max_features=min(16, self.n_features),
            n_jobs=1,
            random_state=42,
            warm_start=False,
            verbose=0,
        )

    def _bootstrap(self) -> None:
        rng = np.random.default_rng(seed=42)
        dummy = rng.standard_normal((100, self.n_features)).astype(np.float32)
        self.detector.fit(dummy)

    def _normal_result(self, status: str = "warming_up") -> MLAnomalyResult:
        return MLAnomalyResult(
            is_anomaly=False,
            confidence=0.0,
            anomaly_score=0.0,
            features_used=self.n_features,
            model_version=self.model_version,
            assessment_status=status,
        )

    def learn_normal(self, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        try:
            feats = self.extractor.extract_batch_features(events)
            if not np.isfinite(feats).all():
                raise ValueError("Non-finite training features")
            for row in feats:
                self.normal_buffer.append(row)
            self.samples_seen += len(events)
        except Exception as e:
            get_module_logger(__name__).error(
                f"learn_normal feature extraction failed: {e}", exc_info=True
            )

    def _infer(self, events: list[dict[str, Any]]):
        feats = self.extractor.extract_batch_features(events)
        if not np.isfinite(feats).all():
            raise ValueError("Non-finite ML features")
        scores = self.detector.decision_function(feats)
        return feats, scores

    def _feature_drivers(self, row) -> list[str] | None:
        evidence = self._feature_evidence(row)
        if evidence is None:
            return None
        return [entry["feature"] for entry in evidence]

    def _feature_evidence(self, row) -> list[dict[str, Any]] | None:
        if self._baseline_mean is None or self._baseline_std is None:
            return None
        try:
            safe_std = np.where(self._baseline_std > 1e-6, self._baseline_std, 1.0)
            deviation = np.abs(row - self._baseline_mean) / safe_std
            context_set = {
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
            ranked = list(np.argsort(deviation)[::-1])
            behav_sig = [
                i
                for i in ranked
                if self.feature_names[i] not in context_set and deviation[i] >= 2.0
            ]
            if behav_sig:
                rest = [i for i in ranked if i not in behav_sig]
                top = (behav_sig + rest)[:3]
            else:
                top = ranked[:3]
            return [
                {
                    "feature": self.feature_names[i],
                    "observed": round(float(row[i]), 4),
                    "baseline_mean": round(float(self._baseline_mean[i]), 4),
                    "baseline_std": round(float(self._baseline_std[i]), 4),
                    "sigma": (
                        round(float(deviation[i]), 2)
                        if self._baseline_std[i] > 1e-6
                        else None
                    ),
                }
                for i in top
            ]
        except Exception:
            return None

    async def score(self, events: list[dict[str, Any]]) -> list[MLAnomalyResult]:
        if not events:
            return []

        if not self._trained_on_real or self.samples_seen < self.min_training_samples:
            return [self._normal_result() for _ in events]

        try:
            t0 = time.perf_counter()
            feats, scores = await asyncio.to_thread(self._infer, events)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            self.recent_score_latencies_ms.append(dt_ms)

            self.recent_scores.extend(float(s) for s in scores)

            results: list[MLAnomalyResult] = []
            for idx, (event, raw_score) in enumerate(zip(events, scores)):
                score = float(raw_score)
                is_anomaly = score < self.score_threshold
                evidence = self._feature_evidence(feats[idx]) if is_anomaly else None
                drivers = [entry["feature"] for entry in evidence] if evidence else None
                results.append(
                    MLAnomalyResult(
                        is_anomaly=is_anomaly,
                        confidence=0.0,
                        anomaly_score=score,
                        features_used=self.n_features,
                        model_version=self.model_version,
                        feature_drivers=drivers,
                        feature_evidence=evidence,
                        score_threshold=self.score_threshold,
                    )
                )
                if is_anomaly:
                    get_module_logger(__name__).info(
                        f"ML Anomaly detected: {event.get('event_type', 'unknown')} "
                        f"(score: {score:.3f}, drivers: {drivers})"
                    )

            self.predictions_made += len(results)
            return results

        except Exception as e:
            get_module_logger(__name__).error(f"ML scoring failed: {e}", exc_info=True)
            return [self._normal_result("error") for _ in events]

    def apply_settings(self, settings) -> None:
        needs_fit = self.contamination != settings.contamination
        self.score_threshold = settings.score_threshold
        self.min_training_samples = settings.min_training_samples
        self.normal_buffer = deque(
            self.normal_buffer, maxlen=settings.normal_buffer_size
        )
        self.contamination = settings.contamination
        self.detector.set_params(contamination=settings.contamination)
        if needs_fit or (
            self._baseline_features is not None
            and len(self._baseline_features) < self.min_training_samples
        ):
            self._trained_on_real = False

    @staticmethod
    def _compute_psi(expected, actual, bins: int = _PSI_BINS) -> float:
        eps = 1e-6
        psi_values: list[float] = []
        n_features = expected.shape[1]
        quantiles = np.linspace(0, 100, bins + 1)
        for j in range(n_features):
            exp_col = expected[:, j]
            act_col = actual[:, j]
            if float(np.ptp(exp_col)) < eps:
                center = float(exp_col[0])
                margin = max(eps, abs(center) * 1e-6)
                edges = np.array([-np.inf, center - margin, center + margin, np.inf])
            else:
                edges = np.percentile(exp_col, quantiles)
                edges[0] = -np.inf
                edges[-1] = np.inf
                edges = np.unique(edges)
            exp_counts, _ = np.histogram(exp_col, bins=edges)
            act_counts, _ = np.histogram(act_col, bins=edges)
            exp_frac = np.clip(exp_counts / max(len(exp_col), 1), eps, None)
            act_frac = np.clip(act_counts / max(len(act_col), 1), eps, None)
            psi_j = float(np.sum((act_frac - exp_frac) * np.log(act_frac / exp_frac)))
            psi_values.append(psi_j)
        if not psi_values:
            return 0.0
        return float(np.mean(psi_values))

    def _blend_baseline(self, X):
        old = self._baseline_features
        if old is None or self.baseline_blend >= 1.0:
            return X.copy()
        if self.baseline_blend <= 0.0:
            return old.copy()

        size = min(len(X), self.normal_buffer.maxlen or len(X))
        n_new = round(size * self.baseline_blend)
        n_new = min(n_new, len(X))
        n_old = min(size - n_new, len(old))
        if n_new <= 0:
            return old.copy()
        if n_old <= 0:
            return X[-n_new:].copy()

        rng = np.random.default_rng()
        old_idx = rng.choice(len(old), size=n_old, replace=False)
        new_idx = rng.choice(len(X), size=n_new, replace=False)
        return np.concatenate((old[old_idx], X[new_idx]), axis=0)

    def maybe_retrain(self) -> bool:
        if len(self.normal_buffer) < self.min_training_samples:
            return False
        try:
            X = np.array(list(self.normal_buffer), dtype=np.float32)

            if self._baseline_features is not None:
                temporal_names = {
                    "hour",
                    "day_of_week",
                    "is_weekend",
                    "is_night",
                    "is_business_hours",
                }
                non_temp_idx = [
                    i
                    for i, name in enumerate(self.feature_names)
                    if name not in temporal_names and i < X.shape[1]
                ]
                if non_temp_idx and self._baseline_features.shape[1] == X.shape[1]:
                    psi = self._compute_psi(
                        self._baseline_features[:, non_temp_idx],
                        X[:, non_temp_idx],
                        bins=self.psi_bins,
                    )
                else:
                    psi = self._compute_psi(
                        self._baseline_features, X, bins=self.psi_bins
                    )
                self.last_drift_psi = psi
                self.drift_detected = psi > self.drift_psi_threshold
                if self._trained_on_real and psi > (
                    self.pre_serve_drift_multiple * self.drift_psi_threshold
                ):
                    self.consecutive_drift_refusals += 1
                    if (
                        self.max_consecutive_drift_refusals > 0
                        and self.consecutive_drift_refusals
                        >= self.max_consecutive_drift_refusals
                    ):
                        get_module_logger(__name__).warning(
                            f"Tier 2 pre-serve gate YIELDING after "
                            f"{self.consecutive_drift_refusals} consecutive refusals: "
                            f"PSI={psi:.3f} has stayed above "
                            f"{self.pre_serve_drift_multiple}x"
                            f"{self.drift_psi_threshold:.3f}. Adopting the new "
                            "baseline — the traffic shift is persistent, not a burst. "
                            "Review recent activity before trusting the next scores."
                        )
                    else:
                        get_module_logger(__name__).warning(
                            f"Tier 2 retrain refused: baseline drift PSI={psi:.3f} "
                            f"exceeds {self.pre_serve_drift_multiple}x threshold "
                            f"({self.drift_psi_threshold:.3f}); keeping previous model "
                            f"(refusal {self.consecutive_drift_refusals}"
                            f"/{self.max_consecutive_drift_refusals or 'unlimited'})."
                        )
                        return False
            else:
                self.last_drift_psi = 0.0
                self.drift_detected = False

            candidate = (
                clone(self.detector)
                if isinstance(self.detector, IsolationForest)
                and not self.detector.warm_start
                else copy.deepcopy(self.detector)
            )
            candidate.fit(X)
            self._baseline_features = self._blend_baseline(X)
            self._baseline_mean = X.mean(axis=0)
            self._baseline_std = X.std(axis=0)
            self.detector = candidate
            self._trained_on_real = True
            self.last_update = datetime.now(UTC)
            self.consecutive_drift_refusals = 0
            get_module_logger(__name__).info(
                f"Tier 2 model retrained on {len(X)} normal samples "
                f"(total seen: {self.samples_seen}, drift PSI={self.last_drift_psi:.3f})"
            )
            return True
        except Exception as e:
            get_module_logger(__name__).error(
                f"Model retrain failed: {e}", exc_info=True
            )
            return False

    def _versioned_path(self, path: str) -> str:
        root, ext = os.path.splitext(path)
        if not ext:
            ext = ".joblib"
        return f"{root}.{self.model_version}{ext}"

    def save(self, path: str) -> bool:
        path = self._versioned_path(path)
        tmp = f"{path}.tmp"
        try:
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            payload = {
                "detector": self.detector,
                "samples_seen": self.samples_seen,
                "model_version": self.model_version,
                "feature_names": self.feature_names,
                "trained_on_real": self._trained_on_real,
                "last_update": self.last_update.isoformat(),
                "baseline_features": self._baseline_features,
                "baseline_mean": self._baseline_mean,
                "baseline_std": self._baseline_std,
                "feedback_false_positives": self.feedback_false_positives,
                "feedback_true_positives": self.feedback_true_positives,
                "consecutive_drift_refusals": self.consecutive_drift_refusals,
                "recent_scores": list(self.recent_scores),
                "recent_score_latencies_ms": list(self.recent_score_latencies_ms),
                "last_drift_psi": self.last_drift_psi,
                "drift_detected": self.drift_detected,
            }
            joblib.dump(payload, tmp)
            with open(tmp, "r+b") as fh:
                fh.flush()
                os.fsync(fh.fileno())
            if os.path.exists(path):
                try:
                    os.replace(path, f"{path}.prev")
                except OSError as e:
                    get_module_logger(__name__).warning(
                        f"Could not rotate previous model copy: {e}"
                    )
            os.replace(tmp, path)
            get_module_logger(__name__).info(f"Tier 2 model saved to {path}")
            return True
        except Exception as e:
            get_module_logger(__name__).error(
                f"Model save to {path} failed: {e}", exc_info=True
            )
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            return False

    def load(self, path: str) -> bool:
        versioned = self._versioned_path(path)
        if self._load_from(versioned):
            return True
        prev = f"{versioned}.prev"
        if os.path.exists(prev):
            get_module_logger(__name__).warning(
                f"Primary model load failed; attempting rollback to {prev}"
            )
            if self._load_from(prev):
                return True
        return False

    @classmethod
    def _load_artifact(cls, path: str) -> Any:
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            descriptor = os.open(path, flags)
        except OSError as e:
            get_module_logger(__name__).error(
                f"Refusing to load model artifact {path}: {e}"
            )
            return None
        with os.fdopen(descriptor, "rb") as handle:
            if not cls._artifact_is_safe(path, os.fstat(handle.fileno())):
                return None
            return joblib.load(handle)

    @staticmethod
    def _artifact_is_safe(path: str, st: os.stat_result) -> bool:
        if os.name != "posix":
            return True
        if not stat.S_ISREG(st.st_mode):
            return False
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            get_module_logger(__name__).error(
                f"Refusing to load model artifact {path}: group/world-writable "
                f"(mode={oct(st.st_mode & 0o777)}); possible tampering "
                "(SEC-MED-01). Rebuilding from baseline instead."
            )
            return False
        trusted = {os.geteuid(), 0}
        try:
            trusted.add(os.stat(_resolve_data_dir()).st_uid)
        except OSError:
            pass
        if st.st_uid not in trusted:
            get_module_logger(__name__).error(
                f"Refusing to load model artifact {path}: owned by uid "
                f"{st.st_uid}; possible tampering (SEC-MED-01). Rebuilding "
                "from baseline instead."
            )
            return False
        return True

    def _load_from(self, path: str) -> bool:
        if not os.path.exists(path):
            return False
        try:
            data = self._load_artifact(path)
            if data is None:
                return False
            if data.get("feature_names") != self.feature_names:
                get_module_logger(__name__).warning(
                    f"Persisted model feature schema mismatch at {path}; "
                    "ignoring and rebuilding from baseline."
                )
                return False
            self.detector = data["detector"]
            self.samples_seen = int(data.get("samples_seen", 0))
            self.model_version = data.get("model_version", self.MODEL_VERSION)
            self._trained_on_real = bool(data.get("trained_on_real", True))
            self._baseline_features = data.get("baseline_features")
            self._baseline_mean = data.get("baseline_mean")
            self._baseline_std = data.get("baseline_std")
            self.consecutive_drift_refusals = int(
                data.get("consecutive_drift_refusals", 0)
            )
            self.feedback_false_positives = int(data.get("feedback_false_positives", 0))
            self.feedback_true_positives = int(data.get("feedback_true_positives", 0))
            self._restore_monitoring_windows(data)
            persisted_update = data.get("last_update")
            if persisted_update:
                try:
                    self.last_update = datetime.fromisoformat(persisted_update)
                except (ValueError, TypeError):
                    self.last_update = datetime.now(UTC)
            get_module_logger(__name__).info(
                f"Loaded persisted anomaly model from {path} "
                f"(samples_seen={self.samples_seen}, "
                f"last_update={self.last_update.isoformat()})"
            )
            return True
        except Exception as e:
            get_module_logger(__name__).error(
                f"Model load from {path} failed: {e}", exc_info=True
            )
            return False

    def _restore_monitoring_windows(self, data: dict) -> None:
        for key, window in (
            ("recent_scores", self.recent_scores),
            ("recent_score_latencies_ms", self.recent_score_latencies_ms),
        ):
            values = data.get(key)
            if isinstance(values, (list, tuple)):
                window.clear()
                window.extend(float(v) for v in values if isinstance(v, (int, float)))
        psi = data.get("last_drift_psi")
        if isinstance(psi, (int, float)):
            self.last_drift_psi = float(psi)
        self.drift_detected = bool(data.get("drift_detected", self.drift_detected))

    def _model_age_hours(self) -> float:
        delta = datetime.now(UTC) - self.last_update
        return round(delta.total_seconds() / 3600.0, 2)

    def _score_distribution(self) -> dict[str, float] | None:
        if not self.recent_scores:
            return None
        arr = np.array(self.recent_scores, dtype=np.float64)
        return {
            "count": float(arr.size),
            "mean": float(np.mean(arr)),
            "p50": float(np.percentile(arr, 50)),
            "p95": float(np.percentile(arr, 95)),
        }

    def _score_latency_distribution(self) -> dict[str, float] | None:
        if not self.recent_score_latencies_ms:
            return None
        arr = np.array(self.recent_score_latencies_ms, dtype=np.float64)
        return {
            "samples": float(arr.size),
            "p50_ms": float(np.percentile(arr, 50)),
            "p95_ms": float(np.percentile(arr, 95)),
        }

    def record_feedback(self, *, false_positive: bool) -> None:
        if false_positive:
            self.feedback_false_positives += 1
        else:
            self.feedback_true_positives += 1

    def get_drift_status(self) -> dict[str, Any]:
        return {
            "drift_psi": self.last_drift_psi,
            "drift_detected": self.drift_detected,
            "threshold": self.drift_psi_threshold,
            "consecutive_drift_refusals": self.consecutive_drift_refusals,
            "max_consecutive_drift_refusals": self.max_consecutive_drift_refusals,
        }

    def get_model_info(self) -> dict[str, Any]:
        return {
            "model_version": self.model_version,
            "n_features": self.n_features,
            "n_estimators": self.detector.n_estimators,
            "samples_seen": self.samples_seen,
            "predictions_made": self.predictions_made,
            "trained_on_real": self._trained_on_real,
            "normal_buffer_size": len(self.normal_buffer),
            "last_update": self.last_update.isoformat(),
            "model_age_hours": self._model_age_hours(),
            "drift_psi": self.last_drift_psi,
            "drift_detected": self.drift_detected,
            "consecutive_drift_refusals": self.consecutive_drift_refusals,
            "score_distribution": self._score_distribution(),
            "score_latency_distribution": self._score_latency_distribution(),
            "feedback_false_positives": self.feedback_false_positives,
            "feedback_true_positives": self.feedback_true_positives,
            "ml_available": ML_AVAILABLE,
        }

    def reset(self) -> None:
        self.detector = self._init_detector()
        self.normal_buffer.clear()
        self.samples_seen = 0
        self.predictions_made = 0
        self._trained_on_real = False
        self._baseline_features = None
        self._baseline_mean = None
        self._baseline_std = None
        self.recent_scores.clear()
        self.recent_score_latencies_ms.clear()
        self.last_drift_psi = 0.0
        self.drift_detected = False
        self.consecutive_drift_refusals = 0
        self.feedback_false_positives = 0
        self.feedback_true_positives = 0
        self._bootstrap()
        self.last_update = datetime.now(UTC)
        get_module_logger(__name__).info("Tier 2 model reset")


class IncrementalMLDetectorStub:

    def __init__(self, *args, **kwargs):
        get_module_logger(__name__).warning(
            "IncrementalMLDetector not available (ML libraries missing). "
            "Using stub implementation."
        )

    def learn_normal(self, events: list[dict[str, Any]]) -> None:
        pass

    async def score(self, events: list[dict[str, Any]]) -> list[MLAnomalyResult]:
        return []

    def maybe_retrain(self) -> bool:
        return False

    def save(self, path: str) -> bool:
        return False

    def load(self, path: str) -> bool:
        return False

    def record_feedback(self, *, false_positive: bool) -> None:
        pass

    def get_drift_status(self) -> dict[str, Any]:
        return {"drift_psi": 0.0, "drift_detected": False, "threshold": 0.0}

    def get_model_info(self) -> dict[str, Any]:
        return {
            "model_version": "stub",
            "ml_available": False,
            "message": "Install scikit-learn to enable ML features",
        }

    def reset(self) -> None:
        pass


if ML_AVAILABLE:
    __all__ = ["ML_AVAILABLE", "IncrementalMLDetector", "MLAnomalyResult"]
else:
    IncrementalMLDetector = IncrementalMLDetectorStub  # type: ignore[misc]
    __all__ = ["ML_AVAILABLE", "IncrementalMLDetector", "MLAnomalyResult"]
