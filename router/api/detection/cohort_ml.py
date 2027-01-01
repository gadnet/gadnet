from __future__ import annotations

import math
import os
import tempfile
from collections import OrderedDict, defaultdict, deque
from datetime import UTC, datetime, timedelta

import joblib
import numpy as np
import sklearn

from ..infrastructure.logging.logger_factory import get_module_logger
from .tier2 import IncrementalMLDetector, MLAnomalyResult
from .volumetric import (
    DEVICE_DESTINATION_MEASURES,
    DEVICE_DESTINATION_SCOPES,
    device_destination_features,
)


class BehaviorFeatures:

    def __init__(self, family: str):
        self.family = family

    def get_feature_names(self):
        if self.family == "device-destinations":
            return [
                f"{scope}_{measure}"
                for scope in DEVICE_DESTINATION_SCOPES
                for measure in DEVICE_DESTINATION_MEASURES
            ]
        if self.family == "device":
            return [
                "connections_per_second",
                "download_rate_mibps",
                "upload_rate_mibps",
            ]
        return ["value"]

    def extract_batch_features(self, events):
        rows = []
        for event in events:
            if self.family == "device-destinations":
                rows.append(list(device_destination_features(event).values()))
            elif self.family == "device":
                interval = float(event["interval_seconds"])
                if not math.isfinite(interval) or interval <= 0:
                    raise ValueError("Device interval must be positive and finite")
                connections = float(event["new_connections"]) / interval
                upload = float(event["upload_rate"])
                total = float(event["bandwidth"])
                if min(connections, upload, total) < 0 or upload > total + 1e-5:
                    raise ValueError("Invalid device traffic rates")
                rows.append([connections, max(0.0, total - upload), upload])
            else:
                rows.append([float(event["value"])])
        result = np.asarray(rows, dtype=np.float32).reshape(
            -1, len(self.get_feature_names())
        )
        if not np.isfinite(result).all():
            raise ValueError("Non-finite behavioral features")
        return result


class CohortMLDetector:

    MODEL_VERSION = "cohorts-v2"
    LEGACY_MODEL_VERSION = "cohorts-v1"

    def __init__(self, *, max_cohorts=32, **params):
        self.params = dict(params)
        self.max_cohorts = max(1, int(max_cohorts))
        self.models = OrderedDict()
        self.last_seen = {}
        self.created_at = datetime.now(UTC)
        self.samples_seen = 0
        self.feedback_false_positives = 0
        self.feedback_true_positives = 0
        self.evictions = 0
        self.assessments = defaultdict(int)

    def _device_cohort_count(self):
        return sum(1 for k in self.models if k[0] != "metric")

    def _evict_oldest_device(self):
        for existing in list(self.models):
            if existing[0] != "metric":
                del self.models[existing]
                self.last_seen.pop(existing, None)
                self.evictions += 1
                return True
        return False

    @property
    def score_threshold(self):
        return self.params.get("score_threshold", 0.0)

    @property
    def contamination(self):
        return self.params.get("contamination", 0.02)

    @staticmethod
    def _key(event):
        if event.get("event_type") == "device_traffic":
            identity = event.get("source_mac") or event.get("source_ip")
            if identity:
                family = (
                    "device-destinations"
                    if "traffic_by_destination" in event
                    else "device"
                )
                return (family, str(identity).lower())
        if event.get("event_type") == "metric" and event.get("metric_name"):
            return ("metric", str(event["metric_name"]))
        return None

    def _model(self, key, *, create=False):
        now = datetime.now(UTC)
        for stale in list(self.models):
            if now - self.last_seen[stale] > timedelta(days=7):
                del self.models[stale]
                del self.last_seen[stale]
                self.evictions += 1
        if key not in self.models:
            if not create:
                return None
            if key[0] == "device-destinations":
                legacy = ("device", key[1])
                self.models.pop(legacy, None)
                self.last_seen.pop(legacy, None)
            if key[0] != "metric" and self._device_cohort_count() >= self.max_cohorts:
                self._evict_oldest_device()
            self.models[key] = IncrementalMLDetector(
                **self.params, extractor=BehaviorFeatures(key[0])
            )
        self.models.move_to_end(key)
        self.last_seen[key] = now
        return self.models[key]

    def learn_normal(self, events):
        groups = defaultdict(list)
        for event in events:
            key = self._key(event)
            if key is None:
                continue
            try:
                BehaviorFeatures(key[0]).extract_batch_features([event])
            except (ValueError, TypeError, KeyError, OverflowError):
                self.assessments["invalid"] += 1
                continue
            groups[key].append(event)
        for key, batch in groups.items():
            self._model(key, create=True).learn_normal(batch)
            self.samples_seen += len(batch)

    async def score(self, events):
        results = [None] * len(events)
        groups = defaultdict(list)
        for i, event in enumerate(events):
            key = self._key(event)
            if key:
                try:
                    BehaviorFeatures(key[0]).extract_batch_features([event])
                except (ValueError, TypeError, KeyError, OverflowError):
                    results[i] = MLAnomalyResult(
                        False,
                        0.0,
                        0.0,
                        0,
                        self.MODEL_VERSION,
                        assessment_status="invalid",
                        cohort=":".join(key),
                    )
                    continue
            model = self._model(key) if key else None
            if model is None:
                status = "warming_up" if key else "unsupported"
                results[i] = MLAnomalyResult(
                    False,
                    0.0,
                    0.0,
                    0,
                    self.MODEL_VERSION,
                    assessment_status=status,
                    cohort=":".join(key) if key else None,
                )
            else:
                groups[key].append((i, event))
        for key, indexed in groups.items():
            model = self.models.get(key)
            batch = await model.score([event for _, event in indexed])
            for (i, _), result in zip(indexed, batch):
                result.cohort = ":".join(key)
                result.model_version = self.MODEL_VERSION
                results[i] = result
        for result in results:
            self.assessments[result.assessment_status] += 1
        return results

    def maybe_retrain(self):
        retrained = False
        for model in self.models.values():
            retrained = model.maybe_retrain() or retrained
        return retrained

    def apply_settings(self, settings):
        self.params.update(
            score_threshold=settings.score_threshold,
            min_training_samples=settings.min_training_samples,
            normal_buffer_size=settings.normal_buffer_size,
            contamination=settings.contamination,
        )
        for model in self.models.values():
            model.apply_settings(settings)

    def record_feedback(self, *, false_positive):
        if false_positive:
            self.feedback_false_positives += 1
        else:
            self.feedback_true_positives += 1

    def get_drift_status(self):
        states = [m.get_drift_status() for m in self.models.values()]
        return {
            "drift_psi": max((s["drift_psi"] for s in states), default=0.0),
            "drift_detected": any(s["drift_detected"] for s in states),
            "threshold": self.params.get("drift_psi_threshold", 0.2),
            "consecutive_drift_refusals": max(
                (s["consecutive_drift_refusals"] for s in states), default=0
            ),
        }

    def get_model_info(self):
        infos = {
            ":".join(key): model.get_model_info() for key, model in self.models.items()
        }
        trained = [info for info in infos.values() if info["trained_on_real"]]
        age = max((i["model_age_hours"] for i in trained), default=0.0)
        device_cohorts = sum(1 for key in self.models if key[0] != "metric")
        metric_cohorts = len(self.models) - device_cohorts
        return {
            "model_version": self.MODEL_VERSION,
            "ml_available": True,
            "trained_on_real": bool(trained),
            "cohorts_total": len(infos),
            "cohorts_trained": len(trained),
            "cohorts_warming": len(infos) - len(trained),
            "device_cohorts": device_cohorts,
            "router_metric_cohorts": metric_cohorts,
            "max_cohorts": self.max_cohorts,
            "cohort_evictions": self.evictions,
            "cohorts_evicting": self.evictions > 0,
            "cohorts": infos,
            "assessment_counts": dict(self.assessments),
            "samples_seen": self.samples_seen,
            "predictions_made": sum(i["predictions_made"] for i in infos.values()),
            "normal_buffer_size": sum(i["normal_buffer_size"] for i in infos.values()),
            "last_update": min(
                (i["last_update"] for i in trained), default=self.created_at.isoformat()
            ),
            "model_age_hours": age,
            "feedback_false_positives": self.feedback_false_positives,
            "feedback_true_positives": self.feedback_true_positives,
            "score_distribution": None,
            "score_latency_distribution": None,
            **self.get_drift_status(),
        }

    def _versioned_path(self, path, version=None):
        root, ext = os.path.splitext(path)
        return f"{root}.{version or self.MODEL_VERSION}{ext or '.joblib'}"

    def save(self, path):
        target = self._versioned_path(path)
        parent = os.path.dirname(target) or "."
        temporary = None
        rollback = None
        try:
            os.makedirs(parent, exist_ok=True)
            fd, temporary = tempfile.mkstemp(prefix=".cohorts-", dir=parent)
            os.close(fd)
            joblib.dump(
                {
                    "version": self.MODEL_VERSION,
                    "sklearn": sklearn.__version__,
                    "models": self.models,
                    "last_seen": self.last_seen,
                    "samples_seen": self.samples_seen,
                    "assessments": dict(self.assessments),
                    "feedback_fp": self.feedback_false_positives,
                    "feedback_tp": self.feedback_true_positives,
                },
                temporary,
            )
            with open(temporary, "r+b") as handle:
                os.fsync(handle.fileno())
            if os.path.exists(target):
                import shutil

                fd, rollback = tempfile.mkstemp(prefix=".cohorts-prev-", dir=parent)
                os.close(fd)
                shutil.copyfile(target, rollback)
                os.replace(rollback, target + ".prev")
            os.replace(temporary, target)
            return True
        except Exception:
            get_module_logger(__name__).exception("Could not save cohort models")
            return False
        finally:
            for leftover in (temporary, rollback):
                if leftover and os.path.exists(leftover):
                    try:
                        os.remove(leftover)
                    except OSError:
                        get_module_logger(__name__).warning(
                            "Could not remove temporary model %s", leftover
                        )

    def load(self, path):
        candidates = []
        for version in (self.MODEL_VERSION, self.LEGACY_MODEL_VERSION):
            primary = self._versioned_path(path, version)
            candidates.extend(((primary, version), (primary + ".prev", version)))
        for candidate, version in candidates:
            if not os.path.isfile(candidate):
                continue
            try:
                payload = IncrementalMLDetector._load_artifact(candidate)
                if payload is None:
                    continue
                if (
                    payload["version"] != version
                    or payload["sklearn"] != sklearn.__version__
                ):
                    continue
                models = payload["models"]
                if not isinstance(models, OrderedDict):
                    continue
                device_keys = [k for k in models if k[0] != "metric"]
                while len(device_keys) > self.max_cohorts:
                    drop = device_keys.pop(0)
                    models.pop(drop, None)
                    payload.get("last_seen", {}).pop(drop, None)
                for key, model in models.items():
                    if key[0] not in (
                        "device",
                        "device-destinations",
                        "metric",
                    ) or not isinstance(model, IncrementalMLDetector):
                        raise ValueError("Invalid cohort model")
                    if (
                        model.feature_names
                        != BehaviorFeatures(key[0]).get_feature_names()
                    ):
                        raise ValueError("Cohort feature schema mismatch")
                    model.score_threshold = self.score_threshold
                    model.min_training_samples = self.params.get(
                        "min_training_samples", 200
                    )
                    model.normal_buffer = deque(
                        model.normal_buffer,
                        maxlen=self.params.get("normal_buffer_size", 2000),
                    )
                    if model.contamination != self.contamination or (
                        model._baseline_features is not None
                        and len(model._baseline_features) < model.min_training_samples
                    ):
                        model._trained_on_real = False
                    model.contamination = self.contamination
                    model.detector.set_params(contamination=self.contamination)
                    for name in (
                        "drift_psi_threshold",
                        "pre_serve_drift_multiple",
                        "psi_bins",
                        "max_consecutive_drift_refusals",
                        "baseline_blend",
                    ):
                        if name in self.params:
                            setattr(model, name, self.params[name])
                last_seen = payload["last_seen"]
                if set(last_seen) != set(models) or any(
                    not isinstance(t, datetime) or t.tzinfo is None
                    for t in last_seen.values()
                ):
                    raise ValueError("Invalid cohort timestamps")
                self.models = models
                self.last_seen = last_seen
                self.samples_seen = int(payload["samples_seen"])
                self.assessments = defaultdict(int, payload.get("assessments", {}))
                self.feedback_false_positives = int(payload.get("feedback_fp", 0))
                self.feedback_true_positives = int(payload.get("feedback_tp", 0))
                return True
            except Exception:
                get_module_logger(__name__).exception(
                    "Could not load cohort artifact %s", candidate
                )
        return False

    def reset(self):
        self.models.clear()
        self.last_seen.clear()
        self.assessments.clear()
        self.samples_seen = 0
        self.feedback_false_positives = self.feedback_true_positives = 0
        self.evictions = 0
        self.created_at = datetime.now(UTC)
