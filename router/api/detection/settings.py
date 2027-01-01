from pydantic import BaseModel, ConfigDict, Field, model_validator


class DetectionSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    score_threshold: float = Field(default=0.0, ge=-0.5, le=0.5)
    contamination: float = Field(default=0.02, gt=0, le=0.5)
    min_training_samples: int = Field(default=200, ge=50, le=10000)
    normal_buffer_size: int = Field(default=2000, ge=200, le=20000)
    retrain_interval_minutes: int = Field(default=30, ge=5, le=1440)
    zscore_threshold: float = Field(default=3.0, ge=2, le=10)
    cpu_threshold_percent: float = Field(default=98.0, ge=50, le=100)
    memory_threshold_percent: float = Field(default=98.0, ge=50, le=100)
    upload_threshold_mibps: float = Field(default=4.0, ge=0.1, le=10000)
    group_window_seconds: int = Field(default=600, ge=30, le=86400)
    resource_sustain_seconds: int = Field(default=120, ge=0, le=3600)
    connections_enabled: bool = True
    bandwidth_enabled: bool = True
    resources_enabled: bool = True
    upload_enabled: bool = True

    @model_validator(mode="after")
    def samples_fit_buffer(self):
        if self.min_training_samples > self.normal_buffer_size:
            raise ValueError("Training minimum must not exceed the sample buffer")
        return self


SETTING_KEYS = {
    "score_threshold": "ML_ANOMALY_SCORE_THRESHOLD",
    "contamination": "ML_ANOMALY_CONTAMINATION",
    "min_training_samples": "ML_ANOMALY_MIN_TRAINING_SAMPLES",
    "normal_buffer_size": "ML_ANOMALY_NORMAL_BUFFER_SIZE",
    "retrain_interval_minutes": "ML_ANOMALY_RETRAIN_INTERVAL_MINUTES",
    "zscore_threshold": "ML_TIER1_ZSCORE_THRESHOLD",
    "cpu_threshold_percent": "ML_TIER1_CPU_USAGE_THRESHOLD",
    "memory_threshold_percent": "ML_TIER1_MEMORY_USAGE_THRESHOLD",
    "upload_threshold_mibps": "ML_TIER1_EXFIL_UPLOAD_FLOOR_MIBPS",
    "group_window_seconds": "ML_ALERT_GROUP_WINDOW_SECONDS",
    "resource_sustain_seconds": "ML_ALERT_RESOURCE_SUSTAIN_SECONDS",
    "connections_enabled": "ML_ALERT_CONNECTIONS_ENABLED",
    "bandwidth_enabled": "ML_ALERT_BANDWIDTH_ENABLED",
    "resources_enabled": "ML_ALERT_RESOURCES_ENABLED",
    "upload_enabled": "ML_ALERT_UPLOAD_ENABLED",
}


def settings_values(monitoring) -> dict:
    defaults = DetectionSettings().model_dump()
    for field, key in SETTING_KEYS.items():
        value = getattr(monitoring, key, None)
        if value is not None:
            defaults[field] = value * 100 if field.endswith("_percent") else value
    return defaults


def runtime_values(settings: DetectionSettings) -> dict:
    return {
        key: (
            getattr(settings, field) / 100
            if field.endswith("_percent")
            else getattr(settings, field)
        )
        for field, key in SETTING_KEYS.items()
    }
