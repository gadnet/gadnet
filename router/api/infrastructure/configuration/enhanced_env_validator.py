#!/usr/bin/env python3

import hashlib
import os
import re
import socket
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

from ...core.config import ENVIRONMENT
from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)


def _filesystem_marker_exists(path: str) -> bool:
    try:
        return Path(path).exists()
    except OSError as exc:
        get_module_logger(__name__).warning(
            "Environment marker unavailable (%s): %s", path, type(exc).__name__
        )
        return False


class EnvironmentType(Enum):

    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"
    TESTING = "testing"
    UNKNOWN = "unknown"


class ValidationSeverity(Enum):

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class EnvValidationResult:

    variable_name: str
    severity: ValidationSeverity
    passed: bool
    message: str
    recommendation: str | None = None
    current_value_hash: str | None = None
    expected_pattern: str | None = None


@dataclass
class EnvironmentDetectionResult:

    detected_environment: EnvironmentType
    confidence_score: float
    detection_reasons: list[str]
    inconsistencies: list[str]


class EnhancedEnvironmentValidator:

    def __init__(self):
        self.validation_results: list[EnvValidationResult] = []
        self.environment_detection: EnvironmentDetectionResult | None = None

        self.WEAK_KEYS = {
            "change_me_in_production",
            "change_me_to_random_32_char_secret",
            "change_me_to_random_32_char_encryption_key",
            "change_me_to_random_32_char_api_key",
            "change_me_to_random_32_char_file_encryption_key",
            "change_me_to_random_32_char_backup_encryption_key",
            "default_secret",
            "test_key",
            "development_key",
            "secret",
            "password",
            "admin",
            "123456",
            "changeme",
            "default",
            "demo",
        }

        secret_requirements = {
            "required": True,
            "min_length": 32,
            "entropy_required": True,
            "production_only": False,
            "security_critical": True,
        }
        optional_requirements = {
            "required": False,
            "production_only": False,
            "security_critical": False,
        }
        self.REQUIRED_VARIABLES = {
            "ZT_ENVIRONMENT": {
                "required": False,
                "valid_values": ["production", "staging", "development", "testing"],
                "production_only": False,
                "security_critical": True,
                "default": "production",
            },
            "ZT_DB_REDIS_PASSWORD": {
                "required": False,
                "min_length": 16,
                "entropy_required": False,
                "production_only": False,
                "security_critical": False,
            },
            "JWT_SECRET_KEY": secret_requirements.copy(),
            "ENCRYPTION_KEY": secret_requirements.copy(),
            "ZT_FILE_ENCRYPTION_KEY": secret_requirements.copy(),
            "ZT_BACKUP_ENCRYPTION_KEY": secret_requirements.copy(),
            "API_SECRET_KEY": secret_requirements.copy(),
            "ZT_PIN_PEPPER": {
                "required": False,
                "min_length": 16,
                "entropy_required": False,
                "production_only": False,
                "security_critical": True,
            },
            "ZT_PIN_HMAC_SECRET": {
                "required": False,
                "min_length": 32,
                "entropy_required": False,
                "production_only": False,
                "security_critical": True,
            },
            "ZT_NET_ROUTER_IP": optional_requirements.copy(),
            "ZT_NET_ROUTER_INTERFACE": optional_requirements.copy(),
            "ZT_PWA_APP_NAME": optional_requirements.copy(),
            "ZT_PWA_APP_VERSION": optional_requirements.copy(),
        }

        get_module_logger(__name__).info("Enhanced environment validator initialized")

    def detect_environment_type(self) -> EnvironmentDetectionResult:
        self.validation_results = []
        self.environment_detection = None

        detection_reasons = []
        inconsistencies = []
        confidence_factors = []

        env_var = ENVIRONMENT
        if env_var:
            detection_reasons.append(f"ZT_ENVIRONMENT={env_var}")
            confidence_factors.append(0.4)

        deployment_indicators = self._check_deployment_indicators()
        detection_reasons.extend(deployment_indicators["reasons"])
        confidence_factors.append(deployment_indicators["confidence"])

        system_indicators = self._check_system_characteristics()
        detection_reasons.extend(system_indicators["reasons"])
        confidence_factors.append(system_indicators["confidence"])

        network_indicators = self._check_network_environment()
        detection_reasons.extend(network_indicators["reasons"])
        confidence_factors.append(network_indicators["confidence"])

        filesystem_indicators = self._check_filesystem_indicators()
        detection_reasons.extend(filesystem_indicators["reasons"])
        confidence_factors.append(filesystem_indicators["confidence"])

        detected_env = self._determine_environment_type(env_var, detection_reasons)

        confidence_score = min(
            1.0, sum(confidence_factors) if confidence_factors else 0.0
        )

        inconsistencies.extend(
            self._check_environment_inconsistencies(detected_env, detection_reasons)
        )

        result = EnvironmentDetectionResult(
            detected_environment=detected_env,
            confidence_score=confidence_score,
            detection_reasons=detection_reasons,
            inconsistencies=inconsistencies,
        )

        self.environment_detection = result
        return result

    def _check_deployment_indicators(self) -> dict[str, Any]:
        reasons = []
        confidence = 0.0

        if _filesystem_marker_exists("/.dockerenv") or os.getenv("DOCKER_CONTAINER"):
            reasons.append("Running in Docker container")
            confidence += 0.2

        if os.getenv("KUBERNETES_SERVICE_HOST"):
            reasons.append("Running in Kubernetes")
            confidence += 0.3

        cloud_vars = ["AWS_REGION", "GOOGLE_CLOUD_PROJECT", "AZURE_RESOURCE_GROUP"]
        for var in cloud_vars:
            if os.getenv(var):
                reasons.append(f"Cloud environment detected: {var}")
                confidence += 0.2
                break

        ci_vars = ["CI", "JENKINS_URL", "GITHUB_ACTIONS", "GITLAB_CI"]
        for var in ci_vars:
            if os.getenv(var):
                reasons.append(f"CI/CD environment: {var}")
                confidence += 0.1
                break

        return {"reasons": reasons, "confidence": confidence}

    def _check_system_characteristics(self) -> dict[str, Any]:
        reasons = []
        confidence = 0.0

        hostname = socket.gethostname().lower()
        if any(keyword in hostname for keyword in ["prod", "production"]):
            reasons.append(f"Production hostname detected: {hostname}")
            confidence += 0.3
        elif any(keyword in hostname for keyword in ["dev", "development", "test"]):
            reasons.append(f"Development hostname detected: {hostname}")
            confidence += 0.2

        try:
            if hasattr(os, "getuid") and os.getuid() == 0:
                reasons.append("Running as root user")
                confidence += 0.1
        except (AttributeError, OSError) as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )

        try:
            import psutil

            memory_gb = psutil.virtual_memory().total / (1024**3)
            if memory_gb > 4:
                reasons.append(f"High memory system: {memory_gb:.1f}GB")
                confidence += 0.1
        except ImportError as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )

        return {"reasons": reasons, "confidence": confidence}

    def _check_network_environment(self) -> dict[str, Any]:
        reasons = []
        confidence = 0.0

        try:
            if os.getenv("HTTP_X_FORWARDED_FOR") or os.getenv("HTTP_X_REAL_IP"):
                reasons.append("Load balancer detected")
                confidence += 0.2

            hostname = socket.gethostname()
            try:
                ip = socket.gethostbyname(hostname)
                if not (
                    ip.startswith("127.")
                    or ip.startswith("192.168.")
                    or ip.startswith("10.")
                ):
                    reasons.append("Public IP address detected")
                    confidence += 0.2
            except (socket.gaierror, OSError) as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )

        except Exception as e:
            get_module_logger(__name__).debug(f"Network check error: {e}")

        return {"reasons": reasons, "confidence": confidence}

    def _check_filesystem_indicators(self) -> dict[str, Any]:
        reasons = []
        confidence = 0.0

        prod_paths = ["/var/log/gadnet", "/etc/gadnet", "/opt/gadnet"]
        for path in prod_paths:
            if _filesystem_marker_exists(path):
                reasons.append(f"Production path exists: {path}")
                confidence += 0.15

        if _filesystem_marker_exists("/etc/systemd/system/gadnet.service"):
            reasons.append("Systemd service installed")
            confidence += 0.2

        if _filesystem_marker_exists("/etc/init.d/gadnet"):
            reasons.append("OpenRC service installed (Alpine Linux)")
            confidence += 0.2

        if _filesystem_marker_exists("/etc/gadnet/.first-boot-completed"):
            reasons.append("First-boot completed (deployed system)")
            confidence += 0.1

        return {"reasons": reasons, "confidence": confidence}

    def _determine_environment_type(
        self, env_var: str, reasons: list[str]
    ) -> EnvironmentType:
        if env_var == "production":
            return EnvironmentType.PRODUCTION
        if env_var == "staging":
            return EnvironmentType.STAGING
        if env_var == "testing":
            return EnvironmentType.TESTING
        if env_var == "development":
            return EnvironmentType.DEVELOPMENT

        reason_text = " ".join(reasons).lower()

        if any(
            keyword in reason_text
            for keyword in ["kubernetes", "cloud", "production", "prod"]
        ):
            return EnvironmentType.PRODUCTION
        if "staging" in reason_text:
            return EnvironmentType.STAGING
        if any(keyword in reason_text for keyword in ["ci/cd", "test", "jenkins"]):
            return EnvironmentType.TESTING
        if any(keyword in reason_text for keyword in ["development", "dev", "docker"]):
            return EnvironmentType.DEVELOPMENT

        return EnvironmentType.UNKNOWN

    def _check_environment_inconsistencies(
        self, detected_env: EnvironmentType, reasons: list[str]
    ) -> list[str]:
        inconsistencies = []

        env_var = ENVIRONMENT
        reason_text = " ".join(reasons).lower()

        if env_var == "production" and "development" in reason_text:
            inconsistencies.append(
                "Environment variable claims production but development indicators found"
            )

        if env_var == "development" and any(
            keyword in reason_text for keyword in ["kubernetes", "cloud"]
        ):
            inconsistencies.append(
                "Environment variable claims development but production deployment detected"
            )

        return inconsistencies

    def calculate_entropy(self, value: str) -> float:
        from ..security.crypto_utils import CryptoUtils

        return CryptoUtils.calculate_entropy(value)

    def validate_key_strength(self, key: str) -> tuple[bool, list[str]]:
        issues = []

        if not key:
            issues.append("Key is empty")
            return False, issues

        if key.lower() in self.WEAK_KEYS:
            issues.append("Using known weak/default key")

        if len(key) < 32:
            issues.append(f"Key too short: {len(key)} chars (minimum 32)")

        entropy = self.calculate_entropy(key)
        if entropy < 4.0:
            issues.append(f"Key has low entropy: {entropy:.2f} (minimum 4.0)")

        has_upper = any(c.isupper() for c in key)
        has_lower = any(c.islower() for c in key)
        has_digit = any(c.isdigit() for c in key)
        has_special = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in key)

        diversity_score = sum([has_upper, has_lower, has_digit, has_special])
        if diversity_score < 3:
            issues.append(f"Key lacks character diversity (score: {diversity_score}/4)")

        if re.search(r"(.)\1{7,}", key):
            issues.append("Key contains repeated character patterns")

        return len(issues) == 0, issues

    def _resolve_missing_environment_value(
        self, var_name: str, requirements: dict[str, Any], severity: ValidationSeverity
    ) -> str | EnvValidationResult:
        if requirements.get("required", False):
            return EnvValidationResult(
                variable_name=var_name,
                severity=severity,
                passed=False,
                message=f"Required environment variable {var_name} is not set",
                recommendation=f"Set {var_name} environment variable with a secure value",
            )
        default = requirements.get("default")
        if isinstance(default, str):
            return default
        if default is not None:
            return EnvValidationResult(
                variable_name=var_name,
                severity=severity,
                passed=False,
                message=f"{var_name} has a non-text default specification",
            )
        return EnvValidationResult(
            variable_name=var_name,
            severity=ValidationSeverity.LOW,
            passed=True,
            message=f"Optional variable {var_name} not set",
        )

    def validate_environment_variable(
        self, var_name: str, requirements: dict[str, Any]
    ) -> EnvValidationResult:
        value = os.getenv(var_name)
        severity = (
            ValidationSeverity.CRITICAL
            if requirements.get("security_critical")
            else ValidationSeverity.HIGH
        )

        using_default = not value
        if not value:
            resolved = self._resolve_missing_environment_value(
                var_name, requirements, severity
            )
            if isinstance(resolved, EnvValidationResult):
                return resolved
            value = resolved

        value_hash = hashlib.sha256(value.encode()).hexdigest()[:16]

        if "valid_values" in requirements:
            if value.lower() not in requirements["valid_values"]:
                return EnvValidationResult(
                    variable_name=var_name,
                    severity=severity,
                    passed=False,
                    message=f"{var_name} has invalid value",
                    recommendation=f"Set {var_name} to one of: {', '.join(requirements['valid_values'])}",
                    current_value_hash=value_hash,
                )

        if "min_length" in requirements:
            if len(value) < requirements["min_length"]:
                return EnvValidationResult(
                    variable_name=var_name,
                    severity=severity,
                    passed=False,
                    message=f"{var_name} is too short ({len(value)} chars, minimum {requirements['min_length']})",
                    recommendation=f"Generate a stronger {var_name} with at least {requirements['min_length']} characters",
                    current_value_hash=value_hash,
                )

        if requirements.get("entropy_required", False):
            secret_failure = self._validate_secret_strength(
                var_name, value, severity, value_hash
            )
            if secret_failure is not None:
                return secret_failure

        return EnvValidationResult(
            variable_name=var_name,
            severity=ValidationSeverity.INFO,
            passed=True,
            message=(
                f"{var_name} validation passed (using validated default)"
                if using_default
                else f"{var_name} validation passed"
            ),
            current_value_hash=value_hash,
        )

    def _validate_secret_strength(
        self, var_name: str, value: str, severity: ValidationSeverity, value_hash: str
    ) -> EnvValidationResult | None:
        from .env_validator import _detect_dev_fixture

        fixture_marker = _detect_dev_fixture(value)
        if fixture_marker:
            from ...core.config import IS_PRODUCTION

            if IS_PRODUCTION:
                return EnvValidationResult(
                    variable_name=var_name,
                    severity=ValidationSeverity.CRITICAL,
                    passed=False,
                    message=(
                        f"DEV FIXTURE LEAKED INTO PRODUCTION: {var_name} "
                        f"contains marker '{fixture_marker}'"
                    ),
                    recommendation=(
                        f"{var_name} carries a dev/test value. Production "
                        "secrets are generated by Stage 1 into "
                        "/etc/gadnet/config.env. Move dev fixtures to "
                        "dev/.env.local; the image build refuses api/.env "
                        "starting 2026-05-28."
                    ),
                    current_value_hash=value_hash,
                )

        is_strong, strength_issues = self.validate_key_strength(value)
        if not is_strong:
            return EnvValidationResult(
                variable_name=var_name,
                severity=severity,
                passed=False,
                message=f"{var_name} has weak cryptographic strength: {'; '.join(strength_issues)}",
                recommendation=f"Generate a cryptographically strong {var_name} using: openssl rand -hex 32",
                current_value_hash=value_hash,
            )
        return None

    def validate_all_variables(self) -> tuple[bool, list[EnvValidationResult]]:
        results = []
        overall_success = True

        env_detection = self.detect_environment_type()
        is_production = env_detection.detected_environment == EnvironmentType.PRODUCTION

        get_module_logger(__name__).info(
            f"Environment detected: {env_detection.detected_environment.value} "
            f"(confidence: {env_detection.confidence_score:.2f})"
        )

        for reason in env_detection.detection_reasons:
            get_module_logger(__name__).info(f"Detection reason: {reason}")

        for inconsistency in env_detection.inconsistencies:
            get_module_logger(__name__).warning(
                f"Environment inconsistency: {inconsistency}"
            )

        for var_name, requirements in self.REQUIRED_VARIABLES.items():
            if requirements.get("production_only", False) and not is_production:
                continue

            result = self.validate_environment_variable(var_name, requirements)
            results.append(result)

            if not result.passed:
                overall_success = False

        self.validation_results = results

        failed_critical = sum(
            1
            for r in results
            if not r.passed and r.severity == ValidationSeverity.CRITICAL
        )
        failed_high = sum(
            1 for r in results if not r.passed and r.severity == ValidationSeverity.HIGH
        )

        if failed_critical > 0:
            get_module_logger(__name__).critical(
                f"❌ CRITICAL: {failed_critical} critical environment validation failures"
            )
        if failed_high > 0:
            get_module_logger(__name__).error(
                f"⚠️ HIGH: {failed_high} high-priority environment validation failures"
            )

        if overall_success:
            get_module_logger(__name__).info(
                "✅ All environment variables validated successfully"
            )

        return overall_success, results

    def get_validation_summary(self) -> dict[str, Any]:
        if not self.validation_results:
            return {"error": "No validation results available"}

        results = self.validation_results
        env_detection = self.environment_detection

        severity_counts = {}
        for severity in ValidationSeverity:
            severity_counts[severity.value] = sum(
                1 for r in results if r.severity == severity and not r.passed
            )

        critical_failures = [
            r
            for r in results
            if not r.passed and r.severity == ValidationSeverity.CRITICAL
        ]
        high_failures = [
            r for r in results if not r.passed and r.severity == ValidationSeverity.HIGH
        ]

        is_production_ready = (
            len(critical_failures) == 0
            and len(high_failures) == 0
            and env_detection is not None
            and env_detection.detected_environment == EnvironmentType.PRODUCTION
            and env_detection.confidence_score > 0.7
        )

        return {
            "validation_timestamp": datetime.now(UTC).isoformat(),
            "environment_detection": {
                "detected_type": (
                    env_detection.detected_environment.value
                    if env_detection
                    else "unknown"
                ),
                "confidence_score": (
                    env_detection.confidence_score if env_detection else 0.0
                ),
                "detection_reasons": (
                    env_detection.detection_reasons if env_detection else []
                ),
                "inconsistencies": (
                    env_detection.inconsistencies if env_detection else []
                ),
            },
            "validation_results": {
                "total_variables_checked": len(results),
                "total_passed": sum(1 for r in results if r.passed),
                "total_failed": sum(1 for r in results if not r.passed),
                "severity_breakdown": severity_counts,
            },
            "critical_failures": [
                {
                    "variable": f.variable_name,
                    "message": f.message,
                    "recommendation": f.recommendation,
                }
                for f in critical_failures
            ],
            "high_priority_failures": [
                {
                    "variable": f.variable_name,
                    "message": f.message,
                    "recommendation": f.recommendation,
                }
                for f in high_failures
            ],
            "production_readiness": {
                "is_ready": is_production_ready,
                "blocking_issues": len(critical_failures) + len(high_failures),
                "confidence_score": (
                    env_detection.confidence_score if env_detection else 0.0
                ),
            },
            "security_status": {
                "encryption_keys_validated": sum(
                    1
                    for r in results
                    if r.passed and "encryption" in r.variable_name.lower()
                ),
                "weak_keys_detected": sum(
                    1
                    for r in results
                    if not r.passed and "weak" in (r.message or "").lower()
                ),
                "default_keys_detected": sum(
                    1
                    for r in results
                    if not r.passed and "default" in (r.message or "").lower()
                ),
            },
        }


enhanced_env_validator = EnhancedEnvironmentValidator()


def _get_basic_env_validator():
    try:
        from .env_validator import env_validator as _env_validator

        return _env_validator
    except ImportError:
        return None


def _get_basic_env_validator_class():
    try:
        from .env_validator import EnvironmentValidator as _EnvironmentValidator

        return _EnvironmentValidator
    except ImportError:
        return None


def __getattr__(name):
    if name == "env_validator":
        return _get_basic_env_validator()
    if name == "EnvironmentValidator":
        return _get_basic_env_validator_class()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "EnvironmentType",
    "ValidationSeverity",
    "EnvValidationResult",
    "EnvironmentDetectionResult",
    "EnhancedEnvironmentValidator",
    "EnvironmentValidator",
    "enhanced_env_validator",
    "env_validator",
]
