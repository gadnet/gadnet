#!/usr/bin/env python3

import os
import warnings

warnings.warn(
    "api.infrastructure.configuration.env_validator is deprecated. "
    "Import from api.infrastructure.configuration.enhanced_env_validator instead.",
    DeprecationWarning,
    stacklevel=2,
)
import ipaddress
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any

from ...core.config import IS_PRODUCTION, IS_TESTING
from ...infrastructure.logging.logger_factory import get_module_logger
from ..validation.validators.unified import validate_ip_address
from .environment_specs import build_environment_specs

_audit_silent_logger = get_module_logger(__name__)


_DEV_FIXTURE_MARKERS: tuple[str, ...] = (
    "_for_testing_",
    "/home/bravo/",
    "dev-redis-password",
    "_PLACEHOLDER",
)


def _is_sensitive_environment_variable(name: str) -> bool:
    return any(
        keyword in name.lower()
        for keyword in (
            "pepper",
            "secret",
            "key",
            "password",
            "token",
            "credential",
            "private",
            "salt",
        )
    )


def _detect_dev_fixture(value: str) -> str | None:
    for marker in _DEV_FIXTURE_MARKERS:
        if marker in value:
            return marker
    return None


class ValidationLevel(Enum):

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


@dataclass
class EnvValidationResult:

    variable: str
    level: ValidationLevel
    message: str
    current_value: str | None = None
    recommendation: str | None = None


class EnvironmentValidator:

    def __init__(self):
        self.results: list[EnvValidationResult] = []
        self._validation_completed = False
        self.is_production = IS_PRODUCTION
        self.is_testing = IS_TESTING
        self.critical_failures = []
        self.security_warnings = []
        self.env_specs = build_environment_specs()

    def validate_all(self) -> tuple[bool, list[EnvValidationResult]]:
        self._validation_completed = False
        self.results = []
        self.critical_failures = []

        get_module_logger(__name__).info("Starting environment variable validation...")

        for env_var, spec in self.env_specs.items():
            self._validate_variable(env_var, spec)

        self._check_unknown_variables()

        errors = [r for r in self.results if r.level == ValidationLevel.ERROR]
        warnings = [r for r in self.results if r.level == ValidationLevel.WARNING]

        is_valid = len(errors) == 0

        get_module_logger(__name__).info(
            f"Environment validation complete: {len(errors)} errors, {len(warnings)} warnings"
        )

        self._validation_completed = True
        return is_valid, self.results

    def _validate_variable(self, env_var: str, spec: dict[str, Any]):
        value = os.getenv(env_var)

        if spec.get("required", False) and not value:
            self._add_result(
                env_var,
                ValidationLevel.ERROR,
                f"Required environment variable '{env_var}' is not set",
                recommendation=f"Set {env_var} to configure {spec.get('description', 'this setting')}",
            )
            return

        if (
            self.is_production
            and spec.get("required_in_production", False)
            and not value
        ):
            self._add_critical_failure(
                env_var, f"CRITICAL: {env_var} required in production"
            )
            self._add_result(
                env_var,
                ValidationLevel.ERROR,
                f"Environment variable '{env_var}' is required in production",
                recommendation=f"Set {env_var} with a secure value for production deployment",
            )
            return

        if self.is_testing and spec.get("required_in_testing", False) and not value:
            self._add_result(
                env_var,
                ValidationLevel.ERROR,
                f"Environment variable '{env_var}' is required in testing",
                recommendation=f"Set {env_var} with a secure value for testing environment",
            )
            return

        if not value:
            default = spec.get("default")
            if default is None:
                return
            if not isinstance(default, str):
                self._add_result(
                    env_var,
                    ValidationLevel.ERROR,
                    f"Default specification for '{env_var}' must be text",
                )
                return
            value = default
            self._add_result(
                env_var,
                ValidationLevel.INFO,
                f"Using configured default for '{env_var}'",
            )

        self._validate_value_constraints(env_var, value, spec)

    def _validate_value_constraints(
        self, env_var: str, value: str, spec: dict[str, Any]
    ) -> None:
        current_value = value if len(value) <= 20 else f"{value[:20]}..."

        if "allowed_values" in spec:
            if value not in spec["allowed_values"]:
                self._add_result(
                    env_var,
                    ValidationLevel.ERROR,
                    f"Invalid value for '{env_var}'. Allowed: {spec['allowed_values']}",
                    current_value=current_value,
                    recommendation=f"Set {env_var} to one of: {', '.join(spec['allowed_values'])}",
                )
                return

        if "min_length" in spec and len(value) < spec["min_length"]:
            self._add_result(
                env_var,
                ValidationLevel.ERROR,
                f"Value for '{env_var}' is too short (minimum {spec['min_length']} characters)",
                current_value=f"length={len(value)}",
                recommendation=f"Increase {env_var} length to at least {spec['min_length']} characters",
            )
            return

        self._validate_secret_constraints(env_var, value, spec)

        if "type" in spec:
            type_valid = self._validate_type(value, spec["type"])
            if not type_valid:
                self._add_result(
                    env_var,
                    ValidationLevel.ERROR,
                    f"Invalid type for '{env_var}'. Expected: {spec['type']}",
                    current_value=current_value,
                    recommendation=f"Set {env_var} to a valid {spec['type']} value",
                )
                return

        self._validate_format_constraints(env_var, value, spec, current_value)

    def _validate_secret_constraints(
        self, env_var: str, value: str, spec: dict[str, Any]
    ) -> None:
        if spec.get("entropy_check", False):
            fixture_marker = _detect_dev_fixture(value)
            if fixture_marker and self.is_production:
                self._add_critical_failure(
                    env_var,
                    f"DEV FIXTURE LEAKED INTO PRODUCTION: contains '{fixture_marker}'",
                )
                self._add_result(
                    env_var,
                    ValidationLevel.ERROR,
                    f"DEV FIXTURE LEAKED INTO PRODUCTION: '{env_var}' contains marker '{fixture_marker}'",
                    recommendation=(
                        f"{env_var} carries a dev/test value. Production secrets "
                        "are generated by scripts/deployment/first-boot/lib/apps/"
                        "python-app.sh into /etc/gadnet/config.env. Move dev "
                        "fixtures to dev/.env.local; the image build refuses "
                        "api/.env starting 2026-05-28."
                    ),
                )

        if spec.get("entropy_check", False):
            entropy_result = self._check_entropy(value)
            min_entropy = 5.0 if self.is_production else 4.0
            if entropy_result < min_entropy:
                level = (
                    ValidationLevel.ERROR
                    if self.is_production
                    else ValidationLevel.WARNING
                )
                if self.is_production:
                    self._add_critical_failure(
                        env_var, f"Insufficient entropy: {entropy_result:.2f}"
                    )
                self._add_result(
                    env_var,
                    level,
                    f"{'CRITICAL: ' if self.is_production else ''}Low entropy detected for '{env_var}' (entropy: {entropy_result:.2f}, required: {min_entropy})",
                    recommendation=f"Generate a cryptographically secure random value for {env_var}",
                )

        if spec.get("complexity_check", False):
            complexity_issues = self._check_complexity(value)
            if complexity_issues:
                if self.is_production:
                    self._add_critical_failure(
                        env_var, f"Insufficient complexity: {complexity_issues}"
                    )
                self._add_result(
                    env_var,
                    (
                        ValidationLevel.ERROR
                        if self.is_production
                        else ValidationLevel.WARNING
                    ),
                    f"Complexity requirements not met for '{env_var}': {', '.join(complexity_issues)}",
                    recommendation=f"Use a value with uppercase, lowercase, numbers, and special characters for {env_var}",
                )

        if "forbidden_patterns" in spec:
            forbidden_found = self._check_forbidden_patterns(
                value, spec["forbidden_patterns"]
            )
            if forbidden_found:
                pattern_summary = (
                    "[REDACTED - sensitive]"
                    if _is_sensitive_environment_variable(env_var)
                    else ", ".join(forbidden_found)
                )
                if self.is_production:
                    self._add_critical_failure(
                        env_var, f"Contains forbidden patterns: {pattern_summary}"
                    )
                self._add_result(
                    env_var,
                    ValidationLevel.ERROR,
                    f"Value for '{env_var}' contains forbidden patterns: {pattern_summary}",
                    recommendation=f"Use a value that doesn't contain common words or patterns for {env_var}",
                )

    def _validate_format_constraints(
        self, env_var: str, value: str, spec: dict[str, Any], current_value: str
    ) -> None:
        if "range" in spec and spec.get("type") == "int":
            try:
                int_value = int(value)
                min_val, max_val = spec["range"]
                if not (min_val <= int_value <= max_val):
                    self._add_result(
                        env_var,
                        ValidationLevel.ERROR,
                        f"Value for '{env_var}' out of range [{min_val}, {max_val}]",
                        current_value=value,
                        recommendation=f"Set {env_var} to a value between {min_val} and {max_val}",
                    )
            except ValueError as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )

        if spec.get("ip_validation", False):
            allow_private = spec.get("allow_private_ip", False)
            is_localhost = (
                spec.get("allow_localhost", False) and value.casefold() == "localhost"
            )
            if not is_localhost and not validate_ip_address(
                value, allow_private=allow_private
            ):
                self._add_result(
                    env_var,
                    ValidationLevel.ERROR,
                    f"Invalid IP address for '{env_var}'",
                    current_value=current_value,
                    recommendation=f"Set {env_var} to a valid IP address",
                )

        if spec.get("network_list_validation", False):
            invalid_networks = self._validate_network_list(value)
            if invalid_networks:
                if _is_sensitive_environment_variable(env_var):
                    invalid_networks = ["[REDACTED - sensitive]"]
                self._add_result(
                    env_var,
                    ValidationLevel.ERROR,
                    f"Invalid networks in '{env_var}': {', '.join(invalid_networks)}",
                    current_value=current_value,
                    recommendation=f"Fix invalid network specifications in {env_var}",
                )

        if spec.get("url_validation", False):
            if not self._validate_url(value):
                self._add_result(
                    env_var,
                    ValidationLevel.ERROR,
                    f"Invalid URL for '{env_var}'",
                    current_value=current_value,
                    recommendation=f"Set {env_var} to a valid URL",
                )

        if spec.get("size_format_validation", False):
            if not self._validate_size_format(value):
                self._add_result(
                    env_var,
                    ValidationLevel.ERROR,
                    f"Invalid size format for '{env_var}' (expected format: 10MB, 50MB, 1GB, etc.)",
                    current_value=current_value,
                    recommendation=f"Set {env_var} to a valid size format (e.g., 10MB, 50MB, 1GB)",
                )

        if self.is_production and spec.get("production_warning", False):
            if value.lower() == "true":
                self._add_result(
                    env_var,
                    ValidationLevel.WARNING,
                    f"Debug setting '{env_var}' is enabled in production",
                    current_value=value,
                    recommendation=f"Disable {env_var} in production for security",
                )

    def _check_entropy(self, value: str) -> float:
        import math
        from collections import Counter

        if not value:
            return 0.0

        counts = Counter(value)
        length = len(value)

        entropy = 0.0
        for count in counts.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)

        return entropy

    def _validate_type(self, value: str, expected_type: str) -> bool:
        if expected_type == "int":
            try:
                int(value)
                return True
            except ValueError:
                return False
        elif expected_type == "float":
            try:
                float(value)
                return True
            except ValueError:
                return False
        elif expected_type == "bool":
            return value.lower() in ["true", "false", "1", "0", "yes", "no"]

        return True

    def _validate_network_list(self, value: str) -> list[str]:
        invalid_networks = []

        for network in value.split(","):
            network = network.strip()
            if not network:
                continue

            try:
                ipaddress.ip_network(network, strict=False)
            except ValueError:
                invalid_networks.append(network)

        return invalid_networks

    def _validate_url(self, value: str) -> bool:
        url_pattern = re.compile(
            r"^https?://"
            r"(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,6}\.?|"
            r"localhost|"
            r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
            r"(?::\d+)?"
            r"(?:/?|[/?]\S+)$",
            re.IGNORECASE,
        )

        return bool(url_pattern.match(value))

    def _validate_size_format(self, value: str) -> bool:
        size_pattern = re.compile(r"^\d+(?:\.\d+)?(?:KB|MB|GB|TB)$", re.IGNORECASE)
        return bool(size_pattern.match(value))

    def _check_unknown_variables(self):
        known_vars = set(self.env_specs.keys())
        zt_vars = {k for k in os.environ.keys() if k.startswith("ZT_")}
        unknown_vars = zt_vars - known_vars

        for var in unknown_vars:
            is_sensitive = _is_sensitive_environment_variable(var)

            if is_sensitive:
                display_value = "[REDACTED - sensitive]"
            else:
                raw_value = os.getenv(var, "")
                display_value = (
                    raw_value[:20] + "..." if len(raw_value) > 20 else raw_value
                )

            self._add_result(
                var,
                ValidationLevel.WARNING,
                f"Unknown environment variable '{var}' detected",
                current_value=display_value,
                recommendation="Remove if not needed or add to configuration specification",
            )

    def _add_result(
        self,
        variable: str,
        level: ValidationLevel,
        message: str,
        current_value: str | None = None,
        recommendation: str | None = None,
    ):
        if current_value is not None and _is_sensitive_environment_variable(variable):
            current_value = "[REDACTED - sensitive]"
        result = EnvValidationResult(
            variable=variable,
            level=level,
            message=message,
            current_value=current_value,
            recommendation=recommendation,
        )
        self.results.append(result)

        log_level = {
            ValidationLevel.ERROR: get_module_logger(__name__).error,
            ValidationLevel.WARNING: get_module_logger(__name__).warning,
            ValidationLevel.INFO: get_module_logger(__name__).info,
        }[level]

        log_message = f"ENV Validation [{level.value.upper()}] {variable}: {message}"
        if current_value:
            log_message += f" (current: {current_value})"
        if recommendation:
            log_message += f" | Recommendation: {recommendation}"

        log_level(log_message)

    def _add_critical_failure(self, variable: str, message: str):
        self.critical_failures.append(
            {
                "variable": variable,
                "message": message,
                "timestamp": os.environ.get("TIMESTAMP", "unknown"),
            }
        )

    def _check_complexity(self, value: str) -> list[str]:
        from ...core.config import _get_system_value

        issues = []

        if _get_system_value("PASSWORD_REQUIRE_UPPER", True, bool):
            if not any(c.isupper() for c in value):
                issues.append("missing uppercase letters")
        if _get_system_value("PASSWORD_REQUIRE_LOWER", True, bool):
            if not any(c.islower() for c in value):
                issues.append("missing lowercase letters")
        if _get_system_value("PASSWORD_REQUIRE_DIGIT", True, bool):
            if not any(c.isdigit() for c in value):
                issues.append("missing numbers")
        if _get_system_value("PASSWORD_REQUIRE_SPECIAL", True, bool):
            if not any(not c.isalnum() for c in value):
                issues.append("missing special characters")

        return issues

    def _check_forbidden_patterns(self, value: str, forbidden: list[str]) -> list[str]:
        import re

        value_lower = value.lower()
        found_patterns = []

        for pattern in forbidden:
            pattern_regex = r"\b" + re.escape(pattern.lower()) + r"\b"
            if re.search(pattern_regex, value_lower):
                found_patterns.append(pattern)

        return found_patterns

    def get_validation_summary(self) -> dict[str, Any]:
        errors = [r for r in self.results if r.level == ValidationLevel.ERROR]
        warnings = [r for r in self.results if r.level == ValidationLevel.WARNING]
        info = [r for r in self.results if r.level == ValidationLevel.INFO]

        return {
            "environment": (
                "production"
                if self.is_production
                else ("testing" if self.is_testing else "development")
            ),
            "total_variables_checked": len(self.env_specs),
            "errors": len(errors),
            "warnings": len(warnings),
            "info": len(info),
            "is_valid": self._validation_completed
            and len(errors) == 0
            and len(self.critical_failures) == 0,
            "security_compliant": self._validation_completed
            and len(self.critical_failures) == 0,
            "critical_failures": len(self.critical_failures),
            "critical_issues": [
                {
                    "variable": r.variable,
                    "message": r.message,
                    "recommendation": r.recommendation,
                }
                for r in errors
            ],
            "security_failures": self.critical_failures,
            "recommendations": [
                {
                    "variable": r.variable,
                    "message": r.message,
                    "recommendation": r.recommendation,
                }
                for r in warnings
            ],
            "deployment_readiness": self._assess_deployment_readiness(),
        }

    def _assess_deployment_readiness(self) -> dict[str, Any]:
        errors = len([r for r in self.results if r.level == ValidationLevel.ERROR])
        critical_failures = len(self.critical_failures)

        if critical_failures > 0:
            status = "BLOCKED"
            reason = f"{critical_failures} critical security failures must be resolved"
        elif errors > 0:
            status = "NOT_READY"
            reason = f"{errors} configuration errors must be fixed"
        elif not self._validation_completed:
            status = "NOT_READY"
            reason = "Environment validation has not completed"
        elif self.is_production and not self._validate_production_requirements():
            status = "PRODUCTION_NOT_READY"
            reason = "Production-specific requirements not met"
        else:
            status = "READY"
            reason = "All validation checks passed"

        return {
            "status": status,
            "reason": reason,
            "can_deploy": status == "READY",
            "blocking_issues": critical_failures + errors,
        }

    def _validate_production_requirements(self) -> bool:
        if not self.is_production:
            return True

        critical_vars = [
            "JWT_SECRET_KEY",
            "ENCRYPTION_KEY",
            "ZT_FILE_ENCRYPTION_KEY",
            "ZT_FILE_STORAGE_SALT",
            "ZT_BACKUP_ENCRYPTION_KEY",
            "API_SECRET_KEY",
        ]
        for var in critical_vars:
            value = os.getenv(var)
            if not value or len(value) < 32:
                return False

            entropy = self._check_entropy(value)
            if entropy < 5.0:
                return False

        return True


env_validator = EnvironmentValidator()
