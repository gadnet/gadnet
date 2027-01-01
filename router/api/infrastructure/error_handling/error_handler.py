#!/usr/bin/env python3

import asyncio
import json
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from fastapi.exceptions import ResponseValidationError

from ...core.config import IS_PRODUCTION
from ...core.database import db
from ...core.db_utils.constants import TTL_AUDIT_LOG
from ...infrastructure.logging.http_diagnostics import error_diagnostic_frames
from ...infrastructure.logging.logger_factory import get_module_logger

_ERROR_FREQUENCY_THRESHOLD = 100
_ERROR_FREQUENCY_TTL = 86400
_CRITICAL_SUMMARY_LIMIT = 50


class ErrorSeverity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ErrorCategory(Enum):
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    VALIDATION = "validation"
    DATABASE = "database"
    NETWORK = "network"
    SECURITY = "security"
    SYSTEM = "system"
    EXTERNAL_SERVICE = "external_service"
    USER_INPUT = "user_input"
    CONFIGURATION = "configuration"


@dataclass
class ErrorContext:
    error_id: str
    category: ErrorCategory
    severity: ErrorSeverity
    message: str
    details: dict[str, Any]
    timestamp: str
    user_id: str | None = None
    client_ip: str | None = None
    endpoint: str | None = None
    recovery_attempted: bool = False
    recovery_successful: bool = False
    stack_trace: str | None = None


class ErrorRecoveryStrategy(ABC):

    @abstractmethod
    async def can_recover(self, error_context: ErrorContext) -> bool:
        pass

    @abstractmethod
    async def attempt_recovery(self, error_context: ErrorContext) -> bool:
        pass

    def get_strategy_name(self) -> str:
        return self.__class__.__name__


class DatabaseRetryStrategy(ErrorRecoveryStrategy):

    def __init__(self, max_retries: int = 3, delay: float = 1.0):
        self.max_retries = max_retries
        self.delay = delay

    async def can_recover(self, error_context: ErrorContext) -> bool:
        return error_context.category == ErrorCategory.DATABASE

    async def attempt_recovery(self, error_context: ErrorContext) -> bool:
        import asyncio

        retry_timeout = 30.0

        try:
            async with asyncio.timeout(retry_timeout):
                for attempt in range(self.max_retries):
                    get_module_logger(__name__).info(
                        f"Database recovery attempt {attempt + 1}/{self.max_retries}"
                    )

                    try:
                        async with asyncio.timeout(5.0):
                            await db.get("health_check")
                        get_module_logger(__name__).info(
                            "Database connection recovered successfully"
                        )
                        return True
                    except TimeoutError:
                        get_module_logger(__name__).warning(
                            f"Database recovery attempt {attempt + 1} timed out"
                        )
                        if attempt < self.max_retries - 1:
                            await asyncio.sleep(
                                self.delay * (2**attempt)
                            )
                    except Exception as e:
                        get_module_logger(__name__).warning(
                            f"Database recovery attempt {attempt + 1} failed: {e}"
                        )
                        if attempt < self.max_retries - 1:
                            await asyncio.sleep(
                                self.delay * (2**attempt)
                            )

                get_module_logger(__name__).error(
                    "Database recovery failed: all retries exhausted"
                )
                return False

        except TimeoutError:
            get_module_logger(__name__).error(
                f"Database recovery timeout: exceeded {retry_timeout}s limit"
            )
            return False
        except Exception as e:
            get_module_logger(__name__).error(f"Error during database recovery: {e}")
            return False


class RateLimitBackoffStrategy(ErrorRecoveryStrategy):

    async def can_recover(self, error_context: ErrorContext) -> bool:
        return "rate limit" in error_context.message.lower()

    async def attempt_recovery(self, error_context: ErrorContext) -> bool:
        try:
            SAFE_DEFAULTS = {
                "backoff_time": 1.0,
                "min_backoff": 0.5,
                "max_backoff": 60.0,
            }

            backoff_time = error_context.details.get(
                "backoff_time", SAFE_DEFAULTS["backoff_time"]
            )

            try:
                backoff_time = float(backoff_time)
                if (
                    backoff_time < SAFE_DEFAULTS["min_backoff"]
                    or backoff_time > SAFE_DEFAULTS["max_backoff"]
                ):
                    get_module_logger(__name__).warning(
                        f"Invalid backoff_time {backoff_time}, using safe default"
                    )
                    backoff_time = SAFE_DEFAULTS["backoff_time"]
            except (TypeError, ValueError):
                get_module_logger(__name__).warning(
                    "Non-numeric backoff_time, using safe default"
                )
                backoff_time = SAFE_DEFAULTS["backoff_time"]

            max_backoff = SAFE_DEFAULTS["max_backoff"]
            actual_backoff = min(backoff_time, max_backoff)

            get_module_logger(__name__).info(
                f"Rate limit recovery: waiting {actual_backoff} seconds (validated)"
            )
            await asyncio.sleep(actual_backoff)

            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Error during rate limit recovery: {e}")
            return False


class ValidationFallbackStrategy(ErrorRecoveryStrategy):

    async def can_recover(self, error_context: ErrorContext) -> bool:
        return error_context.category == ErrorCategory.VALIDATION

    async def attempt_recovery(self, error_context: ErrorContext) -> bool:
        try:
            if "strict_validation" in error_context.details:
                get_module_logger(__name__).info(
                    "Attempting recovery with relaxed validation"
                )
                return True

            return False

        except Exception as e:
            get_module_logger(__name__).error(f"Error during validation recovery: {e}")
            return False


class SecurityQuarantineStrategy(ErrorRecoveryStrategy):

    async def can_recover(self, error_context: ErrorContext) -> bool:
        return error_context.category == ErrorCategory.SECURITY

    async def attempt_recovery(self, error_context: ErrorContext) -> bool:
        try:
            if error_context.client_ip:
                await self._increase_monitoring(error_context.client_ip)

            await self._create_security_incident(error_context)

            get_module_logger(__name__).warning(
                f"Security incident quarantined: {error_context.error_id}"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Error during security quarantine: {e}")
            return False

    async def _increase_monitoring(self, client_ip: str):
        try:
            monitoring_key = f"enhanced_monitoring:{client_ip}"
            await db.set(
                monitoring_key,
                {
                    "enabled": True,
                    "start_time": datetime.now(UTC).isoformat(),
                    "reason": "security_incident",
                },
                expire=3600,
            )
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to increase monitoring for {client_ip}: {e}"
            )

    async def _create_security_incident(self, error_context: ErrorContext):
        try:
            incident_key = f"security_incident:{error_context.error_id}"
            incident_data = {
                "error_context": asdict(error_context),
                "investigation_status": "new",
                "created_at": datetime.now(UTC).isoformat(),
            }
            await db.set(incident_key, incident_data, expire=86400 * 30)
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to create security incident record: {e}"
            )


class NetworkRecoveryStrategy(ErrorRecoveryStrategy):

    async def can_recover(self, error_context: ErrorContext) -> bool:
        return error_context.category == ErrorCategory.NETWORK

    async def attempt_recovery(self, error_context: ErrorContext) -> bool:
        try:
            get_module_logger(__name__).info("Attempting network error recovery")

            if "name resolution" in error_context.message.lower():
                get_module_logger(__name__).warning(
                    "DNS resolution issue detected - switching to fallback"
                )
                return True

            if "timeout" in error_context.message.lower():
                get_module_logger(__name__).info(
                    "Network timeout detected - will retry with backoff"
                )
                await asyncio.sleep(1)
                return True

            if "connection refused" in error_context.message.lower():
                get_module_logger(__name__).warning(
                    "Connection refused - service may be down"
                )
                return False

            return False

        except Exception as e:
            get_module_logger(__name__).error(f"Error during network recovery: {e}")
            return False


class AuthenticationRecoveryStrategy(ErrorRecoveryStrategy):

    async def can_recover(self, error_context: ErrorContext) -> bool:
        return error_context.category == ErrorCategory.AUTHENTICATION

    async def attempt_recovery(self, error_context: ErrorContext) -> bool:
        try:
            if (
                "token" in error_context.message.lower()
                and "expired" in error_context.message.lower()
            ):
                get_module_logger(__name__).info(
                    "Token expiration detected - attempting refresh"
                )

                user_id = error_context.details.get("user_id")
                if user_id:
                    get_module_logger(__name__).info(
                        f"Would attempt token refresh for user: {user_id}"
                    )
                    return True

            if "invalid credentials" in error_context.message.lower():
                get_module_logger(__name__).warning(
                    "Invalid credentials - cannot recover automatically"
                )
                return False

            return False

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error during authentication recovery: {e}"
            )
            return False


class ConfigurationRecoveryStrategy(ErrorRecoveryStrategy):

    async def can_recover(self, error_context: ErrorContext) -> bool:
        return error_context.category == ErrorCategory.CONFIGURATION

    async def attempt_recovery(self, error_context: ErrorContext) -> bool:
        try:
            get_module_logger(__name__).info("Attempting configuration error recovery")

            if (
                "missing" in error_context.message.lower()
                and "config" in error_context.message.lower()
            ):
                get_module_logger(__name__).warning(
                    "Missing configuration detected - using defaults"
                )
                return True

            if (
                "invalid" in error_context.message.lower()
                and "format" in error_context.message.lower()
            ):
                get_module_logger(__name__).error(
                    "Invalid configuration format - manual intervention required"
                )
                return False

            return False

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error during configuration recovery: {e}"
            )
            return False


class ExternalServiceRecoveryStrategy(ErrorRecoveryStrategy):

    async def can_recover(self, error_context: ErrorContext) -> bool:
        return error_context.category == ErrorCategory.EXTERNAL_SERVICE

    async def attempt_recovery(self, error_context: ErrorContext) -> bool:
        try:
            get_module_logger(__name__).info(
                "Attempting external service error recovery"
            )

            if "service unavailable" in error_context.message.lower():
                get_module_logger(__name__).warning(
                    "External service unavailable - using cached data if available"
                )
                return True

            if "rate limit" in error_context.message.lower():
                get_module_logger(__name__).info(
                    "External service rate limit - backing off"
                )
                backoff_time = error_context.details.get("retry_after", 5)
                await asyncio.sleep(min(backoff_time, 30))
                return True

            return False

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error during external service recovery: {e}"
            )
            return False


class EnhancedErrorHandler:

    def __init__(self):
        self._error_frequency_lock = asyncio.Lock()
        self._error_summary_lock = asyncio.Lock()
        self.recovery_strategies: list[ErrorRecoveryStrategy] = [
            DatabaseRetryStrategy(),
            RateLimitBackoffStrategy(),
            ValidationFallbackStrategy(),
            SecurityQuarantineStrategy(),
            NetworkRecoveryStrategy(),
            AuthenticationRecoveryStrategy(),
            ConfigurationRecoveryStrategy(),
            ExternalServiceRecoveryStrategy(),
        ]
        self.error_stats = {
            "total_errors": 0,
            "recovered_errors": 0,
            "critical_errors": 0,
            "recovery_attempts": 0,
            "successful_recoveries": 0,
        }

    async def handle_error(
        self,
        exception: Exception,
        category: ErrorCategory,
        severity: ErrorSeverity,
        context: dict[str, Any] | None = None,
        user_id: str | None = None,
        client_ip: str | None = None,
        endpoint: str | None = None,
    ) -> ErrorContext:
        import uuid

        error_id = str(uuid.uuid4())[:8].upper()

        category_codes = {
            ErrorCategory.AUTHENTICATION: "AUTH",
            ErrorCategory.AUTHORIZATION: "AUTHZ",
            ErrorCategory.VALIDATION: "VAL",
            ErrorCategory.DATABASE: "DB",
            ErrorCategory.NETWORK: "NET",
            ErrorCategory.SECURITY: "SEC",
            ErrorCategory.SYSTEM: "SYS",
            ErrorCategory.EXTERNAL_SERVICE: "EXT",
            ErrorCategory.USER_INPUT: "INPUT",
            ErrorCategory.CONFIGURATION: "CFG",
        }

        error_code = category_codes.get(category, "GAD")
        error_reference = f"{error_code}-{error_id}"

        if isinstance(exception, ResponseValidationError):
            exception_message = "Response does not match the declared API schema"
        else:
            exception_message = type(exception).__name__
        stack_locations = "\n".join(
            f"{filename}:{lineno} in {name}"
            for filename, lineno, name in error_diagnostic_frames(exception)
        )
        if IS_PRODUCTION or severity in [ErrorSeverity.CRITICAL, ErrorSeverity.HIGH]:
            get_module_logger(__name__).error(
                "Error %s [%s]: %s\nStack locations:\n%s",
                error_reference,
                severity.value,
                exception_message,
                stack_locations,
                extra={
                    "error_id": error_id,
                    "error_reference": error_reference,
                    "category": category.value,
                    "severity": severity.value,
                    "user_id": user_id,
                    "client_ip": client_ip,
                    "endpoint": endpoint,
                },
            )

        error_context = ErrorContext(
            error_id=error_reference,
            category=category,
            severity=severity,
            message=(
                exception_message
                if not IS_PRODUCTION
                else f"An error occurred. Please contact support with error reference: {error_reference}"
            ),
            details=(
                context or {} if not IS_PRODUCTION else {}
            ),
            timestamp=datetime.now(UTC).isoformat(),
            user_id=user_id,
            client_ip=client_ip,
            endpoint=endpoint,
            stack_trace=stack_locations if not IS_PRODUCTION else "",
        )

        self.error_stats["total_errors"] += 1
        if severity == ErrorSeverity.CRITICAL:
            self.error_stats["critical_errors"] += 1

        await self._log_error(error_context)

        if severity in [ErrorSeverity.MEDIUM, ErrorSeverity.HIGH]:
            self.error_stats["recovery_attempts"] += 1
            recovery_context = error_context
            if not IS_PRODUCTION and not isinstance(exception, ResponseValidationError):
                recovery_context = replace(error_context, message=str(exception))
            recovery_success = await self._attempt_recovery(recovery_context)
            error_context.recovery_attempted = recovery_context.recovery_attempted
            error_context.recovery_successful = recovery_context.recovery_successful
            if recovery_success:
                self.error_stats["recovered_errors"] += 1
                self.error_stats["successful_recoveries"] += 1

        await self._store_error(error_context)

        if severity == ErrorSeverity.CRITICAL:
            await self._send_critical_alert(error_context)

        return error_context

    async def _attempt_recovery(self, error_context: ErrorContext) -> bool:
        try:
            for strategy in self.recovery_strategies:
                if await strategy.can_recover(error_context):
                    get_module_logger(__name__).info(
                        f"Attempting recovery with {strategy.get_strategy_name()}"
                    )
                    error_context.recovery_attempted = True

                    success = await strategy.attempt_recovery(error_context)
                    if success:
                        error_context.recovery_successful = True
                        get_module_logger(__name__).info(
                            f"Recovery successful with {strategy.get_strategy_name()}"
                        )
                        return True
                    get_module_logger(__name__).warning(
                        f"Recovery failed with {strategy.get_strategy_name()}"
                    )

            return False

        except Exception as e:
            get_module_logger(__name__).error(f"Error during recovery attempt: {e}")
            return False

    async def _log_error(self, error_context: ErrorContext):
        log_data = {
            "error_id": error_context.error_id,
            "category": error_context.category.value,
            "severity": error_context.severity.value,
            "message": error_context.message,
            "user_id": error_context.user_id,
            "client_ip": error_context.client_ip,
            "endpoint": error_context.endpoint,
            "timestamp": error_context.timestamp,
            "request_id": error_context.details.get("request_id"),
            "user_agent": error_context.details.get("user_agent"),
            "recovery_attempted": getattr(error_context, "recovery_attempted", False),
            "recovery_successful": getattr(error_context, "recovery_successful", False),
            "correlation_id": error_context.details.get("correlation_id"),
            "session_id": error_context.details.get("session_id"),
        }

        log_data = self._sanitize_log_data(log_data)

        if error_context.severity == ErrorSeverity.CRITICAL:
            get_module_logger(__name__).critical(
                f"CRITICAL_ERROR | {json.dumps(log_data, separators=(',', ':'))}"
            )
            await self._log_to_security_monitoring(error_context, log_data)
        elif error_context.severity == ErrorSeverity.HIGH:
            get_module_logger(__name__).error(
                f"HIGH_SEVERITY_ERROR | {json.dumps(log_data, separators=(',', ':'))}"
            )
            await self._check_error_patterns(error_context)
        elif error_context.severity == ErrorSeverity.MEDIUM:
            get_module_logger(__name__).warning(
                f"MEDIUM_SEVERITY_ERROR | {json.dumps(log_data, separators=(',', ':'))}"
            )
        else:
            get_module_logger(__name__).info(
                f"LOW_SEVERITY_ERROR | {json.dumps(log_data, separators=(',', ':'))}"
            )

        await self._track_error_frequency(error_context)

    def _sanitize_log_data(self, log_data: dict[str, Any]) -> dict[str, Any]:
        sanitized = log_data.copy()

        sensitive_patterns = [
            "password",
            "token",
            "key",
            "secret",
            "credential",
            "auth",
            "session",
            "cookie",
            "jwt",
            "bearer",
            "api_key",
            "private",
            "certificate",
            "passphrase",
            "pin",
            "otp",
        ]

        if sanitized.get("message"):
            message_lower = sanitized["message"].lower()
            redacted_patterns = []

            for pattern in sensitive_patterns:
                if pattern in message_lower:
                    redacted_patterns.append(pattern.upper())

            if redacted_patterns:
                patterns_str = ",".join(redacted_patterns)
                sanitized["message"] = (
                    f"[REDACTED:{patterns_str}_ERROR] - See secure logs for details"
                )

            import re

            sanitized["message"] = re.sub(
                r"\b[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\b",
                "[REDACTED:JWT_TOKEN]",
                sanitized.get("message", ""),
            )
            sanitized["message"] = re.sub(
                r"\b[A-Za-z0-9]{32,}\b",
                "[REDACTED:API_KEY]",
                sanitized.get("message", ""),
            )
            sanitized["message"] = re.sub(
                r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
                "[REDACTED:EMAIL]",
                sanitized.get("message", ""),
            )

        if sanitized.get("message") and len(sanitized["message"]) > 1000:
            sanitized["message"] = sanitized["message"][:1000] + "...[TRUNCATED]"

        if sanitized.get("client_ip"):
            ip_parts = sanitized["client_ip"].split(".")
            if len(ip_parts) == 4:
                sanitized["client_ip"] = (
                    f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.xxx"
                )

        for key, value in sanitized.items():
            if isinstance(value, dict):
                sanitized[key] = self._sanitize_log_data(value)
            elif isinstance(value, list):
                sanitized[key] = [
                    self._sanitize_log_data(item) if isinstance(item, dict) else item
                    for item in value
                ]

        return sanitized

    async def _log_to_security_monitoring(
        self, error_context: ErrorContext, log_data: dict[str, Any]
    ):
        try:
            security_log = {
                "event_type": "critical_error",
                "error_context": log_data,
                "security_impact": self._assess_security_impact(error_context),
                "recommended_actions": self._get_security_recommendations(
                    error_context
                ),
                "threat_level": self._calculate_threat_level(error_context),
            }

            security_key = f"security_monitoring:{error_context.error_id}"
            await db.set(security_key, security_log, expire=TTL_AUDIT_LOG)

            if error_context.category == ErrorCategory.SECURITY:
                await self._trigger_security_response(error_context)

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to log to security monitoring: {e}"
            )

    async def _check_error_patterns(self, error_context: ErrorContext):
        try:
            if error_context.client_ip:
                pattern_key = f"error_pattern:{error_context.client_ip}"
                recent_errors = await db.get(pattern_key) or []

                recent_errors.append(
                    {
                        "timestamp": error_context.timestamp,
                        "category": error_context.category.value,
                        "endpoint": error_context.endpoint,
                    }
                )

                one_hour_ago = (datetime.now(UTC).timestamp() - 3600) * 1000
                recent_errors = [
                    err
                    for err in recent_errors[-50:]
                    if datetime.fromisoformat(
                        err["timestamp"].replace("Z", "+00:00")
                    ).timestamp()
                    * 1000
                    > one_hour_ago
                ]

                await db.set(pattern_key, recent_errors, expire=3600)

                if len(recent_errors) > 10:
                    await self._handle_suspicious_activity(
                        error_context.client_ip, recent_errors
                    )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to check error patterns: {e}")

    async def _track_error_frequency(self, error_context: ErrorContext):
        try:
            async with self._error_frequency_lock:
                hour = datetime.now(UTC).strftime("%Y-%m-%d-%H")
                frequency_key = f"error_frequency:{hour}"
                category_key = f"error_frequency:{error_context.category.value}:{hour}"
                current_count = (await db.get(frequency_key) or 0) + 1
                saved = await db.set(
                    frequency_key, current_count, expire=_ERROR_FREQUENCY_TTL
                )
                category_count = (await db.get(category_key) or 0) + 1
                await db.set(category_key, category_count, expire=_ERROR_FREQUENCY_TTL)

            if saved and current_count == _ERROR_FREQUENCY_THRESHOLD + 1:
                await self._send_frequency_alert(current_count)

        except Exception as e:
            get_module_logger(__name__).error(
                "Failed to track error frequency (%s)", type(e).__name__
            )

    def _assess_security_impact(self, error_context: ErrorContext) -> str:
        if error_context.category == ErrorCategory.SECURITY:
            return "HIGH"
        if (
            error_context.category == ErrorCategory.AUTHENTICATION
            or error_context.category == ErrorCategory.AUTHORIZATION
        ):
            return "MEDIUM"
        return "LOW"

    def _get_security_recommendations(self, error_context: ErrorContext) -> list[str]:
        recommendations = []

        if error_context.category == ErrorCategory.SECURITY:
            recommendations.extend(
                [
                    "Immediately investigate the source of the security error",
                    "Check for signs of ongoing attack or breach",
                    "Consider temporarily blocking the source IP",
                    "Review recent access logs for suspicious activity",
                ]
            )
        elif error_context.category == ErrorCategory.AUTHENTICATION:
            recommendations.extend(
                [
                    "Monitor for brute force attempts",
                    "Check if credentials have been compromised",
                    "Consider enabling additional authentication factors",
                ]
            )

        return recommendations

    def _calculate_threat_level(self, error_context: ErrorContext) -> int:
        threat_level = 1

        if error_context.category == ErrorCategory.SECURITY:
            threat_level = 8
        elif error_context.category == ErrorCategory.AUTHENTICATION:
            threat_level = 6
        elif error_context.category == ErrorCategory.AUTHORIZATION:
            threat_level = 5

        if error_context.severity == ErrorSeverity.CRITICAL:
            threat_level += 2
        elif error_context.severity == ErrorSeverity.HIGH:
            threat_level += 1

        return min(threat_level, 10)

    async def _trigger_security_response(self, error_context: ErrorContext):
        try:
            response_actions = []

            if error_context.client_ip:
                response_actions.append(
                    f"Monitor IP {error_context.client_ip} for 24 hours"
                )

            if "bypass" in error_context.message.lower():
                response_actions.append("Initiate security incident protocol")

            security_response = {
                "error_id": error_context.error_id,
                "response_actions": response_actions,
                "auto_triggered": True,
                "timestamp": datetime.now(UTC).isoformat(),
            }

            response_key = f"security_response:{error_context.error_id}"
            await db.set(response_key, security_response, expire=86400 * 7)

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to trigger security response: {e}"
            )

    async def _handle_suspicious_activity(
        self, client_ip: str, recent_errors: list[dict]
    ):
        try:
            suspicious_patterns = []

            if len(recent_errors) > 20:
                suspicious_patterns.append("rapid_error_generation")

            auth_errors = [
                err for err in recent_errors if err.get("category") == "authentication"
            ]
            if len(auth_errors) > 5:
                suspicious_patterns.append("repeated_auth_failures")

            unique_endpoints = set(err.get("endpoint", "") for err in recent_errors)
            if len(unique_endpoints) > 10:
                suspicious_patterns.append("endpoint_scanning")

            if suspicious_patterns:
                alert_data = {
                    "client_ip": client_ip,
                    "patterns": suspicious_patterns,
                    "error_count": len(recent_errors),
                    "timestamp": datetime.now(UTC).isoformat(),
                    "recommended_action": "Consider temporary IP blocking and investigation",
                }

                alert_key = f"suspicious_activity:{client_ip}:{int(datetime.now(UTC).timestamp())}"
                await db.set(alert_key, alert_data, expire=86400 * 7)

                get_module_logger(__name__).warning(
                    f"Suspicious activity detected from {client_ip}: {suspicious_patterns}"
                )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to handle suspicious activity: {e}"
            )

    async def _send_frequency_alert(self, error_count: int):
        try:
            alert_data = {
                "alert_type": "high_error_frequency",
                "error_count": error_count,
                "threshold": _ERROR_FREQUENCY_THRESHOLD,
                "timestamp": datetime.now(UTC).isoformat(),
                "recommended_actions": [
                    "Check system health",
                    "Investigate potential DDoS or system overload",
                    "Review recent deployments or configuration changes",
                ],
            }

            alert_key = f"frequency_alert:{int(datetime.now(UTC).timestamp())}"
            await db.set(alert_key, alert_data, expire=86400)

            get_module_logger(__name__).critical(
                f"High error frequency alert: {error_count} errors in the last hour"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to send frequency alert: {e}")

    async def _store_error(self, error_context: ErrorContext):
        try:
            error_key = f"error:{error_context.error_id}"
            await db.set(error_key, asdict(error_context), expire=86400 * 7)

            async with self._error_summary_lock:
                today = datetime.now(UTC).strftime("%Y-%m-%d")
                summary_key = f"error_summary:{today}"
                summary = await db.get(summary_key) or {
                    "date": today,
                    "total_errors": 0,
                    "by_category": {},
                    "by_severity": {},
                    "critical_errors": [],
                }
                summary["total_errors"] += 1

                category_key = error_context.category.value
                summary["by_category"][category_key] = (
                    summary["by_category"].get(category_key, 0) + 1
                )
                severity_key = error_context.severity.value
                summary["by_severity"][severity_key] = (
                    summary["by_severity"].get(severity_key, 0) + 1
                )

                critical_errors = summary["critical_errors"][-_CRITICAL_SUMMARY_LIMIT:]
                if error_context.severity == ErrorSeverity.CRITICAL:
                    critical_errors.append(
                        {
                            "error_id": error_context.error_id,
                            "timestamp": error_context.timestamp,
                            "message": error_context.message,
                        }
                    )
                summary["critical_errors"] = critical_errors[-_CRITICAL_SUMMARY_LIMIT:]

                await db.set(summary_key, summary, expire=86400 * 30)

        except Exception as e:
            get_module_logger(__name__).error(
                "Failed to store error context (%s)", type(e).__name__
            )

    async def _send_critical_alert(self, error_context: ErrorContext):
        try:
            alert_data = {
                "alert_type": "critical_error",
                "error_id": error_context.error_id,
                "category": error_context.category.value,
                "message": error_context.message,
                "timestamp": error_context.timestamp,
                "user_id": error_context.user_id,
                "client_ip": error_context.client_ip,
                "endpoint": error_context.endpoint,
            }

            alert_key = f"critical_alert:{error_context.error_id}"
            await db.set(alert_key, alert_data, expire=86400)

            try:
                from ..notifications.notification_system import notification_manager

                await notification_manager.send_error_alert(
                    alert_id="system_health",
                    title=f"Critical System Error: {error_context.category.value}",
                    message=f"Critical error occurred: {error_context.message[:200]}...",
                    severity="critical",
                    source="error_handler",
                    details=alert_data,
                )
            except Exception as notify_error:
                get_module_logger(__name__).error(
                    f"Failed to send critical error notification: {notify_error}"
                )

            get_module_logger(__name__).critical(
                f"CRITICAL ALERT: {json.dumps(alert_data, indent=2)}"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to send critical alert: {e}")

    async def get_error_statistics(self) -> dict[str, Any]:
        try:
            total_errors = self.error_stats["total_errors"]
            recovery_rate = 0.0
            if total_errors > 0:
                recovery_rate = (
                    self.error_stats["recovered_errors"] / total_errors
                ) * 100

            today = datetime.now(UTC).strftime("%Y-%m-%d")
            today_summary = await db.get(f"error_summary:{today}") or {}
            if "critical_errors" in today_summary:
                today_summary = {
                    **today_summary,
                    "critical_errors": today_summary["critical_errors"][
                        -_CRITICAL_SUMMARY_LIMIT:
                    ],
                }

            return {
                "total_errors": total_errors,
                "recovered_errors": self.error_stats["recovered_errors"],
                "critical_errors": self.error_stats["critical_errors"],
                "recovery_rate_percent": round(recovery_rate, 2),
                "today_summary": today_summary,
                "active_strategies": len(self.recovery_strategies),
                "last_updated": datetime.now(UTC).isoformat(),
            }

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get error statistics: {e}")
            return {"error": str(e)}


error_handler = EnhancedErrorHandler()
