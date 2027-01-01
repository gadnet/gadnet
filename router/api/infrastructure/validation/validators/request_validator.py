#!/usr/bin/env python3

import asyncio
import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any

from fastapi import HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from ....core.config import get_config
from ....core.database import db
from ....core.lazy import get_security_manager as _get_security_manager
from ....infrastructure.logging.logger_factory import get_module_logger
from ...http.client_ip import get_client_ip as _get_client_ip
from .input_validator import InputValidator
from .security_validator import SecurityValidator

_FLATTEN_MAX_DEPTH = 12


def _flatten_for_scanning(data: Any, _depth: int = 0) -> str:
    if _depth >= _FLATTEN_MAX_DEPTH:
        return str(data)
    if isinstance(data, str):
        return data
    if isinstance(data, dict):
        parts: list[str] = []
        for key, value in data.items():
            parts.append(str(key))
            parts.append(_flatten_for_scanning(value, _depth + 1))
        return "\x00".join(parts)
    if isinstance(data, (list, tuple, set)):
        return "\x00".join(_flatten_for_scanning(item, _depth + 1) for item in data)
    return str(data)


class RequestValidationError(HTTPException):

    def __init__(self, detail: str, status_code: int = 400):
        super().__init__(status_code=status_code, detail=detail)


class ValidatedRequest(BaseModel):

    timestamp: float | None = Field(default_factory=time.time)
    nonce: str | None = None
    signature: str | None = None

    @field_validator("timestamp")
    @classmethod
    def validate_timestamp(cls, v):
        if not v:
            return time.time()

        current_time = time.time()
        if abs(current_time - v) > 300:
            raise ValueError("Request timestamp too far from current time")

        return v

    @field_validator("nonce")
    @classmethod
    def validate_nonce(cls, v):
        if v and not isinstance(v, str):
            raise ValueError("Nonce must be a string")
        return v


class SecureDeviceRequest(ValidatedRequest):

    device_id: str
    action: str


class SecureAuthRequest(ValidatedRequest):

    username: str
    auth_type: str


_API_MUTATION_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_API_ALLOWED_METHODS = _API_MUTATION_METHODS | {"GET", "HEAD", "OPTIONS"}


class SecurityRequestValidator:

    def __init__(self):
        self.validation_cache = {}

        self.security_validator = SecurityValidator()
        self.input_validator = InputValidator()

        self.suspicious_patterns = self._get_suspicious_patterns()
        self.compiled_patterns = [
            (pattern, re.compile(pattern, re.IGNORECASE))
            for pattern in self.suspicious_patterns
        ]

    def _get_suspicious_patterns(self) -> list[str]:
        return [
            r"<script[^>]*>",
            r"javascript:",
            r"vbscript:",
            r"onload\s*=",
            r"onerror\s*=",
            r"onclick\s*=",
            r"onmouseover\s*=",
            r"\beval\s*\(",
            r"\balert\s*\(",
            r"document\.cookie",
            r"window\.location",
            r"<iframe[^>]*>",
            r"<object[^>]*>",
            r"<embed[^>]*>",
            r"\.\./\.\.",
            r"\.\.\\\.\\",
            r"%2e%2e%2f",
            r"%2e%2e\\",
            r"file://",
            r"php://filter",
            r"php://input",
            r"data:text/html",
            r"\*\)\(\&",
            r"\*\)\(\|",
            r"\(\|\(",
            r"\\r\\n",
            r"\\n",
            r"%0d%0a",
            r"%0a",
            r"\$where",
            r"\$ne",
            r"\$gt",
            r"\$regex",
            r";\s*rm\s+-rf",
            r";\s*cat\s+/etc/",
            r"\|\s*nc\s+",
            r"&&\s*",
        ]

    async def validate_user_input_sanitization(
        self, data: str | dict[str, Any]
    ) -> dict[str, Any]:
        result = {"valid": True, "threats": [], "sanitized_data": data, "risk_score": 0}

        try:
            if isinstance(data, dict):
                data_str = json.dumps(data)
            else:
                data_str = str(data)

            scan_str = _flatten_for_scanning(data)

            for pattern_str, pattern in self.compiled_patterns:
                if pattern.search(scan_str):
                    result["threats"].append(
                        f"Suspicious pattern detected: {pattern_str[:50]}"
                    )
                    result["risk_score"] += 10

            validation_result = self.security_validator.validate_input_sanitization(
                data_str
            )
            if not validation_result.is_valid:
                result["valid"] = False
                result["threats"].extend(validation_result.errors)
                result["risk_score"] += len(validation_result.errors) * 15

            if result["risk_score"] > 30:
                result["valid"] = False
                get_module_logger(__name__).warning(
                    "High risk input detected (score: %s)", result["risk_score"]
                )

            return result

        except Exception as e:
            get_module_logger(__name__).error(
                "Error validating user input (%s)", type(e).__name__
            )
            return {
                "valid": False,
                "threats": ["Input validation failed"],
                "sanitized_data": None,
                "risk_score": 100,
            }

    async def validate_api_request(
        self,
        request: Request,
        expected_fields: list[str] | None = None,
        require_csrf: bool = True,
    ) -> dict[str, Any]:
        from ....infrastructure.middleware.body_size import (
            decode_request_json,
            is_json_content_type,
        )

        result = {
            "valid": True,
            "errors": [],
            "warnings": [],
            "threats": [],
            "metadata": {},
        }

        try:
            method = request.method
            if method not in _API_ALLOWED_METHODS:
                result["errors"].append(f"Invalid HTTP method: {method}")
                result["valid"] = False
                return result

            content_type = request.headers.get("content-type", "")
            is_json = not content_type or is_json_content_type(content_type)
            if method in _API_MUTATION_METHODS and is_json:
                try:
                    body = await request.body()
                    if body:
                        request_data = decode_request_json(body)

                        if expected_fields:
                            missing_fields = [
                                f
                                for f in expected_fields
                                if not isinstance(request_data, dict)
                                or f not in request_data
                            ]
                            if missing_fields:
                                result["errors"].append(
                                    f"Missing required fields: {', '.join(missing_fields)}"
                                )
                                result["valid"] = False

                        sanitization_result = (
                            await self.validate_user_input_sanitization(request_data)
                        )
                        if not sanitization_result["valid"]:
                            result["threats"].extend(sanitization_result["threats"])
                            result["valid"] = False

                except (ValueError, RecursionError):
                    result["errors"].append("Invalid JSON in request body")
                    result["valid"] = False
                except Exception as e:
                    get_module_logger(__name__).error(
                        "Error parsing request body (%s)", type(e).__name__
                    )
                    result["errors"].append("Error parsing request")
                    result["valid"] = False
            elif expected_fields and method in _API_MUTATION_METHODS:
                result["errors"].append("Expected a JSON request body")
                result["valid"] = False

            if require_csrf and method in _API_MUTATION_METHODS:
                csrf_token = request.headers.get("x-csrf-token")
                if not csrf_token:
                    result["errors"].append("Missing CSRF token")
                    result["valid"] = False

            for header_name, header_value in request.headers.items():
                header_check = await self.validate_user_input_sanitization(header_value)
                if not header_check["valid"]:
                    result["threats"].append(
                        f"Suspicious header {header_name}: {header_check['threats']}"
                    )
                    result["valid"] = False

            return result

        except Exception as e:
            get_module_logger(__name__).error(
                "Error validating API request (%s)", type(e).__name__
            )
            return {
                "valid": False,
                "errors": ["API request validation failed"],
                "warnings": [],
                "threats": [],
                "metadata": {},
            }

    async def log_validation_result(
        self, request: Request, validation_result: dict[str, Any]
    ):
        try:
            if not validation_result.get("valid", True):
                get_module_logger(__name__).warning(
                    f"Request validation failed | "
                    f"IP: {_get_client_ip(request)} | "
                    f"Path: {request.url.path} | "
                    f"Method: {request.method} | "
                    f"Errors: {validation_result.get('errors', [])} | "
                    f"Threats: {validation_result.get('threats', [])}"
                )

                security_manager = _get_security_manager()
                if security_manager:
                    await security_manager.log_security_event(
                        event_type="validation_failure",
                        severity="warning",
                        details={
                            "ip": _get_client_ip(request),
                            "path": request.url.path,
                            "method": request.method,
                            "errors": validation_result.get("errors", []),
                            "threats": validation_result.get("threats", []),
                        },
                    )
        except Exception as e:
            get_module_logger(__name__).error(f"Error logging validation result: {e}")

    def detect_threat_patterns(self, text: str) -> list[str]:
        threats = []

        if not text or not isinstance(text, str):
            return threats

        text_lower = text.lower()

        xss_patterns = [
            "<script",
            "javascript:",
            "onerror=",
            "onload=",
            "eval(",
            "alert(",
        ]
        for pattern in xss_patterns:
            if pattern in text_lower:
                threats.append(f"XSS attempt detected: {pattern} pattern found")

        sql_patterns = ["union select", "drop table", "; delete", "1=1", "' or '"]
        for pattern in sql_patterns:
            if pattern in text_lower:
                threats.append(f"SQL injection detected: {pattern} pattern found")

        if "../" in text or "..\\" in text or "%2e%2e" in text_lower:
            threats.append("Path traversal attempt detected")

        cmd_patterns = ["| nc", "; rm", "&& cat", "`whoami`", "$("]
        for pattern in cmd_patterns:
            if pattern in text_lower:
                threats.append(f"Command injection detected: {pattern} pattern found")

        if any(pattern in text for pattern in ["*)(", ")|("]):
            threats.append("ldap_injection")

        nosql_patterns = ["$where", "$ne", "$gt", "$regex"]
        if any(pattern in text for pattern in nosql_patterns):
            threats.append("nosql_injection")

        double_encoded_patterns = [
            r"%25[0-9a-fA-F]{2}",
            r"&amp;#[0-9]+;",
        ]

        for pattern in double_encoded_patterns:
            if re.search(pattern, text):
                threats.append("double_encoding_attack")

        return threats

    async def detect_malicious_patterns(self, data: str | dict[str, Any]) -> list[str]:
        if isinstance(data, dict):
            text = json.dumps(data)
        else:
            text = str(data)

        return self.detect_threat_patterns(text)

    async def validate_csrf_protection(
        self, request: Request, expected_token: str | None = None
    ) -> bool:
        try:
            csrf_token = (
                request.headers.get("X-CSRF-Token")
                or request.headers.get("X-CSRFToken")
                or request.headers.get("Csrf-Token")
                or expected_token
            )

            if not csrf_token:
                if request.method in ["POST", "PUT", "DELETE", "PATCH"]:
                    body = await request.body()
                    if body:
                        try:
                            body_data = json.loads(body.decode())
                            csrf_token = body_data.get("csrf_token")
                        except json.JSONDecodeError as e:
                            get_module_logger(__name__).debug(
                                f"Failed to parse request body as JSON for CSRF token extraction: {e}"
                            )
                            csrf_token = None

            if not csrf_token:
                get_module_logger(__name__).warning(
                    f"Missing CSRF token for {request.method} {request.url.path}"
                )
                return not get_config().security.STRICT_VALIDATION_ENABLED

            return await self._validate_csrf_token(csrf_token, request)

        except Exception as e:
            get_module_logger(__name__).error(f"CSRF validation error: {e}")
            return False

    async def _validate_csrf_token(self, token: str, request: Request) -> bool:
        try:
            if len(token) < 32:
                get_module_logger(__name__).warning("CSRF token too short")
                await asyncio.sleep(
                    secrets.randbelow(100) / 1000.0
                )
                return False

            if len(token) > 256:
                get_module_logger(__name__).warning(
                    "CSRF token too long - potential DoS attempt"
                )
                return False

            token_key = f"csrf_token:{token}"
            token_data = await db.get(token_key)

            if not token_data:
                get_module_logger(__name__).warning("CSRF token not found or expired")
                await asyncio.sleep(secrets.randbelow(100) / 1000.0)
                return False

            client_ip = _get_client_ip(request)
            user_agent = request.headers.get("user-agent", "")

            stored_ip = token_data.get("ip", "").ljust(45)
            current_ip = client_ip.ljust(45)

            ip_match = hmac.compare_digest(stored_ip.encode(), current_ip.encode())

            stored_token_hash = token_data.get("token_hash", "")
            current_token_hash = hashlib.sha256(token.encode()).hexdigest()
            token_match = hmac.compare_digest(
                stored_token_hash.encode(), current_token_hash.encode()
            )

            if not (ip_match and token_match):
                await asyncio.sleep(0.1)
                get_module_logger(__name__).warning(
                    "CSRF validation failed (constant-time check)"
                )
                return False

            stored_ua = token_data.get("user_agent", "")
            if get_config().security.STRICT_VALIDATION_ENABLED:
                if not hmac.compare_digest(stored_ua.encode(), user_agent.encode()):
                    get_module_logger(__name__).warning(
                        "CSRF token user agent mismatch (strict mode)"
                    )
                    return False
            elif not self._validate_user_agent_similarity(stored_ua, user_agent):
                get_module_logger(__name__).warning(
                    "CSRF token user agent significantly different"
                )
                return False

            token_created = token_data.get("created_at", 0)
            current_time = time.time()
            token_age = current_time - token_created

            max_age = get_config().security.get("CSRF_TOKEN_MAX_AGE", 3600)
            if token_age > max_age:
                get_module_logger(__name__).warning(
                    f"CSRF token expired: age {token_age}s > max {max_age}s"
                )
                await db.delete(token_key)
                return False

            usage_count = token_data.get("usage_count", 0)
            if usage_count > 0:
                get_module_logger(__name__).warning("CSRF token reuse attempt detected")
                await db.delete(token_key)
                return False

            token_data["usage_count"] = usage_count + 1
            token_data["used_at"] = current_time

            await db.delete(token_key)

            audit_key = f"csrf_audit:{token}:{current_time}"
            audit_data = {
                "token_hash": hashlib.sha256(token.encode()).hexdigest(),
                "used_at": current_time,
                "user_agent": token_data.get("user_agent", ""),
                "ip_address": token_data.get("ip_address", ""),
            }
            await db.set(audit_key, audit_data, expire=3600)

            get_module_logger(__name__).info("CSRF token validation successful")
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"CSRF token validation error: {e}")
            await asyncio.sleep(secrets.randbelow(100) / 1000.0)
            return False

    def _validate_user_agent_similarity(self, stored_ua: str, current_ua: str) -> bool:
        try:
            if not stored_ua or not current_ua:
                return stored_ua == current_ua

            def extract_ua_components(ua):
                components = {"browser": "", "version": "", "os": ""}

                ua_lower = ua.lower()

                if "chrome" in ua_lower:
                    components["browser"] = "chrome"
                elif "firefox" in ua_lower:
                    components["browser"] = "firefox"
                elif "safari" in ua_lower and "chrome" not in ua_lower:
                    components["browser"] = "safari"
                elif "edge" in ua_lower:
                    components["browser"] = "edge"

                if "windows" in ua_lower:
                    components["os"] = "windows"
                elif "mac" in ua_lower or "darwin" in ua_lower:
                    components["os"] = "mac"
                elif "linux" in ua_lower:
                    components["os"] = "linux"
                elif "android" in ua_lower:
                    components["os"] = "android"
                elif "ios" in ua_lower:
                    components["os"] = "ios"

                return components

            stored_components = extract_ua_components(stored_ua)
            current_components = extract_ua_components(current_ua)

            return (
                stored_components["browser"] == current_components["browser"]
                and stored_components["os"] == current_components["os"]
            )

        except Exception as e:
            get_module_logger(__name__).warning(
                f"User agent similarity validation error: {e}"
            )
            return stored_ua == current_ua


RequestValidator = SecurityRequestValidator

request_validator = SecurityRequestValidator()
