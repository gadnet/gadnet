#!/usr/bin/env python3

import asyncio
from typing import Any

_LEVEL_TO_SEVERITY: dict[str, str] = {
    "INFO": "low",
    "WARNING": "medium",
    "ERROR": "high",
    "CRITICAL": "critical",
    "info": "low",
    "warning": "medium",
    "error": "high",
    "critical": "critical",
    "low": "low",
    "medium": "medium",
    "high": "high",
}


def _to_severity(level: str | None) -> str:
    if not level:
        return "medium"
    return _LEVEL_TO_SEVERITY.get(level, level.lower())


def _get_audit_logger():
    from .audit_logger import audit_logger

    return audit_logger


def _spawn_async(coro) -> None:
    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = None
    if loop is not None and loop.is_running():
        loop.create_task(coro)
        return
    try:
        asyncio.run(coro)
    except Exception:
        coro.close()


class SecurityLogger:

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    async def log_event(
        self,
        level: str,
        event_type: str,
        client_ip: str | None = None,
        user_id: str | None = None,
        session_id: str | None = None,
        request_path: str | None = None,
        user_agent: str | None = None,
        details: dict[str, Any] | None = None,
        correlation_id: str | None = None,
    ) -> None:
        merged_details = dict(details or {})
        if session_id is not None:
            merged_details.setdefault("session_id", session_id)
        if request_path is not None:
            merged_details.setdefault("request_path", request_path)
        if correlation_id is not None:
            merged_details.setdefault("correlation_id", correlation_id)
        await _get_audit_logger().log_security_event(
            event_type=event_type,
            username=user_id,
            ip_address=client_ip,
            details=merged_details,
            severity=_to_severity(level),
            user_agent=user_agent,
        )

    def log_security_threat(
        self,
        threat_type: str,
        source_ip: str,
        threat_level: str,
        details: dict[str, Any],
    ) -> None:
        _spawn_async(
            _get_audit_logger().log_security_event(
                event_type=threat_type,
                ip_address=source_ip,
                details=details,
                severity=_to_severity(threat_level),
                user_agent=details.get("user_agent") if details else None,
            )
        )

    async def log_admin_action(
        self,
        action: str,
        admin_id: str,
        client_ip: str,
        target: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        merged_details = {"target": target, **(details or {})}
        await _get_audit_logger().log_security_event(
            event_type=action,
            username=admin_id,
            ip_address=client_ip,
            details=merged_details,
            severity="low",
        )

    def log_auth_event(
        self,
        event_type: str,
        username: str,
        ip_address: str,
        success: bool,
        method: str = "unknown",
        details: dict[str, Any] | None = None,
    ) -> None:
        merged_details = {"method": method, "success": success, **(details or {})}
        severity = "low" if success else "medium"
        _spawn_async(
            _get_audit_logger().log_security_event(
                event_type=event_type,
                username=username,
                ip_address=ip_address,
                details=merged_details,
                severity=severity,
            )
        )


security_logger = SecurityLogger()


async def log_security_event(event_type: str, level: str = "INFO", **kwargs) -> None:
    await security_logger.log_event(level=level, event_type=event_type, **kwargs)
