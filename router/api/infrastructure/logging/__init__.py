#!/usr/bin/env python3

from .logger_factory import (
    LoggerFactory,
    SDCardFlushHandler,
    get_logger,
    get_module_logger,
    parse_log_size,
    sync_all_logs,
)

_lazy_imports = {
    "AuditLogger": "audit_logger",
    "audit_logger": "audit_logger",
    "SecurityLogger": "security",
    "security_logger": "security",
    "log_security_event": "security",
}


def __getattr__(name):
    if name in _lazy_imports:
        module_name = _lazy_imports[name]
        if module_name == "audit_logger":
            from .audit_logger import AuditLogger, audit_logger

            return AuditLogger if name == "AuditLogger" else audit_logger
        if module_name == "security":
            from .security import (
                SecurityLogger,
                log_security_event,
                security_logger,
            )

            if name == "SecurityLogger":
                return SecurityLogger
            if name == "security_logger":
                return security_logger
            if name == "log_security_event":
                return log_security_event
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "LoggerFactory",
    "SDCardFlushHandler",
    "get_logger",
    "get_module_logger",
    "sync_all_logs",
    "parse_log_size",
    "AuditLogger",
    "audit_logger",
    "SecurityLogger",
    "security_logger",
    "log_security_event",
]
