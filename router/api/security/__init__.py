from ..infrastructure.logging.security import (
    SecurityLogger,
    log_security_event,
    security_logger,
)

from ..infrastructure.security.crypto_utils import (
    CryptoUtils,
    decrypt_data,
    encrypt_data,
    generate_secure_token,
    hash_password,
    verify_password,
)
from .alerting import AlertPlatform, SecurityAlertingSystem, security_alerting
from .emergency_access import (
    EmergencyAccessType,
    EmergencyAdminAccess,
    EmergencySession,
    emergency_access,
)
from .key_manager import SecureKeyManager, key_manager
from .manager import SecurityManager
from .monitor import (
    RealTimeSecurityMonitor,
    SecurityMetrics,
    SecurityThreat,
    ThreatLevel,
    ThreatType,
    security_monitor,
)

_security_manager_instance = None


def get_security_manager() -> SecurityManager:
    global _security_manager_instance
    if _security_manager_instance is None:
        _security_manager_instance = SecurityManager()
    return _security_manager_instance


__all__ = [
    "SecurityManager",
    "get_security_manager",
    "security_logger",
    "SecurityLogger",
    "log_security_event",
    "security_monitor",
    "RealTimeSecurityMonitor",
    "ThreatLevel",
    "ThreatType",
    "SecurityThreat",
    "SecurityMetrics",
    "SecurityAlertingSystem",
    "security_alerting",
    "AlertPlatform",
    "CryptoUtils",
    "generate_secure_token",
    "hash_password",
    "verify_password",
    "encrypt_data",
    "decrypt_data",
    "SecureKeyManager",
    "key_manager",
    "EmergencyAdminAccess",
    "emergency_access",
    "EmergencyAccessType",
    "EmergencySession",
]
