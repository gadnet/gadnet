#!/usr/bin/env python3

import re
import sys

if sys.platform == "win32":
    REDIS_SOCKET_CONNECT_TIMEOUT = 1
    REDIS_SOCKET_TIMEOUT = 2
    CIRCUIT_BREAKER_RESET_TIMEOUT = 5
else:
    REDIS_SOCKET_CONNECT_TIMEOUT = 5
    REDIS_SOCKET_TIMEOUT = 30
    CIRCUIT_BREAKER_RESET_TIMEOUT = 60


class BackendType:

    REDIS = "redis"
    FILE = "file"


class KeyPrefix:

    CACHE = "cache:"
    CACHE_META = "cache_meta:"

    USERS = "users:"

    SESSIONS = "session:"
    DEVICE_SESSION = "device_session:"
    USER_DEVICE_BINDING = "user_device_binding:"

    WEBAUTHN_CHALLENGE = "webauthn_challenge:"
    CSRF_TOKEN = "csrf_token:"
    AUTH_ATTEMPT = "auth_attempt:"
    FAILED_ATTEMPTS = "failed_attempts:"
    SECURITY_THREAT = "security_threat:"

    REFRESH_TOKEN = "refresh_token:"
    API_KEY = "api_key:"
    TOKEN = "token:"

    SETUP_PIN = "setup_pin:"
    SETUP_PIN_ATTEMPT = "setup_pin_attempt:"

    NETWORK_ACCESS = "network_access:"

    CERTIFICATE = "certificate:"
    PRIVATE_KEY = "private_key:"
    PASSWORD = "password:"

    MAC_CERT_BINDING = "mac_cert_binding:"

    METRICS_HISTORY = "metrics:hist:"
    DNS_STATS = "dns:stats:"


def mac_cert_binding_key(mac: str) -> str:
    if not mac:
        return f"{KeyPrefix.MAC_CERT_BINDING}"
    return f"{KeyPrefix.MAC_CERT_BINDING}{mac.lower()}"


def mac_cert_binding_cid_key(client_id: str) -> str:
    if not client_id:
        return f"{KeyPrefix.MAC_CERT_BINDING}cid:"
    return f"{KeyPrefix.MAC_CERT_BINDING}cid:{client_id.lower()}"


_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def mac_from_cert_binding_key(key: str | bytes) -> str | None:
    if isinstance(key, bytes):
        key = key.decode("utf-8", errors="replace")
    prefix = KeyPrefix.MAC_CERT_BINDING
    if not key.startswith(prefix):
        return None
    suffix = key[len(prefix) :].lower()
    return suffix if _MAC_RE.match(suffix) else None


CIRCUIT_BREAKER_FAILURE_THRESHOLD = 5

CIRCUIT_BREAKER_HALF_OPEN_THRESHOLD = 3

REDIS_SCAN_BATCH_SIZE = 100

REDIS_DELETE_BATCH_SIZE = 100

SENSITIVE_KEY_PREFIXES = [
    "voice_history:",
    "users:",
    "session:",
    "webauthn_challenge:",
    "cert_installation_challenge:",
    "cert_installation_used:",
    "csrf_token:",
    "auth_attempt:",
    "device_session:",
    "user_device_binding:",
    "failed_attempts:",
    "security_threat:",
    "rate_limit_event:",
    "refresh_token:",
    "api_key:",
    "certificate:",
    "private_key:",
    "password:",
    "token:",
    "setup_pin:",
    "setup_pin_attempt:",
    "network_access:",
    "admin_recovery:",
    "recovery_withdrawal:",
    "audit_log:",
    "wp_agent:alerts:",
    "cert_ip_binding:",
    "cert_pin:",
    "member_cert_pin:",
    "device:",
    "device_fp:",
    "device_fp_history:",
    "device_info:",
    "device_ownership:",
    "gdpr_audit:",
    "gdpr_request:",
    "user_devices:",
    "webauthn_credential:",
    "zone_assignment:",
    "zone_transition:",
    "push_subscription:",
    "vapid_keypair:",
    "traffic_dashboard_cache:",
    "browser:vault:",
    "browser:turn:",
    "browser:remote:",
    "browser:notification:",
    "browser:notification_device:",
    "browser:profile_code:",
    "browser:native_ceremony:",
    "browser:block_stats:",
    "browser:call:",
    "browser:call_pulse:",
    "browser:posture:",
    "fraud:call_hit:",
    "system:setup_ap_info",
    "system:switch_credentials:",
    "internet_access:learn:",
    "ssh:",
]

CRITICAL_KEY_PREFIXES = [
    "users:",
    "session:",
    "refresh_token:",
    "api_key:",
    "private_key:",
    "certificate:",
]

HIGH_SECURITY_KEY_PREFIXES = [
    "webauthn_challenge:",
    "csrf_token:",
    "auth_attempt:",
    "security_threat:",
    "network_access:",
]

MEDIUM_SECURITY_KEY_PREFIXES = [
    "device_session:",
    "user_device_binding:",
    "failed_attempts:",
]

NON_SENSITIVE_KEY_PREFIXES = [
    "cache:",
    "cache_meta:",
]

DANGEROUS_KEY_PATTERNS = [
    "*password*",
    "*secret*",
    "*private*",
    "*token*",
    "*key*",
]

SENSITIVE_FILTER_PREFIXES = [
    "users:",
    "session:",
    "private_key:",
    "certificate:",
]

TTL_SESSION = 3600
TTL_RATE_LIMIT = 300
TTL_CACHE = 600
TTL_TOKEN = 86400

TTL_AUDIT_LOG = 86400 * 2555
TTL_DEVICE_BINDING = 86400 * 365
TTL_SECURITY_EVENT = 86400 * 365
TTL_AUTH_ATTEMPT = 86400 * 90
TTL_NETWORK_LOG = 86400 * 30

TTL_SETUP_PIN = 90
TTL_SETUP_PIN_PREV = 15

SYSTEM_USER_CONTEXT = {
    "username": "system",
    "roles": ["admin", "system"],
    "is_super_admin": True,
    "is_system": True,
    "description": "Internal system context for automated operations",
}


__all__ = [
    "BackendType",
    "KeyPrefix",
    "REDIS_SOCKET_CONNECT_TIMEOUT",
    "REDIS_SOCKET_TIMEOUT",
    "TTL_SESSION",
    "TTL_RATE_LIMIT",
    "TTL_CACHE",
    "TTL_TOKEN",
    "TTL_AUDIT_LOG",
    "TTL_DEVICE_BINDING",
    "TTL_SECURITY_EVENT",
    "TTL_AUTH_ATTEMPT",
    "TTL_NETWORK_LOG",
    "TTL_SETUP_PIN",
    "TTL_SETUP_PIN_PREV",
    "CIRCUIT_BREAKER_FAILURE_THRESHOLD",
    "CIRCUIT_BREAKER_RESET_TIMEOUT",
    "CIRCUIT_BREAKER_HALF_OPEN_THRESHOLD",
    "REDIS_SCAN_BATCH_SIZE",
    "REDIS_DELETE_BATCH_SIZE",
    "SENSITIVE_KEY_PREFIXES",
    "CRITICAL_KEY_PREFIXES",
    "HIGH_SECURITY_KEY_PREFIXES",
    "MEDIUM_SECURITY_KEY_PREFIXES",
    "NON_SENSITIVE_KEY_PREFIXES",
    "DANGEROUS_KEY_PATTERNS",
    "SENSITIVE_FILTER_PREFIXES",
    "SYSTEM_USER_CONTEXT",
]
