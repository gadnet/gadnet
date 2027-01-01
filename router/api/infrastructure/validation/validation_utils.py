#!/usr/bin/env python3

import hmac
import ipaddress
import json
import os
import pathlib
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from ...core.config import get_config
from ...core.exceptions import SecurityError, ValidationError
from ..logging.logger_factory import get_module_logger
from ..security.crypto_utils import CryptoUtils

_HOSTNAME_RFC1123_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$")
_SQL_IDENTIFIER_LEAD_RE = re.compile(r"^[a-zA-Z_]")
_SESSION_TOKEN_CHARSET_RE = re.compile(r"^[a-zA-Z0-9\-_]+$")
_EMAIL_ADDRESS_RE = re.compile(r"^[a-zA-Z0-9._+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")


class ValidationUtils:

    KNOWN_VENDOR_OUIS = {
        "D0:03:4B": "Apple",
        "38:F9:D3": "Apple",
        "3C:06:30": "Apple",
        "70:56:81": "Apple",
        "A4:83:E7": "Apple",
        "AC:BC:32": "Apple",
        "F0:18:98": "Apple",
        "8C:85:90": "Apple",
        "14:7D:DA": "Apple",
        "C8:69:CD": "Apple",
        "48:A9:1C": "Apple",
        "B8:41:A4": "Apple",
        "00:7C:2D": "Samsung Electronics",
        "34:14:5F": "Samsung Electronics",
        "5C:3C:27": "Samsung Electronics",
        "BC:D1:1F": "Samsung Electronics",
        "D0:52:A8": "Samsung/SmartThings",
        "30:FD:38": "Google",
        "18:B4:30": "Nest Labs",
        "64:16:66": "Nest Labs",
        "D4:F5:47": "Google",
        "A4:77:33": "Google",
        "94:EB:2C": "Google",
        "FC:A1:83": "Amazon Technologies",
        "A0:02:DC": "Amazon Technologies",
        "84:D6:D0": "Amazon Technologies",
        "B0:09:DA": "Ring",
        "00:50:F2": "Microsoft",
        "00:15:5D": "Microsoft Hyper-V",
        "00:03:FF": "Microsoft",
        "7C:ED:8D": "Microsoft Xbox",
        "60:45:BD": "Microsoft Xbox",
        "28:18:78": "Microsoft",
        "00:1B:77": "Intel",
        "68:5D:43": "Intel",
        "80:86:F2": "Intel",
        "F8:63:3F": "Intel",
        "A0:36:9F": "Intel",
        "00:50:56": "VMware",
        "00:0C:29": "VMware",
        "00:05:69": "VMware",
        "00:1C:14": "VMware",
        "00:50:C2": "IEEE 802",
        "08:00:27": "Oracle VirtualBox",
        "52:54:00": "QEMU/KVM",
        "00:16:3E": "Xen",
        "B8:27:EB": "Raspberry Pi",
        "DC:A6:32": "Raspberry Pi",
        "E4:5F:01": "Raspberry Pi",
        "D8:3A:DD": "Raspberry Pi",
        "B0:95:75": "TP-Link",
        "B0:BE:76": "TP-Link",
        "5C:A6:E6": "TP-Link Tapo",
        "D8:47:32": "TP-Link",
        "00:0A:41": "Cisco",
        "00:0F:23": "Cisco",
        "00:18:0A": "Cisco Meraki",
        "C4:04:15": "Netgear",
        "A0:40:A0": "Netgear",
        "20:E5:2A": "Netgear",
        "1C:7E:E5": "D-Link",
        "28:10:7B": "D-Link",
        "00:0B:86": "Aruba",
        "24:DE:C6": "Aruba",
        "00:05:85": "Juniper",
        "00:09:0F": "Fortinet",
        "4C:5E:0C": "Mikrotik",
        "68:D7:9A": "Ubiquiti",
        "F4:E2:C6": "Ubiquiti",
        "80:2A:A8": "Ubiquiti",
        "00:13:49": "Zyxel",
        "00:A0:C5": "Zyxel",
        "00:14:22": "Dell",
        "18:03:73": "Dell",
        "F8:BC:12": "Dell",
        "3C:D9:2B": "HP",
        "F4:CE:46": "HP",
        "10:60:4B": "HP",
        "04:92:26": "ASUS",
        "AC:9E:17": "ASUS",
        "00:16:17": "MSI",
        "00:01:24": "Acer",
        "00:11:32": "Synology",
        "00:08:9B": "QNAP",
        "00:D9:D1": "Sony PlayStation",
        "98:B6:E9": "Nintendo",
        "58:2F:40": "Nintendo",
        "94:65:2D": "OnePlus",
        "00:1E:8F": "Canon",
        "00:26:AB": "Seiko Epson",
        "00:80:77": "Brother",
        "00:1B:A9": "Brother",
        "24:6F:28": "Espressif",
        "30:AE:A4": "Espressif",
        "00:E0:4C": "Realtek",
        "00:17:88": "Philips Lighting",
        "04:CF:8C": "Xiaomi/Aqara",
        "54:EF:44": "Aqara/Lumi United",
        "00:1D:D1": "Arris/CommScope",
        "00:E0:FC": "Huawei",
        "48:46:FB": "Huawei",
        "88:66:39": "Huawei",
        "3C:CD:93": "LG Electronics",
        "C8:3A:6B": "Roku",
        "D8:31:34": "Roku",
        "AC:9B:0A": "Sony",
    }

    SUSPICIOUS_OUI_PATTERNS = {
        "locally_administered": lambda mac: int(mac.split(":")[0], 16)
        & 0x02,
        "multicast": lambda mac: int(mac.split(":")[0], 16) & 0x01,
    }

    @staticmethod
    def validate_request_integrity(
        request_data: dict[str, Any], signature: str
    ) -> bool:
        try:
            canonical_data = json.dumps(
                request_data, sort_keys=True, separators=(",", ":")
            )

            from ..security.hkdf import HkdfInfo

            expected = CryptoUtils.compute_hmac_bytes_key(
                canonical_data,
                CryptoUtils.derive_purpose_key(HkdfInfo.REQUEST_INTEGRITY_SIGNING),
            )
            return hmac.compare_digest(str(signature or ""), expected)
        except Exception as e:
            get_module_logger(__name__).error(
                f"Request integrity validation failed: {e}"
            )
            return False

    @staticmethod
    def validate_network_access(client_ip: str) -> bool:
        try:
            client_addr = ipaddress.IPv4Address(client_ip)
            for network in get_config().security.ALLOWED_NETWORKS:
                network_obj = ipaddress.IPv4Network(network)
                if client_addr in network_obj:
                    return True
            return False
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Network validation error for IP {client_ip}: {e}"
            )
            return False

    @staticmethod
    async def validate_network_access_async(client_ip: str) -> bool:
        try:
            from ...network.ui.access import check_ip_allowed

            allowed, _, _ = await check_ip_allowed(client_ip)
            return allowed
        except ImportError:
            get_module_logger(__name__).warning(
                "network_access module not available, using static config"
            )
            return ValidationUtils.validate_network_access(client_ip)
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Async network validation error for IP {client_ip}: {e}"
            )
            return ValidationUtils.validate_network_access(client_ip)

    @staticmethod
    def validate_mac_address_with_oui(
        mac: str, warn_unknown_vendor: bool = True
    ) -> dict[str, Any]:
        from .validators.unified import validate_mac_address

        result = {
            "valid": False,
            "normalized": None,
            "vendor": "Unknown",
            "is_locally_administered": False,
            "is_multicast": False,
            "warnings": [],
        }

        normalized = validate_mac_address(mac)
        if not normalized:
            result["warnings"].append("MAC address format invalid")
            return result

        result["valid"] = True
        result["normalized"] = normalized

        oui = ":".join(normalized.split(":")[:3]).upper()

        if oui in ValidationUtils.KNOWN_VENDOR_OUIS:
            result["vendor"] = ValidationUtils.KNOWN_VENDOR_OUIS[oui]
        elif warn_unknown_vendor:
            get_module_logger(__name__).debug(
                f"Unknown vendor OUI: {oui} for MAC: {normalized}"
            )
            result["warnings"].append(f"Unknown vendor OUI: {oui}")

        first_octet = int(normalized.split(":")[0], 16)
        if first_octet & 0x02:
            result["is_locally_administered"] = True
            result["warnings"].append(
                "Locally administered address (not globally unique)"
            )
            get_module_logger(__name__).debug(
                f"MAC address {normalized} is locally administered"
            )

        if first_octet & 0x01:
            result["is_multicast"] = True
            result["warnings"].append("Multicast address")

        return result

    @staticmethod
    def sanitize_hostname(hostname: str) -> str:
        if not hostname:
            return "unknown"

        import unicodedata

        try:
            hostname = unicodedata.normalize("NFKC", hostname)
        except Exception:
            get_module_logger(__name__).warning(
                f"Unicode normalization failed for hostname: {hostname[:20]}"
            )
            return "unknown"

        if any(ord(c) > 127 for c in hostname):
            get_module_logger(__name__).warning(
                f"Non-ASCII characters in hostname: {hostname[:20]}"
            )
            return "unknown"

        if ":" in hostname:
            return "unknown"

        if not _HOSTNAME_RFC1123_RE.match(hostname):
            get_module_logger(__name__).warning(
                f"Invalid hostname format: {hostname[:20]}"
            )
            return "unknown"

        if ".." in hostname or "--" in hostname:
            get_module_logger(__name__).warning(
                f"Suspicious hostname pattern: {hostname[:20]}"
            )
            return "unknown"

        if hostname.startswith((".", "-")) or hostname.endswith((".", "-")):
            return "unknown"

        return hostname[:64] if len(hostname) <= 64 else "unknown"

    @staticmethod
    def sanitize_file_path(
        file_path: str, allowed_base_paths: list[str] | None = None
    ) -> str:
        if not file_path:
            raise SecurityError("Empty file path provided")

        if allowed_base_paths is None:
            allowed_base_paths = [
                "/etc/gadnet/certs",
                "/tmp/gadnet",
                "/var/lib/gadnet",
                "/opt/gadnet/data",
            ]

        try:
            resolved_path = pathlib.Path(file_path).resolve()

            path_str = str(resolved_path)
            dangerous_patterns = ["../", "..\\", "/etc/passwd", "/etc/shadow", "~", "$"]

            for pattern in dangerous_patterns:
                if pattern in file_path:
                    raise SecurityError(
                        f"Dangerous pattern '{pattern}' detected in path"
                    )

            allowed = False
            for base_path in allowed_base_paths:
                try:
                    base_resolved = pathlib.Path(base_path).resolve()
                    resolved_path.relative_to(base_resolved)
                    allowed = True
                    break
                except ValueError:
                    continue

            if not allowed:
                raise SecurityError(
                    f"Path '{path_str}' is outside allowed directories: {allowed_base_paths}"
                )

            return path_str

        except (OSError, ValueError) as e:
            raise SecurityError(f"Invalid file path: {e}")

    @staticmethod
    def safe_file_read(
        file_path: str,
        allowed_base_paths: list[str] | None = None,
        max_size: int = 10485760,
    ) -> str:
        safe_path = ValidationUtils.sanitize_file_path(file_path, allowed_base_paths)

        if not os.path.exists(safe_path):
            raise SecurityError(f"File does not exist: {safe_path}")

        file_size = os.path.getsize(safe_path)
        if file_size > max_size:
            raise SecurityError(f"File too large: {file_size} bytes (max: {max_size})")

        try:
            with open(safe_path, encoding="utf-8") as f:
                return f.read()
        except (OSError, UnicodeDecodeError) as e:
            raise SecurityError(f"Failed to read file {safe_path}: {e}")

    @staticmethod
    def validate_device_fingerprint(
        device_info: dict[str, Any], request_context: dict[str, Any] | None = None
    ) -> str:
        required_fields = ["user_agent", "platform"]
        if not all(field in device_info for field in required_fields):
            raise ValidationError("Missing required device fingerprint fields")

        user_agent = str(device_info.get("user_agent", ""))[:500]
        if any(char in user_agent for char in ["\n", "\r", "\0"]):
            raise ValidationError("Invalid characters in user agent")

        if request_context:
            device_info["server_observed_ip"] = request_context.get("client_ip", "")
            device_info["server_observed_tls"] = request_context.get("tls_version", "")
            device_info["server_timestamp"] = datetime.now(UTC).isoformat()

        suspicious_patterns = [
            ("user_agent", ["curl", "wget", "python-requests", "burp", "sqlmap"]),
            ("platform", ["undefined", "null", "None"]),
        ]

        client_ip = request_context.get("client_ip", "") if request_context else ""
        is_localhost = client_ip in ("127.0.0.1", "::1", "localhost", "")

        for field, patterns in suspicious_patterns:
            value = str(device_info.get(field, "")).lower()
            if any(pattern in value for pattern in patterns):
                if not is_localhost:
                    get_module_logger(__name__).warning(
                        f"Suspicious device fingerprint pattern detected: {field}={value[:50]}"
                    )
                device_info["suspicious_flag"] = True

        return CryptoUtils.generate_device_fingerprint(device_info)

    @staticmethod
    def is_challenge_expired(created_at: str, timeout: int | None = None) -> bool:
        timeout = timeout or get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT

        created_time = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        expiry_time = created_time + timedelta(seconds=timeout)

        return datetime.now(UTC) > expiry_time

    @staticmethod
    def validate_input_string(
        value: str, max_length: int = 256, allow_special_chars: bool = False
    ) -> str:
        if not value:
            return ""

        validated = str(value)[:max_length]

        validated = (
            validated.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        )
        validated = validated.replace('"', "&quot;").replace("'", "&#x27;")

        if not allow_special_chars:
            validated = re.sub(r"[^a-zA-Z0-9\s\-_\.]", "", validated)

        dangerous_patterns = [
            "--",
            ";",
            "/*",
            "*/",
            "xp_",
            "sp_",
            "exec",
            "execute",
            "union",
            "select",
            "drop",
            "delete",
            "insert",
            "update",
        ]
        for pattern in dangerous_patterns:
            validated = validated.replace(pattern, "")

        return validated.strip()

    @staticmethod
    def validate_json_data(data: Any, max_depth: int = 5, max_keys: int = 100) -> bool:

        def check_depth(obj, current_depth=0):
            if current_depth > max_depth:
                return False

            if isinstance(obj, dict):
                if len(obj) > max_keys:
                    return False
                for value in obj.values():
                    if not check_depth(value, current_depth + 1):
                        return False
            elif isinstance(obj, list):
                if len(obj) > max_keys:
                    return False
                for item in obj:
                    if not check_depth(item, current_depth + 1):
                        return False

            return True

        return check_depth(data)

    @staticmethod
    def sanitize_sql_identifier(identifier: str) -> str:
        if not identifier:
            raise SecurityError("Empty SQL identifier")

        sanitized = re.sub(r"[^a-zA-Z0-9_]", "", identifier)

        if not _SQL_IDENTIFIER_LEAD_RE.match(sanitized):
            raise SecurityError("Invalid SQL identifier format")

        if len(sanitized) > 64:
            raise SecurityError("SQL identifier too long")

        sql_reserved = [
            "select",
            "insert",
            "update",
            "delete",
            "drop",
            "create",
            "alter",
            "table",
            "database",
            "index",
            "view",
            "procedure",
            "function",
            "trigger",
            "union",
            "where",
            "order",
            "group",
            "having",
            "join",
        ]

        if sanitized.lower() in sql_reserved:
            raise SecurityError(f"SQL identifier cannot be reserved word: {sanitized}")

        return sanitized

    @staticmethod
    def validate_session_token(token: str) -> bool:
        if not token or len(token) < 32:
            return False

        if not _SESSION_TOKEN_CHARSET_RE.match(token):
            return False

        suspicious_patterns = [
            "0000",
            "1111",
            "2222",
            "aaaa",
            "bbbb",
            "test",
            "admin",
            "debug",
        ]
        token_lower = token.lower()
        for pattern in suspicious_patterns:
            if pattern in token_lower:
                return False

        return True

    @staticmethod
    def validate_email_format(email: str) -> bool:
        if not email or len(email) > 254:
            return False

        email_pattern = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
        return bool(email_pattern.match(email))

    @staticmethod
    def validate_url_format(url: str) -> bool:
        if not url:
            return False

        url_pattern = re.compile(
            r"^https?://[a-zA-Z0-9.-]+(?:\:[0-9]+)?(?:/[a-zA-Z0-9.-_~:/?#[\]@!$&\'()*+,;=]*)?$"
        )
        if not url_pattern.match(url):
            return False

        dangerous_schemes = ["javascript:", "data:", "file:", "ftp:"]
        url_lower = url.lower()
        for scheme in dangerous_schemes:
            if url_lower.startswith(scheme):
                return False

        return True

    @staticmethod
    def sanitize_user_input(data: dict[str, Any]) -> dict[str, Any]:
        sanitized = {}
        for key, value in data.items():
            if isinstance(value, str):
                sanitized[key] = ValidationUtils.validate_input_string(value)
            elif isinstance(value, dict):
                sanitized[key] = ValidationUtils.sanitize_user_input(value)
            elif isinstance(value, list):
                sanitized[key] = [
                    (
                        ValidationUtils.validate_input_string(item)
                        if isinstance(item, str)
                        else item
                    )
                    for item in value
                ]
            else:
                sanitized[key] = value
        return sanitized

    @staticmethod
    def create_request_signature(request_data: dict[str, Any]) -> str:
        try:
            canonical_data = json.dumps(
                request_data, sort_keys=True, separators=(",", ":")
            )

            from ..security.hkdf import HkdfInfo

            signature = CryptoUtils.compute_hmac_bytes_key(
                canonical_data,
                CryptoUtils.derive_purpose_key(HkdfInfo.REQUEST_INTEGRITY_SIGNING),
            )

            return signature

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to create request signature: {e}"
            )
            raise ValidationError("Request signature creation failed")

    @staticmethod
    def sanitize_html(html_content: str, allowed_tags: list[str] | None = None) -> str:
        if not html_content:
            return ""

        try:
            html_content = re.sub(
                r"<script[^>]*>.*?</script>",
                "",
                html_content,
                flags=re.IGNORECASE | re.DOTALL,
            )

            html_content = re.sub(
                r"<style[^>]*>.*?</style>",
                "",
                html_content,
                flags=re.IGNORECASE | re.DOTALL,
            )

            html_content = re.sub(
                r'\s+on\w+\s*=\s*["\'][^"\']*["\']',
                "",
                html_content,
                flags=re.IGNORECASE,
            )

            html_content = re.sub(r"javascript:", "", html_content, flags=re.IGNORECASE)

            html_content = re.sub(r"data:", "", html_content, flags=re.IGNORECASE)

            html_content = re.sub(r"vbscript:", "", html_content, flags=re.IGNORECASE)

            if allowed_tags:

                allowed_pattern = "|".join(allowed_tags)
                html_content = re.sub(
                    rf"<(?!/?(?:{allowed_pattern})\b)[^>]+>",
                    "",
                    html_content,
                    flags=re.IGNORECASE,
                )
            else:
                html_content = re.sub(r"<[^>]+>", "", html_content)

            get_module_logger(__name__).debug("HTML content sanitized successfully")
            return html_content.strip()

        except Exception as e:
            get_module_logger(__name__).error(f"HTML sanitization failed: {e}")
            return ""

    @staticmethod
    def sanitize_sql_input(sql_input: str) -> str:
        if not sql_input:
            return ""

        try:
            sql_input = re.sub(r"--.*$", "", sql_input, flags=re.MULTILINE)
            sql_input = re.sub(r"/\*.*?\*/", "", sql_input, flags=re.DOTALL)

            dangerous_keywords = [
                "DROP",
                "DELETE",
                "TRUNCATE",
                "UPDATE",
                "INSERT",
                "EXEC",
                "EXECUTE",
                "ALTER",
                "CREATE",
                "GRANT",
                "REVOKE",
            ]

            for keyword in dangerous_keywords:
                sql_input = re.sub(
                    rf"\b{keyword}\b", "", sql_input, flags=re.IGNORECASE
                )

            sql_input = sql_input.replace(";", "")

            sql_input = sql_input.replace("'", "''")

            get_module_logger(__name__).debug("SQL input sanitized successfully")
            return sql_input.strip()

        except Exception as e:
            get_module_logger(__name__).error(f"SQL sanitization failed: {e}")
            return ""

    @staticmethod
    def sanitize_filename(filename: str) -> str:
        if not filename:
            return ""

        try:
            filename = filename.replace("\\", "/").split("/")[-1]

            filename = filename.replace("\x00", "")

            filename = re.sub(r"[^a-zA-Z0-9._-]", "_", filename)

            filename = filename.lstrip(".")

            if len(filename) > 255:
                name_parts = filename.rsplit(".", 1)
                if len(name_parts) == 2:
                    name, ext = name_parts
                    filename = name[:250] + "." + ext[:4]
                else:
                    filename = filename[:255]

            if not filename:
                filename = "file"

            get_module_logger(__name__).debug(
                f"Filename sanitized successfully: {filename}"
            )
            return filename

        except Exception as e:
            get_module_logger(__name__).error(f"Filename sanitization failed: {e}")
            return "file"

    @staticmethod
    def validate_username(username: str) -> bool:
        if not username or not isinstance(username, str):
            return False

        if len(username) < 3 or len(username) > 32:
            return False

        username_pattern = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")
        if not username_pattern.match(username):
            return False

        sql_patterns = [
            r"'",
            r'"',
            r";",
            r"--",
            r"/*",
            r"*/",
            r"xp_",
            r"sp_",
            r"exec",
            r"execute",
            r"drop",
            r"insert",
            r"update",
            r"delete",
            r"union",
            r"select",
            r"from",
            r"where",
            r"or\s+1\s*=\s*1",
            r"'\s*or\s*'",
            r"admin\s*--",
            r"1\s*=\s*1",
        ]
        username_lower = username.lower()
        for pattern in sql_patterns:
            if re.search(pattern, username_lower, re.IGNORECASE):
                get_module_logger(__name__).warning(
                    f"Username contains SQL injection pattern: {username}"
                )
                return False

        if ".." in username or "/" in username or "\\" in username:
            get_module_logger(__name__).warning(
                f"Username contains path traversal pattern: {username}"
            )
            return False

        reserved_names = [
            "root",
            "admin",
            "administrator",
            "system",
            "sys",
            "daemon",
            "bin",
            "null",
            "con",
            "prn",
            "aux",
            "nul",
            "com1",
            "lpt1",
        ]
        if username_lower in reserved_names:
            get_module_logger(__name__).warning(
                f"Username uses reserved name: {username}"
            )
            return False

        return True

    @staticmethod
    def validate_email(email: str) -> bool:
        if not email or not isinstance(email, str):
            return False

        if len(email) > 254:
            return False

        if not _EMAIL_ADDRESS_RE.match(email):
            return False

        try:
            local_part, domain = email.rsplit("@", 1)
        except ValueError:
            return False

        if len(local_part) > 64 or len(local_part) < 1:
            return False

        if len(domain) < 3 or len(domain) > 253:
            return False

        if "." not in domain:
            return False

        sql_keywords = ["drop", "select", "insert", "update", "delete", "union", "exec"]
        email_lower = email.lower()
        for keyword in sql_keywords:
            if keyword in email_lower:
                get_module_logger(__name__).warning("Email contains SQL keyword")
                return False

        blocked_domains = [
            "example.com",
            "example.org",
            "example.net",
            "test.com",
            "localhost",
            "127.0.0.1",
        ]
        if domain.lower() in blocked_domains:
            get_module_logger(__name__).warning("Email uses blocked test domain")
            return False

        return True
