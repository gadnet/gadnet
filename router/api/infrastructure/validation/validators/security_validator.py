#!/usr/bin/env python3

import hashlib
import re
import secrets
from typing import Any

from ..core.base import BaseValidator, ValidationResult


class SecurityValidator(BaseValidator):

    INJECTION_PATTERNS = [
        r"(<script[^>]*>.*?</script>)",
        r"(javascript:|vbscript:|data:text/html)",
        r"(on\w+\s*=)",
        r"(<img[^>]*src[^>]*onerror)",
        r"(<svg[^>]*onload)",
        r"(<iframe[^>]*src)",
        r"(<object[^>]*data)",
        r"(<embed[^>]*src)",
        r"(data:.*;base64,)",
        r"(data:image/svg\+xml)",
        r"(\bunion\s+select\b)",
        r"(\bselect\s.*\bfrom\b)",
        r"(;.*?drop\s+table)",
        r"(;.*?delete\s+from)",
        r"(union\s*/\*.*?\*/\s*select)",
        r"(un\s*/\*.*?\*/\s*ion)",
        r"(--\s*$)",
        r"(/\*.*?\*/)",
        r"(0x[0-9a-f]+)",
        r"(char\s*\()",
        r"(concat\s*\()",
        r"(\\\||\||&&|;)",
        r"(\$\(|\`)",
        r"(\$\{)",
        r"(\$\{IFS\})",
        r"(\{[a-z]+,[^}]+\})",
        r"(\*|\?|\[)",
        r"(>\s*/dev/)",
        r"(<\s*/dev/)",
        r"(eval\s*\()",
        r"(exec\s*\()",
        r"(system\s*\()",
        r"(__import__|compile|open\s*\()",
        r"(\.\.[\\/])",
        r"(%2e%2e[\\/])",
        r"(\.\.%2f)",
    ]

    def __init__(self):
        super().__init__()
        self.injection_regex = re.compile(
            "|".join(self.INJECTION_PATTERNS), re.IGNORECASE | re.DOTALL
        )

    def validate_input_sanitization(self, input_data: Any) -> ValidationResult:
        result = self.create_result()
        threats_found = []
        sanitization_applied = []

        def scan_value(value: str, path: str = ""):
            if not isinstance(value, str):
                return

            matches = self.injection_regex.findall(value.lower())
            if matches:
                for match in matches:
                    if isinstance(match, tuple):
                        match = next(m for m in match if m)
                    threats_found.append(f"{path}: {match}")

            suspicious_patterns = [
                (r"\.\./", "Path traversal"),
                (r"%[0-9a-f]{2}", "URL encoding"),
                (r"&[a-z]+;", "HTML entities"),
                (r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "Control characters"),
            ]

            for pattern, threat_type in suspicious_patterns:
                if re.search(pattern, value, re.IGNORECASE):
                    threats_found.append(f"{path}: {threat_type}")

        if isinstance(input_data, dict):
            for key, value in input_data.items():
                if isinstance(value, str):
                    scan_value(value, key)
                elif isinstance(value, (list, tuple)):
                    for i, item in enumerate(value):
                        if isinstance(item, str):
                            scan_value(item, f"{key}[{i}]")
                elif isinstance(value, dict):
                    for subkey, subvalue in value.items():
                        if isinstance(subvalue, str):
                            scan_value(subvalue, f"{key}.{subkey}")
        elif isinstance(input_data, str):
            scan_value(input_data, "input")
        elif isinstance(input_data, (list, tuple)):
            for i, item in enumerate(input_data):
                if isinstance(item, str):
                    scan_value(item, f"[{i}]")

        result.data["threats_found"] = threats_found
        result.data["sanitization_applied"] = sanitization_applied

        if threats_found:
            result.add_warning(
                f"Security threats detected: {len(threats_found)} issues"
            )

        return result

    def validate_password_strength(
        self, password: str, min_entropy: float = 3.0
    ) -> ValidationResult:
        result = self.create_result()

        if not password:
            result.add_error("Password is required")
            return result

        if len(password) < 8:
            result.add_error("Password must be at least 8 characters long")

        if len(password) > 128:
            result.add_error("Password must not exceed 128 characters")

        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_special = any(not c.isalnum() for c in password)

        complexity_score = sum([has_upper, has_lower, has_digit, has_special])

        if complexity_score < 3:
            result.add_error(
                "Password must contain at least 3 of: uppercase, lowercase, digits, special characters"
            )

        if len(password) > 0:
            import math
            from collections import Counter

            counts = Counter(password)
            entropy = 0.0
            length = len(password)

            for count in counts.values():
                probability = count / length
                if probability > 0:
                    entropy -= probability * math.log2(probability)

            result.data["entropy"] = entropy
            result.data["complexity_score"] = complexity_score

            if entropy < min_entropy:
                result.add_warning(
                    f"Password entropy ({entropy:.2f}) is below recommended minimum ({min_entropy})"
                )

        return result

    def validate_jwt_token_format(self, token: str) -> ValidationResult:
        result = self.create_result()

        if not token:
            result.add_error("Token is required")
            return result

        parts = token.split(".")
        if len(parts) != 3:
            result.add_error("Invalid JWT format - must have 3 parts")
            return result

        for i, part in enumerate(parts):
            try:
                padding = len(part) % 4
                if padding:
                    part += "=" * (4 - padding)

                import base64

                base64.urlsafe_b64decode(part)
                result.data[f"part_{i}_valid"] = True
            except Exception:
                result.add_error(f"Invalid base64url encoding in part {i + 1}")
                result.data[f"part_{i}_valid"] = False

        return result

    def validate_session_token(self, token: str) -> ValidationResult:
        result = self.create_result()

        if not token:
            result.add_error("Session token is required")
            return result

        if len(token) < 32:
            result.add_error("Session token must be at least 32 characters")

        try:
            int(token, 16)
            result.data["encoding"] = "hex"
        except ValueError:
            try:
                import base64

                base64.b64decode(token)
                result.data["encoding"] = "base64"
            except Exception:
                result.add_error("Session token must be hex or base64 encoded")

        return result

    def validate_device_fingerprint(self, fingerprint: str) -> ValidationResult:
        result = self.create_result()

        if not fingerprint:
            result.add_error("Device fingerprint is required")
            return result

        if len(fingerprint) < 32:
            result.add_error("Device fingerprint must be at least 32 characters")

        if len(fingerprint) > 512:
            result.add_error("Device fingerprint must not exceed 512 characters")

        if not re.match(r"^[a-zA-Z0-9+/=]+$", fingerprint):
            result.add_error("Device fingerprint contains invalid characters")

        unique_chars = len(set(fingerprint))
        entropy_ratio = unique_chars / len(fingerprint)

        if entropy_ratio < 0.3:
            result.add_warning("Device fingerprint has low entropy")

        result.data["length"] = len(fingerprint)
        result.data["unique_chars"] = unique_chars
        result.data["entropy_ratio"] = entropy_ratio

        return result

    def generate_secure_token(self, length: int = 32) -> str:
        return secrets.token_urlsafe(length)

    def generate_secure_hash(self, data: str, salt: str | None = None) -> str:
        if salt is None:
            salt = secrets.token_hex(16)

        combined = f"{salt}{data}".encode()
        hash_obj = hashlib.sha256(combined)
        return f"{salt}:{hash_obj.hexdigest()}"

    def verify_secure_hash(self, data: str, hash_with_salt: str) -> bool:
        try:
            salt, expected_hash = hash_with_salt.split(":", 1)
            generated_hash = self.generate_secure_hash(data, salt)
            _, generated_hash_only = generated_hash.split(":", 1)
            return secrets.compare_digest(expected_hash, generated_hash_only)
        except (ValueError, IndexError):
            return False

    def validate(self, data: Any) -> ValidationResult:
        result = self.create_result()

        if isinstance(data, dict):
            if "password" in data:
                pwd_result = self.validate_password_strength(data["password"])
                if not pwd_result.is_valid:
                    result.errors.extend(pwd_result.errors)

            sanitization_result = self.validate_input_sanitization(data)
            result.warnings.extend(sanitization_result.warnings)
            if sanitization_result.data.get("threats_found"):
                result.data["security_threats"] = sanitization_result.data[
                    "threats_found"
                ]

        return result
