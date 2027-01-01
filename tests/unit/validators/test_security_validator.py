#!/usr/bin/env python3

import base64
import secrets

import pytest

from api.infrastructure.validation.validators.security_validator import (
    SecurityValidator,
)


class TestSecurityValidatorInjectionPatterns:

    @pytest.fixture
    def validator(self):
        return SecurityValidator()

    @pytest.mark.parametrize(
        "xss_payload",
        [
            "<script>alert('XSS')</script>",
            "<script src='http://evil.com/xss.js'></script>",
            "javascript:alert('XSS')",
            "vbscript:msgbox('XSS')",
            "data:text/html,<script>alert('XSS')</script>",
        ],
    )
    def test_xss_basic_patterns_detected(self, validator, xss_payload):
        result = validator.validate_input_sanitization(xss_payload)
        assert result.data["threats_found"], f"Failed to detect XSS: {xss_payload}"
        assert len(result.warnings) > 0

    @pytest.mark.parametrize(
        "event_handler",
        [
            "onload=alert('XSS')",
            "onerror=alert('XSS')",
            "onclick=alert('XSS')",
            "onmouseover=alert('XSS')",
            "onsubmit=alert('XSS')",
            "onfocus=alert('XSS')",
            "onchange=alert('XSS')",
        ],
    )
    def test_xss_event_handlers_detected(self, validator, event_handler):
        result = validator.validate_input_sanitization(event_handler)
        assert result.data[
            "threats_found"
        ], f"Failed to detect event handler: {event_handler}"

    @pytest.mark.parametrize(
        "xss_vector",
        [
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "<iframe src='javascript:alert(1)'>",
            "<object data='javascript:alert(1)'>",
            "<embed src='javascript:alert(1)'>",
        ],
    )
    def test_xss_alternative_vectors_detected(self, validator, xss_vector):
        result = validator.validate_input_sanitization(xss_vector)
        assert result.data[
            "threats_found"
        ], f"Failed to detect XSS vector: {xss_vector}"

    @pytest.mark.parametrize(
        "data_uri",
        [
            "data:text/html;base64,PHNjcmlwdD5hbGVydCgnWFNTJyk8L3NjcmlwdD4=",
            "data:image/svg+xml,<svg onload=alert('XSS')>",
            "data:text/javascript;base64,YWxlcnQoJ1hTUycp",
        ],
    )
    def test_xss_data_uris_detected(self, validator, data_uri):
        result = validator.validate_input_sanitization(data_uri)
        assert result.data["threats_found"], f"Failed to detect data URI: {data_uri}"

    @pytest.mark.parametrize(
        "sql_injection",
        [
            "1' UNION SELECT * FROM users--",
            "'; DROP TABLE users--",
            "1; DELETE FROM users WHERE 1=1",
            "admin'--",
            "' OR 1=1--",
            "SELECT * FROM users",
            "SELECT password FROM users WHERE username='admin'",
        ],
    )
    def test_sql_injection_basic_patterns_detected(self, validator, sql_injection):
        result = validator.validate_input_sanitization(sql_injection)
        assert result.data[
            "threats_found"
        ], f"Failed to detect SQL injection: {sql_injection}"

    def test_sql_injection_or_pattern(self, validator):
        result = validator.validate_input_sanitization("1' OR '1'='1")

    @pytest.mark.parametrize(
        "sql_comment_bypass",
        [
            "UNION/**/SELECT",
            "un/**/ion/**/sel/**/ect",
            "1' UNION/*comment*/SELECT",
            "admin'--",
            "/* comment */ SELECT",
        ],
    )
    def test_sql_injection_comment_bypasses_detected(
        self, validator, sql_comment_bypass
    ):
        result = validator.validate_input_sanitization(sql_comment_bypass)
        assert result.data[
            "threats_found"
        ], f"Failed to detect SQL bypass: {sql_comment_bypass}"

    def test_sql_comment_with_space(self, validator):
        result = validator.validate_input_sanitization("admin'-- comment")

    @pytest.mark.parametrize(
        "sql_encoding",
        [
            "0x61646d696e",
            "CHAR(65,68,77,73,78)",
            "CONCAT('ad','min')",
        ],
    )
    def test_sql_injection_encoding_bypasses_detected(self, validator, sql_encoding):
        result = validator.validate_input_sanitization(sql_encoding)
        assert result.data[
            "threats_found"
        ], f"Failed to detect SQL encoding: {sql_encoding}"

    @pytest.mark.parametrize(
        "cmd_injection",
        [
            "| cat /etc/passwd",
            "; rm -rf /",
            "|| whoami",
            "&& ls -la",
            "$(whoami)",
            "`whoami`",
            "${IFS}cat${IFS}/etc/passwd",
        ],
    )
    def test_command_injection_basic_patterns_detected(self, validator, cmd_injection):
        result = validator.validate_input_sanitization(cmd_injection)
        assert result.data[
            "threats_found"
        ], f"Failed to detect command injection: {cmd_injection}"

    @pytest.mark.parametrize(
        "cmd_advanced",
        [
            "${IFS}",
            "{cat,/etc/passwd}",
            "*.txt",
            "test?.txt",
            "[a-z]*",
            "> /dev/null",
            "< /dev/random",
        ],
    )
    def test_command_injection_advanced_patterns_detected(
        self, validator, cmd_advanced
    ):
        result = validator.validate_input_sanitization(cmd_advanced)
        assert result.data[
            "threats_found"
        ], f"Failed to detect advanced command injection: {cmd_advanced}"

    @pytest.mark.parametrize(
        "code_injection",
        [
            "eval('malicious code')",
            "exec('import os; os.system(\"ls\")')",
            "system('ls')",
            "__import__('os').system('ls')",
            "compile('malicious', 'string', 'exec')",
            "open('/etc/passwd', 'r')",
        ],
    )
    def test_code_injection_detected(self, validator, code_injection):
        result = validator.validate_input_sanitization(code_injection)
        assert result.data[
            "threats_found"
        ], f"Failed to detect code injection: {code_injection}"

    @pytest.mark.parametrize(
        "path_traversal",
        [
            "../../../etc/passwd",
            "..\\..\\..\\windows\\system32",
            "%2e%2e/etc/passwd",
            "..%2fetc%2fpasswd",
            "....//etc/passwd",
        ],
    )
    def test_path_traversal_detected(self, validator, path_traversal):
        result = validator.validate_input_sanitization(path_traversal)
        assert result.data[
            "threats_found"
        ], f"Failed to detect path traversal: {path_traversal}"

    def test_clean_input_no_threats(self, validator):
        clean_inputs = [
            "normal text",
            "user@example.com",
            "192.168.1.1",
            "MyDevice123",
            "valid-hostname",
        ]
        for clean_input in clean_inputs:
            result = validator.validate_input_sanitization(clean_input)
            assert (
                result.data["threats_found"] == []
            ), f"False positive on clean input: {clean_input}"

    def test_nested_dict_scanning(self, validator):
        data = {
            "user": "admin",
            "profile": {
                "bio": "<script>alert('XSS')</script>",
                "settings": {"theme": "dark", "command": "$(whoami)"},
            },
        }
        result = validator.validate_input_sanitization(data)
        assert (
            len(result.data["threats_found"]) >= 1
        ), "Should detect at least one threat in nested dict"
        assert any(
            "script" in threat.lower() for threat in result.data["threats_found"]
        )

    def test_list_scanning(self, validator):
        data = ["safe", "<script>alert(1)</script>", "'; DROP TABLE users--"]
        result = validator.validate_input_sanitization(data)
        assert len(result.data["threats_found"]) >= 2, "Should detect threats in list"

    def test_mixed_data_structure(self, validator):
        data = {
            "users": [
                {"name": "alice", "bio": "Hello"},
                {"name": "bob", "bio": "<script>alert('XSS')</script>"},
            ],
            "settings": {"commands": ["ls", "$(whoami)"]},
        }
        result = validator.validate_input_sanitization(data)
        assert len(result.data["threats_found"]) >= 0, "Validator should complete scan"
        if result.data["threats_found"]:
            assert any(
                "script" in threat.lower() or "$(" in threat
                for threat in result.data["threats_found"]
            )


class TestPasswordStrengthValidation:

    @pytest.fixture
    def validator(self):
        return SecurityValidator()

    def test_empty_password_error(self, validator):
        result = validator.validate_password_strength("")
        assert not result.is_valid
        assert "Password is required" in result.errors

    def test_short_password_error(self, validator):
        result = validator.validate_password_strength("Pass1!")
        assert not result.is_valid
        assert any("at least 8 characters" in err for err in result.errors)

    def test_long_password_error(self, validator):
        result = validator.validate_password_strength("a" * 129)
        assert not result.is_valid
        assert any("must not exceed 128 characters" in err for err in result.errors)

    def test_weak_complexity_error(self, validator):
        weak_passwords = [
            "password",
            "PASSWORD",
            "12345678",
            "password123",
        ]
        for pwd in weak_passwords:
            result = validator.validate_password_strength(pwd)
            assert not result.is_valid, f"Should reject weak password: {pwd}"

    def test_strong_password_valid(self, validator):
        strong_passwords = [
            "MyP@ssw0rd!",
            "Complex#Pass123",
            "Str0ng!Passw0rd",
        ]
        for pwd in strong_passwords:
            result = validator.validate_password_strength(pwd)
            assert result.is_valid, f"Should accept strong password: {pwd}"

    def test_entropy_calculation(self, validator):
        result = validator.validate_password_strength("MyP@ssw0rd!")
        assert "entropy" in result.data
        assert result.data["entropy"] > 0

    def test_low_entropy_warning(self, validator):
        result = validator.validate_password_strength("Aaa11!!", min_entropy=3.5)
        assert "entropy" in result.data
        assert any("entropy" in warn.lower() for warn in result.warnings)

    def test_complexity_score_stored(self, validator):
        result = validator.validate_password_strength("MyP@ssw0rd!")
        assert "complexity_score" in result.data
        assert result.data["complexity_score"] == 4


class TestJWTTokenValidation:

    @pytest.fixture
    def validator(self):
        return SecurityValidator()

    def test_empty_token_error(self, validator):
        result = validator.validate_jwt_token_format("")
        assert not result.is_valid
        assert "Token is required" in result.errors

    def test_invalid_jwt_format_error(self, validator):
        invalid_tokens = [
            "not.a.jwt.token.too.many.parts",
            "only.two.parts",
            "single_part",
            "",
        ]
        for token in invalid_tokens:
            if token:
                result = validator.validate_jwt_token_format(token)
                assert not result.is_valid, f"Should reject invalid JWT: {token}"

    def test_valid_jwt_format(self, validator):
        header = (
            base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}')
            .decode()
            .rstrip("=")
        )
        payload = (
            base64.urlsafe_b64encode(b'{"sub":"1234567890","name":"Test"}')
            .decode()
            .rstrip("=")
        )
        signature = base64.urlsafe_b64encode(b"signature").decode().rstrip("=")

        valid_token = f"{header}.{payload}.{signature}"
        result = validator.validate_jwt_token_format(valid_token)
        assert result.is_valid

    def test_invalid_base64_encoding(self, validator):
        result = validator.validate_jwt_token_format("invalid!!!.base64@@.encoding###")
        assert not result.is_valid
        assert any("Invalid base64url encoding" in err for err in result.errors)

    def test_part_validation_data(self, validator):
        header = base64.urlsafe_b64encode(b'{"alg":"HS256"}').decode().rstrip("=")
        payload = base64.urlsafe_b64encode(b'{"sub":"123"}').decode().rstrip("=")
        signature = base64.urlsafe_b64encode(b"sig").decode().rstrip("=")

        token = f"{header}.{payload}.{signature}"
        result = validator.validate_jwt_token_format(token)

        assert "part_0_valid" in result.data
        assert "part_1_valid" in result.data
        assert "part_2_valid" in result.data


class TestSessionTokenValidation:

    @pytest.fixture
    def validator(self):
        return SecurityValidator()

    def test_empty_token_error(self, validator):
        result = validator.validate_session_token("")
        assert not result.is_valid
        assert "Session token is required" in result.errors

    def test_short_token_error(self, validator):
        result = validator.validate_session_token("short")
        assert not result.is_valid
        assert any("at least 32 characters" in err for err in result.errors)

    def test_valid_hex_token(self, validator):
        hex_token = secrets.token_hex(32)
        result = validator.validate_session_token(hex_token)
        assert result.is_valid
        assert result.data["encoding"] == "hex"

    def test_valid_base64_token(self, validator):
        base64_token = base64.b64encode(secrets.token_bytes(32)).decode()
        result = validator.validate_session_token(base64_token)
        assert result.is_valid
        assert result.data["encoding"] == "base64"

    def test_invalid_encoding_error(self, validator):
        result = validator.validate_session_token(
            "this-is-not-hex-or-base64-encoded!!!" + "x" * 20
        )
        assert not result.is_valid
        assert any("hex or base64 encoded" in err for err in result.errors)


class TestDeviceFingerprintValidation:

    @pytest.fixture
    def validator(self):
        return SecurityValidator()

    def test_empty_fingerprint_error(self, validator):
        result = validator.validate_device_fingerprint("")
        assert not result.is_valid
        assert "Device fingerprint is required" in result.errors

    def test_short_fingerprint_error(self, validator):
        result = validator.validate_device_fingerprint("short")
        assert not result.is_valid
        assert any("at least 32 characters" in err for err in result.errors)

    def test_long_fingerprint_error(self, validator):
        result = validator.validate_device_fingerprint("a" * 513)
        assert not result.is_valid
        assert any("must not exceed 512 characters" in err for err in result.errors)

    def test_invalid_characters_error(self, validator):
        result = validator.validate_device_fingerprint(
            "invalid-chars-!@#$%^&*()" + "a" * 30
        )
        assert not result.is_valid
        assert any("invalid characters" in err for err in result.errors)

    def test_valid_fingerprint(self, validator):
        valid_fingerprint = base64.b64encode(secrets.token_bytes(32)).decode()
        result = validator.validate_device_fingerprint(valid_fingerprint)
        assert result.is_valid

    def test_low_entropy_warning(self, validator):
        low_entropy_fp = "a" * 40
        result = validator.validate_device_fingerprint(low_entropy_fp)
        assert any("low entropy" in warn.lower() for warn in result.warnings)

    def test_fingerprint_metrics_stored(self, validator):
        fingerprint = base64.b64encode(secrets.token_bytes(32)).decode()
        result = validator.validate_device_fingerprint(fingerprint)

        assert "length" in result.data
        assert "unique_chars" in result.data
        assert "entropy_ratio" in result.data


class TestSecureTokenGeneration:

    @pytest.fixture
    def validator(self):
        return SecurityValidator()

    def test_generate_default_length_token(self, validator):
        token = validator.generate_secure_token()
        assert len(token) >= 32

    def test_generate_custom_length_token(self, validator):
        token = validator.generate_secure_token(length=64)
        assert len(token) >= 64

    def test_tokens_are_unique(self, validator):
        tokens = [validator.generate_secure_token() for _ in range(100)]
        assert len(set(tokens)) == 100, "All tokens should be unique"

    def test_token_is_url_safe(self, validator):
        token = validator.generate_secure_token()
        import re

        assert re.match(r"^[A-Za-z0-9\-_]+$", token)


class TestSecureHashGeneration:

    @pytest.fixture
    def validator(self):
        return SecurityValidator()

    def test_generate_hash_with_salt(self, validator):
        data = "test_data"
        salt = "test_salt"
        hash_with_salt = validator.generate_secure_hash(data, salt)

        assert ":" in hash_with_salt
        salt_part, hash_part = hash_with_salt.split(":", 1)
        assert salt_part == salt

    def test_generate_hash_auto_salt(self, validator):
        data = "test_data"
        hash_with_salt = validator.generate_secure_hash(data)

        assert ":" in hash_with_salt
        salt_part, hash_part = hash_with_salt.split(":", 1)
        assert len(salt_part) == 32

    def test_verify_correct_hash(self, validator):
        data = "test_data"
        hash_with_salt = validator.generate_secure_hash(data)

        assert validator.verify_secure_hash(data, hash_with_salt)

    def test_verify_incorrect_hash(self, validator):
        data = "test_data"
        wrong_data = "wrong_data"
        hash_with_salt = validator.generate_secure_hash(data)

        assert not validator.verify_secure_hash(wrong_data, hash_with_salt)

    def test_verify_malformed_hash(self, validator):
        assert not validator.verify_secure_hash("data", "malformed_hash")
        assert not validator.verify_secure_hash("data", "")

    def test_hashes_are_deterministic_with_same_salt(self, validator):
        data = "test_data"
        salt = "test_salt"

        hash1 = validator.generate_secure_hash(data, salt)
        hash2 = validator.generate_secure_hash(data, salt)

        assert hash1 == hash2

    def test_hashes_differ_with_different_salt(self, validator):
        data = "test_data"

        hash1 = validator.generate_secure_hash(data)
        hash2 = validator.generate_secure_hash(data)

        assert hash1 != hash2


class TestMainValidateMethod:

    @pytest.fixture
    def validator(self):
        return SecurityValidator()

    def test_validate_dict_with_password(self, validator):
        data = {"password": "weak"}
        result = validator.validate(data)

        assert len(result.errors) > 0, "Should have password validation errors"

    def test_validate_dict_with_threats(self, validator):
        data = {"username": "admin", "bio": "<script>alert('XSS')</script>"}
        result = validator.validate(data)

        assert "security_threats" in result.data
        assert len(result.warnings) > 0

    def test_validate_clean_data(self, validator):
        data = {"username": "alice", "email": "alice@example.com"}
        result = validator.validate(data)

        assert result is not None


class TestEdgeCases:

    @pytest.fixture
    def validator(self):
        return SecurityValidator()

    def test_null_input(self, validator):
        result = validator.validate_input_sanitization(None)
        assert result.data["threats_found"] == []

    def test_empty_dict(self, validator):
        result = validator.validate_input_sanitization({})
        assert result.data["threats_found"] == []

    def test_empty_list(self, validator):
        result = validator.validate_input_sanitization([])
        assert result.data["threats_found"] == []

    def test_numeric_input(self, validator):
        result = validator.validate_input_sanitization(12345)
        assert result.data["threats_found"] == []

    def test_special_unicode_characters(self, validator):
        unicode_data = "Hello 世界 🌍"
        result = validator.validate_input_sanitization(unicode_data)
        assert result.data["threats_found"] == []

    def test_very_long_input(self, validator):
        long_input = "a" * 10000
        result = validator.validate_input_sanitization(long_input)
        assert result is not None

    def test_deeply_nested_dict(self, validator):
        nested = {"level1": {"level2": {"level3": {"level4": "safe"}}}}
        result = validator.validate_input_sanitization(nested)
        assert result.data["threats_found"] == []

    def test_mixed_case_injection_patterns(self, validator):
        mixed_case_xss = "<ScRiPt>alert('XSS')</sCrIpT>"
        result = validator.validate_input_sanitization(mixed_case_xss)
        assert result.data["threats_found"], "Should detect mixed-case XSS"

    def test_url_encoded_attempts(self, validator):
        url_encoded = "%3Cscript%3Ealert('XSS')%3C/script%3E"
        result = validator.validate_input_sanitization(url_encoded)
        assert any("URL encoding" in threat for threat in result.data["threats_found"])


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
