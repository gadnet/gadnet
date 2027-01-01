#!/usr/bin/env python3

import pytest

from api.infrastructure.validation.validators.input_validator import InputValidator


class TestInputValidation:

    @pytest.fixture
    def validator(self):
        return InputValidator()

    def test_clean_input_passes(self, validator):
        clean_data = "Hello World"
        result = validator.validate_and_sanitize(clean_data)

        assert result.is_valid
        assert "sanitized_data" in result.data
        assert result.data["sanitized_data"] == clean_data

    def test_xss_threat_detected(self, validator):
        malicious_data = "<script>alert('XSS')</script>"
        result = validator.validate_and_sanitize(malicious_data)

        assert not result.is_valid
        assert "threats_found" in result.data
        assert len(result.errors) > 0

    def test_sql_injection_detected(self, validator):
        malicious_data = "'; DROP TABLE users--"
        result = validator.validate_and_sanitize(malicious_data)

        assert not result.is_valid
        assert "threats_found" in result.data

    def test_command_injection_detected(self, validator):
        malicious_data = "$(whoami)"
        result = validator.validate_and_sanitize(malicious_data)

        assert not result.is_valid
        assert "threats_found" in result.data

    def test_threats_always_errors(self, validator):
        malicious_data = "<script>alert(1)</script>"
        result = validator.validate_and_sanitize(malicious_data)

        assert not result.is_valid
        assert len(result.errors) > 0
        assert any("Security threats detected" in err for err in result.errors)

    def test_sanitized_data_returned(self, validator):
        input_data = "  test  "
        result = validator.validate_and_sanitize(input_data)

        assert "sanitized_data" in result.data
        assert result.data["sanitized_data"] == "test"

    def test_html_stripped_from_input(self, validator):
        input_data = "<p>Hello <b>World</b></p>"
        result = validator.validate_and_sanitize(input_data)

        sanitized = result.data["sanitized_data"]
        assert "<" not in sanitized
        assert ">" not in sanitized
        assert "Hello World" in sanitized or "HelloWorld" in sanitized

    def test_validate_method_calls_validate_and_sanitize(self, validator):
        input_data = "test"
        result = validator.validate(input_data)

        assert result is not None
        assert "sanitized_data" in result.data


class TestRecursiveSanitization:

    @pytest.fixture
    def validator(self):
        return InputValidator()

    def test_sanitize_dict(self, validator):
        data = {"name": "  John  ", "email": "<p>john@example.com</p>"}
        result = validator.validate_and_sanitize(data)

        sanitized = result.data["sanitized_data"]
        assert sanitized["name"] == "John"
        assert "<" not in sanitized["email"]

    def test_sanitize_list(self, validator):
        data = ["  item1  ", "<p>item2</p>", "item3"]
        result = validator.validate_and_sanitize(data)

        sanitized = result.data["sanitized_data"]
        assert sanitized[0] == "item1"
        assert "<" not in sanitized[1]
        assert sanitized[2] == "item3"

    def test_sanitize_nested_dict(self, validator):
        data = {"user": {"name": "  Alice  ", "profile": {"bio": "<p>Developer</p>"}}}
        result = validator.validate_and_sanitize(data)

        sanitized = result.data["sanitized_data"]
        assert sanitized["user"]["name"] == "Alice"
        assert "<" not in sanitized["user"]["profile"]["bio"]

    def test_sanitize_nested_list(self, validator):
        data = [["  a  ", "  b  "], ["<p>c</p>", "d"]]
        result = validator.validate_and_sanitize(data)

        sanitized = result.data["sanitized_data"]
        assert sanitized[0][0] == "a"
        assert sanitized[0][1] == "b"
        assert "<" not in sanitized[1][0]

    def test_sanitize_mixed_structure(self, validator):
        data = {
            "users": [
                {"name": "  Bob  ", "bio": "<p>Admin</p>"},
                {"name": "  Carol  ", "bio": "<b>User</b>"},
            ],
            "settings": {"theme": "  dark  ", "tags": ["<p>tag1</p>", "tag2"]},
        }
        result = validator.validate_and_sanitize(data)

        sanitized = result.data["sanitized_data"]
        assert sanitized["users"][0]["name"] == "Bob"
        assert "<" not in sanitized["users"][0]["bio"]
        assert sanitized["settings"]["theme"] == "dark"
        assert "<" not in sanitized["settings"]["tags"][0]

    def test_sanitize_non_string_values(self, validator):
        data = {
            "number": 42,
            "float": 3.14,
            "boolean": True,
            "none": None,
            "text": "  hello  ",
        }
        result = validator.validate_and_sanitize(data)

        sanitized = result.data["sanitized_data"]
        assert sanitized["number"] == 42
        assert sanitized["float"] == 3.14
        assert sanitized["boolean"] is True
        assert sanitized["none"] is None
        assert sanitized["text"] == "hello"

    def test_sanitize_empty_structures(self, validator):
        result = validator.validate_and_sanitize({})
        assert result.data["sanitized_data"] == {}

        result = validator.validate_and_sanitize([])
        assert result.data["sanitized_data"] == []

        result = validator.validate_and_sanitize("")
        assert result.data["sanitized_data"] == ""

    def test_sanitize_very_long_string(self, validator):
        long_string = "a" * 1500
        result = validator.validate_and_sanitize(long_string)

        sanitized = result.data["sanitized_data"]
        assert len(sanitized) == 1000

    def test_sanitize_deeply_nested_structure(self, validator):
        data = {"level1": {"level2": {"level3": {"level4": {"value": "  deep  "}}}}}
        result = validator.validate_and_sanitize(data)

        sanitized = result.data["sanitized_data"]
        assert sanitized["level1"]["level2"]["level3"]["level4"]["value"] == "deep"


class TestSecurityIntegration:

    @pytest.fixture
    def validator(self):
        return InputValidator()

    def test_multiple_threats_in_dict(self, validator):
        data = {
            "field1": "<script>alert('XSS')</script>",
            "field2": "'; DROP TABLE users--",
            "field3": "safe_value",
        }
        result = validator.validate_and_sanitize(data)

        assert not result.is_valid
        assert "threats_found" in result.data
        assert len(result.data["threats_found"]) >= 1

    def test_multiple_threats_in_list(self, validator):
        data = ["safe", "<script>alert(1)</script>", "'; DROP TABLE users--"]
        result = validator.validate_and_sanitize(data)

        assert not result.is_valid
        assert "threats_found" in result.data

    def test_threat_in_nested_structure(self, validator):
        data = {"user": {"bio": "<script>alert('XSS')</script>"}}
        result = validator.validate_and_sanitize(data)

        assert not result.is_valid
        assert "threats_found" in result.data

    def test_clean_nested_structure_passes(self, validator):
        data = {
            "user": {
                "name": "Alice",
                "email": "alice@example.com",
                "settings": {"theme": "dark", "notifications": True},
            }
        }
        result = validator.validate_and_sanitize(data)

        assert result.is_valid
        assert "sanitized_data" in result.data

    def test_mixed_clean_and_malicious(self, validator):
        data = {
            "safe_field": "This is safe",
            "malicious_field": "<script>alert('XSS')</script>",
            "another_safe": "Also safe",
        }
        result = validator.validate_and_sanitize(data)

        assert not result.is_valid
        assert "sanitized_data" in result.data


class TestEdgeCases:

    @pytest.fixture
    def validator(self):
        return InputValidator()

    def test_null_input(self, validator):
        result = validator.validate_and_sanitize(None)
        assert result is not None
        assert "sanitized_data" in result.data
        assert result.data["sanitized_data"] is None

    def test_numeric_input(self, validator):
        result = validator.validate_and_sanitize(42)
        assert result.data["sanitized_data"] == 42

    def test_boolean_input(self, validator):
        result = validator.validate_and_sanitize(True)
        assert result.data["sanitized_data"] is True

    def test_unicode_characters(self, validator):
        unicode_data = "Hello 世界 🌍"
        result = validator.validate_and_sanitize(unicode_data)

        assert result.is_valid
        assert "世界" in result.data["sanitized_data"]

    def test_special_characters(self, validator):
        special_data = "Test @#$%^&*() characters"
        result = validator.validate_and_sanitize(special_data)

        assert "sanitized_data" in result.data

    def test_whitespace_only(self, validator):
        result = validator.validate_and_sanitize("   ")
        assert result.data["sanitized_data"] == ""

    def test_newlines_and_tabs(self, validator):
        data = "Line1\nLine2\tTabbed"
        result = validator.validate_and_sanitize(data)

        assert result.is_valid
        assert "sanitized_data" in result.data

    def test_empty_dict_in_list(self, validator):
        data = [{"key": "value"}, {}, {"key2": "value2"}]
        result = validator.validate_and_sanitize(data)

        sanitized = result.data["sanitized_data"]
        assert len(sanitized) == 3
        assert sanitized[1] == {}

    def test_list_in_dict_in_list(self, validator):
        data = [{"tags": ["tag1", "tag2"]}, {"tags": ["tag3"]}]
        result = validator.validate_and_sanitize(data)

        sanitized = result.data["sanitized_data"]
        assert len(sanitized[0]["tags"]) == 2
        assert len(sanitized[1]["tags"]) == 1

    def test_extremely_nested_structure(self, validator):
        data = {
            "l1": {
                "l2": {
                    "l3": {
                        "l4": {
                            "l5": {"l6": {"l7": {"l8": {"l9": {"l10": "  value  "}}}}}
                        }
                    }
                }
            }
        }

        result = validator.validate_and_sanitize(data)
        assert result is not None


class TestSecurityValidatorIntegration:

    @pytest.fixture
    def validator(self):
        return InputValidator()

    def test_security_validator_initialized(self, validator):
        assert validator.security_validator is not None

    def test_uses_security_validator_for_threats(self, validator):
        malicious_data = "<script>alert('XSS')</script>"
        result = validator.validate_and_sanitize(malicious_data)

        assert not result.is_valid
        assert "threats_found" in result.data

    def test_all_injection_patterns_detected(self, validator):
        patterns = [
            "<script>alert(1)</script>",
            "'; DROP TABLE users--",
            "$(whoami)",
            "../../../etc/passwd",
        ]

        for pattern in patterns:
            result = validator.validate_and_sanitize(pattern)
            assert not result.is_valid, f"Failed to detect threat: {pattern}"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
