#!/usr/bin/env python3

from datetime import UTC, datetime

import pytest

from api.infrastructure.validation.core.base import (
    BaseValidator,
    CompositeValidator,
    ValidationResult,
)


class TestValidationResult:

    def test_create_valid_result(self):
        result = ValidationResult(is_valid=True)
        assert result.is_valid
        assert len(result.errors) == 0
        assert len(result.warnings) == 0
        assert len(result.data) == 0

    def test_create_invalid_result(self):
        result = ValidationResult(is_valid=False, errors=["Error 1"])
        assert not result.is_valid
        assert len(result.errors) == 1

    def test_add_error_sets_invalid(self):
        result = ValidationResult(is_valid=True)
        assert result.is_valid

        result.add_error("Test error")
        assert not result.is_valid
        assert "Test error" in result.errors

    def test_add_warning_does_not_affect_validity(self):
        result = ValidationResult(is_valid=True)
        result.add_warning("Test warning")

        assert result.is_valid
        assert "Test warning" in result.warnings

    def test_multiple_errors(self):
        result = ValidationResult()
        result.add_error("Error 1")
        result.add_error("Error 2")
        result.add_error("Error 3")

        assert not result.is_valid
        assert len(result.errors) == 3

    def test_multiple_warnings(self):
        result = ValidationResult()
        result.add_warning("Warning 1")
        result.add_warning("Warning 2")

        assert result.is_valid
        assert len(result.warnings) == 2

    def test_data_storage(self):
        result = ValidationResult(data={"key": "value"})
        assert result.data["key"] == "value"

        result.data["new_key"] = "new_value"
        assert result.data["new_key"] == "new_value"

    def test_timestamp_set_on_creation(self):
        before = datetime.now(UTC)
        result = ValidationResult()
        after = datetime.now(UTC)

        assert before <= result.timestamp <= after

    def test_to_dict_conversion(self):
        result = ValidationResult(
            is_valid=False,
            errors=["Error 1"],
            warnings=["Warning 1"],
            data={"key": "value"},
        )

        result_dict = result.to_dict()

        assert result_dict["is_valid"] == False
        assert result_dict["errors"] == ["Error 1"]
        assert result_dict["warnings"] == ["Warning 1"]
        assert result_dict["data"] == {"key": "value"}
        assert "timestamp" in result_dict


class ConcreteValidator(BaseValidator):

    def validate(self, data):
        result = self.create_result()

        if data is None:
            result.add_error("Data is required")

        if isinstance(data, str) and data == "invalid":
            result.add_error("Data cannot be 'invalid'")

        if isinstance(data, dict) and "warning" in data:
            result.add_warning("Warning field present")

        return result


class TestBaseValidator:

    @pytest.fixture
    def validator(self):
        return ConcreteValidator()

    def test_create_result(self, validator):
        result = validator.create_result()
        assert isinstance(result, ValidationResult)
        assert result.is_valid

    def test_create_result_with_params(self, validator):
        result = validator.create_result(
            is_valid=False,
            errors=["Error"],
            warnings=["Warning"],
            data={"key": "value"},
        )

        assert not result.is_valid
        assert result.errors == ["Error"]
        assert result.warnings == ["Warning"]
        assert result.data == {"key": "value"}

    def test_validate_required_field_with_value(self, validator):
        error = validator.validate_required_field("value", "test_field")
        assert error is None

    def test_validate_required_field_none(self, validator):
        error = validator.validate_required_field(None, "test_field")
        assert error == "test_field is required"

    def test_validate_required_field_empty_string(self, validator):
        error = validator.validate_required_field("", "test_field")
        assert error == "test_field is required"

    def test_validate_required_field_zero(self, validator):
        error = validator.validate_required_field(0, "test_field")
        assert error is None

    def test_validate_string_length_valid(self, validator):
        error = validator.validate_string_length("test", min_length=2, max_length=10)
        assert error is None

    def test_validate_string_length_too_short(self, validator):
        error = validator.validate_string_length("a", min_length=5, field_name="test")
        assert "at least 5 characters" in error

    def test_validate_string_length_too_long(self, validator):
        error = validator.validate_string_length(
            "abcdefghijk", max_length=10, field_name="test"
        )
        assert "must not exceed 10 characters" in error

    def test_validate_string_length_not_string(self, validator):
        error = validator.validate_string_length(123, field_name="test")
        assert "must be a string" in error

    def test_validate_regex_pattern_valid(self, validator):
        error = validator.validate_regex_pattern("test123", r"^[a-z0-9]+$", "test")
        assert error is None

    def test_validate_regex_pattern_invalid(self, validator):
        error = validator.validate_regex_pattern("test@!", r"^[a-z0-9]+$", "test")
        assert "format is invalid" in error

    def test_validate_regex_pattern_not_string(self, validator):
        error = validator.validate_regex_pattern(123, r"^[0-9]+$", "test")
        assert "must be a string" in error

    def test_validate_numeric_range_valid(self, validator):
        error = validator.validate_numeric_range(5, min_value=1, max_value=10)
        assert error is None

    def test_validate_numeric_range_too_low(self, validator):
        error = validator.validate_numeric_range(0, min_value=1, field_name="test")
        assert "must be at least 1" in error

    def test_validate_numeric_range_too_high(self, validator):
        error = validator.validate_numeric_range(11, max_value=10, field_name="test")
        assert "must not exceed 10" in error

    def test_validate_numeric_range_not_numeric(self, validator):
        error = validator.validate_numeric_range("abc", field_name="test")
        assert "must be a number" in error

    def test_validate_numeric_range_string_number(self, validator):
        error = validator.validate_numeric_range("5", min_value=1, max_value=10)
        assert error is None

    def test_sanitize_string_basic(self, validator):
        sanitized = validator.sanitize_string("  test  ")
        assert sanitized == "test"

    def test_sanitize_string_html_removal(self, validator):
        sanitized = validator.sanitize_string("<p>test</p>", strip_html=True)
        assert sanitized == "test"

    def test_sanitize_string_no_html_removal(self, validator):
        sanitized = validator.sanitize_string("<p>test</p>", strip_html=False)
        assert sanitized == "<p>test</p>"

    def test_sanitize_string_max_length(self, validator):
        sanitized = validator.sanitize_string("abcdefghijk", max_length=5)
        assert sanitized == "abcde"

    def test_sanitize_string_non_string(self, validator):
        sanitized = validator.sanitize_string(123)
        assert sanitized == "123"

    def test_sanitize_string_none(self, validator):
        sanitized = validator.sanitize_string(None)
        assert sanitized == ""

    def test_concrete_validator_valid_data(self, validator):
        result = validator.validate("valid data")
        assert result.is_valid

    def test_concrete_validator_none_data(self, validator):
        result = validator.validate(None)
        assert not result.is_valid
        assert "Data is required" in result.errors

    def test_concrete_validator_invalid_data(self, validator):
        result = validator.validate("invalid")
        assert not result.is_valid
        assert "Data cannot be 'invalid'" in result.errors

    def test_concrete_validator_warning_data(self, validator):
        result = validator.validate({"warning": "test"})
        assert result.is_valid
        assert "Warning field present" in result.warnings


class SimpleValidator1(BaseValidator):

    def validate(self, data):
        result = self.create_result()
        if not isinstance(data, dict):
            result.add_error("Data must be a dict")
        if isinstance(data, dict) and "field1" not in data:
            result.add_warning("field1 is missing")
        return result


class SimpleValidator2(BaseValidator):

    def validate(self, data):
        result = self.create_result()
        if isinstance(data, dict) and "field2" not in data:
            result.add_error("field2 is required")
        return result


class TestCompositeValidator:

    def test_composite_all_pass(self):
        validator1 = SimpleValidator1()
        validator2 = SimpleValidator2()
        composite = CompositeValidator([validator1, validator2])

        result = composite.validate({"field1": "value1", "field2": "value2"})
        assert result.is_valid

    def test_composite_one_fails(self):
        validator1 = SimpleValidator1()
        validator2 = SimpleValidator2()
        composite = CompositeValidator([validator1, validator2])

        result = composite.validate({"field1": "value1"})
        assert not result.is_valid
        assert "field2 is required" in result.errors

    def test_composite_multiple_failures(self):
        validator1 = SimpleValidator1()
        validator2 = SimpleValidator2()
        composite = CompositeValidator([validator1, validator2])

        result = composite.validate("not a dict")
        assert not result.is_valid
        assert len(result.errors) >= 1

    def test_composite_warnings_combined(self):
        validator1 = SimpleValidator1()
        validator2 = SimpleValidator2()
        composite = CompositeValidator([validator1, validator2])

        result = composite.validate({"field2": "value2"})
        assert "field1 is missing" in result.warnings

    def test_composite_data_merged(self):

        class DataValidator1(BaseValidator):
            def validate(self, data):
                result = self.create_result()
                result.data["validator1"] = "data1"
                return result

        class DataValidator2(BaseValidator):
            def validate(self, data):
                result = self.create_result()
                result.data["validator2"] = "data2"
                return result

        composite = CompositeValidator([DataValidator1(), DataValidator2()])
        result = composite.validate({})

        assert result.data["validator1"] == "data1"
        assert result.data["validator2"] == "data2"

    def test_composite_empty_validators_list(self):
        composite = CompositeValidator([])
        result = composite.validate({})
        assert result.is_valid

    def test_composite_single_validator(self):
        validator = SimpleValidator1()
        composite = CompositeValidator([validator])

        result = composite.validate({"field1": "value1"})
        assert result.is_valid


class TestEdgeCases:

    @pytest.fixture
    def validator(self):
        return ConcreteValidator()

    def test_validate_string_length_no_constraints(self, validator):
        error = validator.validate_string_length("any length")
        assert error is None

    def test_validate_numeric_range_no_constraints(self, validator):
        error = validator.validate_numeric_range(99999)
        assert error is None

    def test_validate_regex_with_invalid_pattern(self, validator):
        error = validator.validate_regex_pattern("test", "[invalid(", "test")
        assert "validation pattern error" in error

    def test_sanitize_complex_html(self, validator):
        html = "<div><p>Test</p><script>alert('xss')</script></div>"
        sanitized = validator.sanitize_string(html, strip_html=True)
        assert "<" not in sanitized
        assert ">" not in sanitized

    def test_multiple_validators_same_error(self):

        class DuplicateErrorValidator(BaseValidator):
            def validate(self, data):
                result = self.create_result()
                result.add_error("Duplicate error")
                return result

        composite = CompositeValidator(
            [DuplicateErrorValidator(), DuplicateErrorValidator()]
        )

        result = composite.validate({})
        assert result.errors.count("Duplicate error") == 2


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
