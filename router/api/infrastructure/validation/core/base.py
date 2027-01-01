#!/usr/bin/env python3

import re
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from typing import Any

from ....infrastructure.logging.logger_factory import get_logger


class ValidationResult:

    def __init__(
        self,
        is_valid: bool = True,
        errors: list[str] | None = None,
        warnings: list[str] | None = None,
        data: dict[str, Any] | None = None,
    ):
        self.is_valid = is_valid
        self.errors = errors or []
        self.warnings = warnings or []
        self.data = data or {}
        self.timestamp = datetime.now(UTC)

    @property
    def error(self) -> str:
        return self.errors[0] if self.errors else ""

    def add_error(self, message: str):
        self.errors.append(message)
        self.is_valid = False

    def add_warning(self, message: str):
        self.warnings.append(message)

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_valid": self.is_valid,
            "errors": self.errors,
            "warnings": self.warnings,
            "data": self.data,
            "timestamp": self.timestamp.isoformat(),
        }

    def __bool__(self) -> bool:
        return self.is_valid


class BaseValidator(ABC):

    def __init__(self):
        self.logger = get_logger(self.__class__.__name__)

    def create_result(
        self,
        is_valid: bool = True,
        errors: list[str] | None = None,
        warnings: list[str] | None = None,
        data: dict[str, Any] | None = None,
    ) -> ValidationResult:
        return ValidationResult(is_valid, errors, warnings, data)

    def validate_required_field(self, value: Any, field_name: str) -> str | None:
        if value is None or value == "":
            return f"{field_name} is required"
        return None

    def validate_string_length(
        self,
        value: str,
        min_length: int = 0,
        max_length: int | None = None,
        field_name: str = "field",
    ) -> str | None:
        if not isinstance(value, str):
            return f"{field_name} must be a string"

        if len(value) < min_length:
            return f"{field_name} must be at least {min_length} characters long"

        if max_length and len(value) > max_length:
            return f"{field_name} must not exceed {max_length} characters"

        return None

    def validate_regex_pattern(
        self, value: str, pattern: str, field_name: str = "field"
    ) -> str | None:
        if not isinstance(value, str):
            return f"{field_name} must be a string"

        try:
            if not re.match(pattern, value):
                return f"{field_name} format is invalid"
        except re.error as e:
            self.logger.error(f"Invalid regex pattern {pattern}: {e}")
            return f"{field_name} validation pattern error"

        return None

    def validate_numeric_range(
        self,
        value: Any,
        min_value: float | None = None,
        max_value: float | None = None,
        field_name: str = "field",
    ) -> str | None:
        try:
            num_value = float(value)
        except (ValueError, TypeError):
            return f"{field_name} must be a number"

        if min_value is not None and num_value < min_value:
            return f"{field_name} must be at least {min_value}"

        if max_value is not None and num_value > max_value:
            return f"{field_name} must not exceed {max_value}"

        return None

    def sanitize_string(
        self, value: str, max_length: int | None = None, strip_html: bool = True
    ) -> str:
        if not isinstance(value, str):
            return str(value) if value is not None else ""

        sanitized = value.strip()

        if strip_html:
            sanitized = re.sub(r"<[^>]+>", "", sanitized)

        if max_length and len(sanitized) > max_length:
            sanitized = sanitized[:max_length]

        return sanitized

    @abstractmethod
    def validate(self, data: Any) -> ValidationResult:
        pass


class CompositeValidator(BaseValidator):

    def __init__(self, validators: list[BaseValidator]):
        super().__init__()
        self.validators = validators

    def validate(self, data: Any) -> ValidationResult:
        combined_result = self.create_result()

        for validator in self.validators:
            result = validator.validate(data)

            combined_result.errors.extend(result.errors)
            combined_result.warnings.extend(result.warnings)

            combined_result.data.update(result.data)

            if not result.is_valid:
                combined_result.is_valid = False

        return combined_result


__all__ = [
    "BaseValidator",
    "CompositeValidator",
    "ValidationResult",
]
