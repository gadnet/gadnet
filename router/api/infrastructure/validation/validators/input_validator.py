#!/usr/bin/env python3

from typing import Any

from ..core.base import BaseValidator, ValidationResult
from .security_validator import SecurityValidator


class InputValidator(BaseValidator):

    def __init__(self):
        super().__init__()
        self.security_validator = SecurityValidator()

    def validate_and_sanitize(self, input_data: Any) -> ValidationResult:
        result = self.create_result()

        security_result = self.security_validator.validate_input_sanitization(
            input_data
        )

        if security_result.data.get("threats_found"):
            threats = security_result.data["threats_found"]
            result.data["threats_found"] = threats

            result.add_error(f"Security threats detected: {threats}")

        sanitized_data = self._sanitize_recursive(input_data)
        result.data["sanitized_data"] = sanitized_data

        return result

    def _sanitize_recursive(self, data: Any) -> Any:
        if isinstance(data, dict):
            return {key: self._sanitize_recursive(value) for key, value in data.items()}
        if isinstance(data, list):
            return [self._sanitize_recursive(item) for item in data]
        if isinstance(data, str):
            return self.sanitize_string(data, max_length=1000, strip_html=True)
        return data

    def validate(self, data: Any) -> ValidationResult:
        return self.validate_and_sanitize(data)
