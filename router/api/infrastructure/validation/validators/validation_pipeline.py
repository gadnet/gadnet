#!/usr/bin/env python3

from datetime import UTC, datetime
from enum import Enum
from typing import Any

from ....infrastructure.logging.logger_factory import get_module_logger
from ..core.base import BaseValidator, ValidationResult


class ValidationMode(Enum):

    FAIL_FAST = "fail_fast"
    COLLECT_ALL = "collect_all"
    WARN_ONLY = "warn_only"


class ValidationStage(Enum):

    INPUT = "input"
    SECURITY = "security"
    BUSINESS = "business"
    OUTPUT = "output"


class ValidationPipeline:

    def __init__(
        self,
        validators: list[BaseValidator],
        mode: ValidationMode = ValidationMode.FAIL_FAST,
        stages: dict[ValidationStage, list[BaseValidator]] | None = None,
    ):
        self.validators = validators
        self.mode = mode
        self.stages = stages or {}

        self.execution_times = []
        self.total_validations = 0
        self.failed_validations = 0

    async def validate(
        self, data: Any, context: dict[str, Any] | None = None
    ) -> ValidationResult:
        start_time = datetime.now(UTC)
        combined_result = ValidationResult()
        context = context or {}

        try:
            if self.stages:
                for stage in [
                    ValidationStage.INPUT,
                    ValidationStage.SECURITY,
                    ValidationStage.BUSINESS,
                    ValidationStage.OUTPUT,
                ]:
                    stage_validators = self.stages.get(stage, [])
                    if stage_validators:
                        stage_result = await self._execute_stage(
                            stage, stage_validators, data, context
                        )
                        combined_result = self._merge_results(
                            combined_result, stage_result
                        )

                        if (
                            self.mode == ValidationMode.FAIL_FAST
                            and not stage_result.is_valid
                        ):
                            break
            else:
                for validator in self.validators:
                    validator_result = await self._execute_validator(
                        validator, data, context
                    )
                    combined_result = self._merge_results(
                        combined_result, validator_result
                    )

                    if (
                        self.mode == ValidationMode.FAIL_FAST
                        and not validator_result.is_valid
                    ):
                        break

            if self.mode == ValidationMode.WARN_ONLY and combined_result.errors:
                combined_result.warnings.extend(combined_result.errors)
                combined_result.errors = []
                combined_result.is_valid = True

            self.total_validations += 1
            if not combined_result.is_valid:
                self.failed_validations += 1

            execution_time = (datetime.now(UTC) - start_time).total_seconds()
            self.execution_times.append(execution_time)

            combined_result.data["pipeline_metadata"] = {
                "execution_time_ms": execution_time * 1000,
                "validators_executed": (
                    len(self.validators)
                    if not self.stages
                    else sum(len(v) for v in self.stages.values())
                ),
                "mode": self.mode.value,
                "timestamp": start_time.isoformat(),
            }

            return combined_result

        except Exception as e:
            get_module_logger(__name__).error(
                f"Validation pipeline error: {e}", exc_info=True
            )
            error_result = ValidationResult(is_valid=False)
            error_result.add_error(f"Pipeline execution error: {e!s}")
            return error_result

    async def _execute_stage(
        self,
        stage: ValidationStage,
        validators: list[BaseValidator],
        data: Any,
        context: dict[str, Any],
    ) -> ValidationResult:
        stage_result = ValidationResult()

        get_module_logger(__name__).debug(f"Executing validation stage: {stage.value}")

        for validator in validators:
            validator_result = await self._execute_validator(validator, data, context)
            stage_result = self._merge_results(stage_result, validator_result)

            if self.mode == ValidationMode.FAIL_FAST and not validator_result.is_valid:
                break

        return stage_result

    async def _execute_validator(
        self, validator: BaseValidator, data: Any, context: dict[str, Any]
    ) -> ValidationResult:
        try:
            if hasattr(validator, "validate_async"):
                result = await validator.validate_async(data, context)
            else:
                result = validator.validate(data)

            return result

        except Exception as e:
            get_module_logger(__name__).error(
                f"Validator {validator.__class__.__name__} failed: {e}", exc_info=True
            )
            error_result = ValidationResult(is_valid=False)
            error_result.add_error(
                f"Validator {validator.__class__.__name__} error: {e!s}"
            )
            return error_result

    def _merge_results(
        self, target: ValidationResult, source: ValidationResult
    ) -> ValidationResult:
        target.errors.extend(source.errors)
        target.warnings.extend(source.warnings)
        target.data.update(source.data)

        if not source.is_valid:
            target.is_valid = False

        return target

    def get_metrics(self) -> dict[str, Any]:
        if not self.execution_times:
            return {
                "total_validations": 0,
                "failed_validations": 0,
                "success_rate": 0.0,
                "avg_execution_time_ms": 0.0,
            }

        return {
            "total_validations": self.total_validations,
            "failed_validations": self.failed_validations,
            "success_rate": (
                (
                    (self.total_validations - self.failed_validations)
                    / self.total_validations
                    * 100
                )
                if self.total_validations > 0
                else 0.0
            ),
            "avg_execution_time_ms": sum(self.execution_times)
            / len(self.execution_times)
            * 1000,
            "min_execution_time_ms": min(self.execution_times) * 1000,
            "max_execution_time_ms": max(self.execution_times) * 1000,
        }
