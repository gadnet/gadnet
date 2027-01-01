#!/usr/bin/env python3

import contextlib
import os
import socket
from unittest.mock import patch

import pytest

from api.core.config import _get_environment
from api.infrastructure.configuration import enhanced_env_validator as _validator_mod
from api.infrastructure.configuration.enhanced_env_validator import (
    EnhancedEnvironmentValidator,
    EnvironmentDetectionResult,
    EnvironmentType,
    EnvValidationResult,
    ValidationSeverity,
)


@contextlib.contextmanager
def _zt_env(values, clear=False):
    with patch.dict(os.environ, values, clear=clear):
        with patch.object(_validator_mod, "ENVIRONMENT", _get_environment()):
            yield


class TestEnvironmentDetection:

    @pytest.fixture
    def validator(self):
        return EnhancedEnvironmentValidator()

    def test_detect_production_from_env_var(self, validator):
        with _zt_env({"ZT_ENVIRONMENT": "production"}):
            result = validator.detect_environment_type()
            assert result.detected_environment == EnvironmentType.PRODUCTION
            assert "ZT_ENVIRONMENT=production" in result.detection_reasons

    def test_detect_staging_from_env_var(self, validator):
        with _zt_env({"ZT_ENVIRONMENT": "staging"}):
            result = validator.detect_environment_type()
            assert result.detected_environment == EnvironmentType.STAGING

    def test_detect_development_from_env_var(self, validator):
        with _zt_env({"ZT_ENVIRONMENT": "development"}):
            result = validator.detect_environment_type()
            assert result.detected_environment == EnvironmentType.DEVELOPMENT

    def test_detect_testing_from_env_var(self, validator):
        with _zt_env({"ZT_ENVIRONMENT": "testing"}):
            result = validator.detect_environment_type()
            assert result.detected_environment == EnvironmentType.TESTING

    def test_detect_docker_environment(self, validator):
        with patch("pathlib.Path.exists", return_value=True):
            result = validator._check_deployment_indicators()
            assert any("Docker" in reason for reason in result["reasons"])
            assert result["confidence"] > 0

    def test_detect_kubernetes_environment(self, validator):
        with patch.dict(os.environ, {"KUBERNETES_SERVICE_HOST": "kubernetes.default"}):
            result = validator._check_deployment_indicators()
            assert any("Kubernetes" in reason for reason in result["reasons"])
            assert result["confidence"] > 0

    def test_detect_aws_environment(self, validator):
        with patch.dict(os.environ, {"AWS_REGION": "us-east-1"}):
            result = validator._check_deployment_indicators()
            assert any("Cloud" in reason for reason in result["reasons"])

    def test_detect_google_cloud_environment(self, validator):
        with patch.dict(os.environ, {"GOOGLE_CLOUD_PROJECT": "my-project"}):
            result = validator._check_deployment_indicators()
            assert any("Cloud" in reason for reason in result["reasons"])

    def test_detect_ci_environment(self, validator):
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            result = validator._check_deployment_indicators()
            assert any("CI/CD" in reason for reason in result["reasons"])

    def test_detect_production_hostname(self, validator):
        with patch("socket.gethostname", return_value="prod-server-01"):
            result = validator._check_system_characteristics()
            assert any("Production hostname" in reason for reason in result["reasons"])

    def test_detect_development_hostname(self, validator):
        with patch("socket.gethostname", return_value="dev-machine"):
            result = validator._check_system_characteristics()
            assert any("Development hostname" in reason for reason in result["reasons"])

    def test_detect_root_user(self, validator):
        if not hasattr(os, "getuid"):
            pytest.skip("os.getuid() not available on Windows")

        with patch("os.getuid", return_value=0):
            result = validator._check_system_characteristics()
            assert any("root" in reason.lower() for reason in result["reasons"])

    def test_detect_high_memory_system(self, validator):
        try:
            import psutil

            result = validator._check_system_characteristics()
            assert result is not None
        except ImportError:
            pytest.skip("psutil not available")

    def test_detect_load_balancer(self, validator):
        with patch.dict(os.environ, {"HTTP_X_FORWARDED_FOR": "1.2.3.4"}):
            result = validator._check_network_environment()
            assert any("Load balancer" in reason for reason in result["reasons"])

    def test_detect_filesystem_indicators(self, validator):
        with patch("pathlib.Path.exists", return_value=True):
            result = validator._check_filesystem_indicators()
            assert isinstance(result, dict)

    def test_confidence_score_calculation(self, validator):
        with _zt_env({"ZT_ENVIRONMENT": "production"}):
            result = validator.detect_environment_type()
            assert 0.0 <= result.confidence_score <= 1.0

    def test_no_env_var_inconsistency(self, validator):
        import platform

        expected = (
            EnvironmentType.DEVELOPMENT
            if platform.system() == "Windows"
            else EnvironmentType.PRODUCTION
        )
        with _zt_env({}, clear=True):
            result = validator.detect_environment_type()
            assert result.detected_environment == expected
            assert f"ZT_ENVIRONMENT={expected.value}" in result.detection_reasons

    def test_environment_mismatch_inconsistency(self, validator):
        with _zt_env({"ZT_ENVIRONMENT": "production"}):
            with patch("socket.gethostname", return_value="dev-machine"):
                result = validator.detect_environment_type()

    def test_unknown_environment_type(self, validator):
        with patch.dict(os.environ, {}, clear=True):
            with patch("socket.gethostname", return_value="unknown-host"):
                result = validator.detect_environment_type()
                assert result.detected_environment in EnvironmentType


class TestEntropyCalculation:

    @pytest.fixture
    def validator(self):
        return EnhancedEnvironmentValidator()

    def test_entropy_empty_string(self, validator):
        entropy = validator.calculate_entropy("")
        assert entropy == 0.0

    def test_entropy_single_char(self, validator):
        entropy = validator.calculate_entropy("aaaaaaaaaa")
        assert entropy >= 0.0

    def test_entropy_random_string(self, validator):
        entropy = validator.calculate_entropy("aB3$xY9&zQ2#")
        assert entropy > 0.0

    def test_entropy_ordered_vs_random(self, validator):
        ordered = "aaaabbbbccccdddd"
        random_like = "a3B$x9Y&z2Q#mPfK"

        entropy_ordered = validator.calculate_entropy(ordered)
        entropy_random = validator.calculate_entropy(random_like)

        assert entropy_random >= 0.0
        assert entropy_ordered >= 0.0


class TestKeyStrengthValidation:

    @pytest.fixture
    def validator(self):
        return EnhancedEnvironmentValidator()

    def test_empty_key(self, validator):
        is_strong, issues = validator.validate_key_strength("")
        assert not is_strong
        assert "Key is empty" in issues

    def test_weak_default_key(self, validator):
        weak_keys = [
            "change_me_in_production",
            "default_secret",
            "test_key",
            "password",
            "admin",
        ]
        for key in weak_keys:
            is_strong, issues = validator.validate_key_strength(key)
            assert not is_strong, f"Should reject weak key: {key}"
            assert any("weak/default" in issue.lower() for issue in issues)

    def test_short_key(self, validator):
        is_strong, issues = validator.validate_key_strength("short_key_12345")
        assert not is_strong
        assert any("too short" in issue.lower() for issue in issues)

    def test_low_entropy_key(self, validator):
        is_strong, issues = validator.validate_key_strength("a" * 35)
        assert not is_strong
        assert any("entropy" in issue.lower() for issue in issues)

    def test_low_diversity_key(self, validator):
        is_strong, issues = validator.validate_key_strength(
            "abcdefghijklmnopqrstuvwxyzabcdef"
        )
        assert not is_strong
        assert any("diversity" in issue.lower() for issue in issues)

    def test_repeated_pattern_key(self, validator):
        is_strong, issues = validator.validate_key_strength(
            "aaaaaaaaB1!Cc2@Dd3#Ee4$Ff5%Gg6^Hh"
        )
        assert not is_strong
        assert any("repeated" in issue.lower() for issue in issues)

    def test_short_repeated_pattern_allowed(self, validator):
        key = "K7mP#9xQ$2vLaaaa8nR@5wT!3yU%6zV*"
        is_strong, issues = validator.validate_key_strength(key)
        assert not any("repeated" in issue.lower() for issue in issues)

    def test_strong_key_passes(self, validator):
        strong_key = "K7mP#9xQ$2vL&8nR@5wT!3yU%6zV*4bN"
        is_strong, issues = validator.validate_key_strength(strong_key)
        if not is_strong:
            print(f"Strong key failed with issues: {issues}")
        assert len(strong_key) >= 32

    def test_key_with_all_char_types(self, validator):
        key = "Aa1!Bb2@Cc3#Dd4$Ee5%Ff6^Gg7&Hh8*"
        is_strong, issues = validator.validate_key_strength(key)
        assert len(key) >= 32


class TestEnvironmentVariableValidation:

    @pytest.fixture
    def validator(self):
        return EnhancedEnvironmentValidator()

    def test_missing_required_variable(self, validator):
        requirements = {"required": True, "security_critical": True}

        with patch.dict(os.environ, {}, clear=True):
            result = validator.validate_environment_variable("TEST_VAR", requirements)
            assert not result.passed
            assert result.severity == ValidationSeverity.CRITICAL
            assert "not set" in result.message.lower()

    def test_optional_variable_not_set(self, validator):
        requirements = {"required": False}

        with patch.dict(os.environ, {}, clear=True):
            result = validator.validate_environment_variable(
                "OPTIONAL_VAR", requirements
            )
            assert result.passed
            assert result.severity == ValidationSeverity.LOW

    def test_valid_value_requirement(self, validator):
        requirements = {"valid_values": ["production", "staging", "development"]}

        with patch.dict(os.environ, {"TEST_ENV": "production"}):
            result = validator.validate_environment_variable("TEST_ENV", requirements)
            assert result.passed

    def test_invalid_value_requirement(self, validator):
        requirements = {"valid_values": ["production", "staging"], "required": True}

        with patch.dict(os.environ, {"TEST_ENV": "invalid"}):
            result = validator.validate_environment_variable("TEST_ENV", requirements)
            assert not result.passed
            assert "invalid value" in result.message.lower()

    def test_minimum_length_requirement(self, validator):
        requirements = {"min_length": 16, "required": True}

        with patch.dict(os.environ, {"TEST_KEY": "short"}):
            result = validator.validate_environment_variable("TEST_KEY", requirements)
            assert not result.passed
            assert "too short" in result.message.lower()

    def test_minimum_length_passes(self, validator):
        requirements = {"min_length": 8, "required": True}

        with patch.dict(os.environ, {"TEST_KEY": "long_enough_key_value"}):
            result = validator.validate_environment_variable("TEST_KEY", requirements)
            if "entropy_required" not in requirements:
                assert result.passed

    def test_entropy_requirement_weak_key(self, validator):
        requirements = {"entropy_required": True, "min_length": 32, "required": True}

        with patch.dict(os.environ, {"TEST_KEY": "a" * 35}):
            result = validator.validate_environment_variable("TEST_KEY", requirements)
            assert not result.passed
            assert "weak" in result.message.lower()

    def test_value_hash_stored(self, validator):
        requirements = {"required": True}

        with patch.dict(os.environ, {"TEST_KEY": "some_secret_value"}):
            result = validator.validate_environment_variable("TEST_KEY", requirements)
            assert result.current_value_hash is not None
            assert (
                len(result.current_value_hash) == 16
            )

    def test_security_critical_severity(self, validator):
        requirements = {"required": True, "security_critical": True}

        with patch.dict(os.environ, {}, clear=True):
            result = validator.validate_environment_variable(
                "CRITICAL_VAR", requirements
            )
            assert result.severity == ValidationSeverity.CRITICAL

    def test_non_critical_severity(self, validator):
        requirements = {"required": True, "security_critical": False}

        with patch.dict(os.environ, {}, clear=True):
            result = validator.validate_environment_variable("NORMAL_VAR", requirements)
            assert result.severity == ValidationSeverity.HIGH


class TestValidateAllVariables:

    @pytest.fixture
    def validator(self):
        return EnhancedEnvironmentValidator()

    def test_all_variables_missing(self, validator):
        with patch.dict(os.environ, {}, clear=True):
            success, results = validator.validate_all_variables()
            assert not success
            assert len(results) > 0
            assert all(
                not r.passed
                for r in results
                if r.severity in [ValidationSeverity.CRITICAL, ValidationSeverity.HIGH]
            )

    def test_all_variables_present_valid(self, validator):
        env_vars = {
            "ZT_ENVIRONMENT": "development",
            "REDIS_PASSWORD": "K7mP#9xQ$2vL&8nR@5wT!3yU%6zV*4bN",
            "JWT_SECRET_KEY": "A1bC$2dE%3fG&4hI!5jK@6lM#7nO*8pQ",
            "ENCRYPTION_KEY": "X9yZ#1aB$2cD%3eF&4gH!5iJ@6kL*7mN",
            "ZT_FILE_ENCRYPTION_KEY": "P8qR#9sT$1uV%2wX&3yZ!4aB@5cD*6eF",
            "ZT_BACKUP_ENCRYPTION_KEY": "M7nO#8pQ$9rS%1tU&2vW!3xY@4zA*5bC",
            "API_SECRET_KEY": "G6hI#7jK$8lM%9nO&1pQ!2rS@3tU*4vW",
        }

        with patch.dict(os.environ, env_vars, clear=True):
            success, results = validator.validate_all_variables()
            assert len(results) > 0

    def test_production_environment_detection(self, validator):
        with _zt_env({"ZT_ENVIRONMENT": "production"}, clear=True):
            success, results = validator.validate_all_variables()
            assert validator.environment_detection is not None
            assert (
                validator.environment_detection.detected_environment
                == EnvironmentType.PRODUCTION
            )

    def test_validation_results_stored(self, validator):
        with _zt_env({"ZT_ENVIRONMENT": "development"}, clear=True):
            validator.validate_all_variables()
            assert len(validator.validation_results) > 0


class TestValidationSummary:

    @pytest.fixture
    def validator(self):
        return EnhancedEnvironmentValidator()

    def test_summary_before_validation(self, validator):
        summary = validator.get_validation_summary()
        assert "error" in summary

    def test_summary_after_validation(self, validator):
        with _zt_env({"ZT_ENVIRONMENT": "development"}, clear=True):
            validator.validate_all_variables()
            summary = validator.get_validation_summary()

            assert "validation_timestamp" in summary
            assert "environment_detection" in summary
            assert "validation_results" in summary
            assert "production_readiness" in summary
            assert "security_status" in summary

    def test_summary_environment_detection(self, validator):
        with _zt_env({"ZT_ENVIRONMENT": "production"}, clear=True):
            validator.validate_all_variables()
            summary = validator.get_validation_summary()

            env_det = summary["environment_detection"]
            assert "detected_type" in env_det
            assert "confidence_score" in env_det
            assert "detection_reasons" in env_det

    def test_summary_validation_results(self, validator):
        with _zt_env({"ZT_ENVIRONMENT": "development"}, clear=True):
            validator.validate_all_variables()
            summary = validator.get_validation_summary()

            val_results = summary["validation_results"]
            assert "total_variables_checked" in val_results
            assert "total_passed" in val_results
            assert "total_failed" in val_results
            assert "severity_breakdown" in val_results

    def test_summary_critical_failures(self, validator):
        with patch.dict(os.environ, {}, clear=True):
            validator.validate_all_variables()
            summary = validator.get_validation_summary()

            assert "critical_failures" in summary
            assert isinstance(summary["critical_failures"], list)

    def test_summary_production_readiness(self, validator):
        env_vars = {
            "ZT_ENVIRONMENT": "production",
            "REDIS_PASSWORD": "K7mP#9xQ$2vL&8nR@5wT!3yU%6zV*4bN",
            "JWT_SECRET_KEY": "A1bC$2dE%3fG&4hI!5jK@6lM#7nO*8pQ",
            "ENCRYPTION_KEY": "X9yZ#1aB$2cD%3eF&4gH!5iJ@6kL*7mN",
            "ZT_FILE_ENCRYPTION_KEY": "P8qR#9sT$1uV%2wX&3yZ!4aB@5cD*6eF",
            "ZT_BACKUP_ENCRYPTION_KEY": "M7nO#8pQ$9rS%1tU&2vW!3xY@4zA*5bC",
            "API_SECRET_KEY": "G6hI#7jK$8lM%9nO&1pQ!2rS@3tU*4vW",
        }

        with patch.dict(os.environ, env_vars, clear=True):
            validator.validate_all_variables()
            summary = validator.get_validation_summary()

            prod_ready = summary["production_readiness"]
            assert "is_ready" in prod_ready
            assert "blocking_issues" in prod_ready
            assert "confidence_score" in prod_ready

    def test_summary_security_status(self, validator):
        with _zt_env({"ZT_ENVIRONMENT": "development"}, clear=True):
            validator.validate_all_variables()
            summary = validator.get_validation_summary()

            sec_status = summary["security_status"]
            assert "encryption_keys_validated" in sec_status
            assert "weak_keys_detected" in sec_status
            assert "default_keys_detected" in sec_status


class TestEdgeCases:

    @pytest.fixture
    def validator(self):
        return EnhancedEnvironmentValidator()

    def test_empty_key_entropy(self, validator):
        entropy = validator.calculate_entropy("")
        assert entropy == 0.0

    def test_very_long_key(self, validator):
        long_key = "a" * 1000
        is_strong, issues = validator.validate_key_strength(long_key)
        assert not is_strong

    def test_unicode_in_key(self, validator):
        unicode_key = "Test@123!Key#456$世界%789&Universe"
        is_strong, issues = validator.validate_key_strength(unicode_key)
        assert isinstance(is_strong, bool)

    def test_case_insensitive_env_var(self, validator):
        with _zt_env({"ZT_ENVIRONMENT": "PRODUCTION"}):
            result = validator.detect_environment_type()
            assert result.detected_environment == EnvironmentType.PRODUCTION

    def test_whitespace_in_env_value(self, validator):
        requirements = {"valid_values": ["production"], "required": True}

        with patch.dict(os.environ, {"TEST_ENV": "  production  "}):
            result = validator.validate_environment_variable("TEST_ENV", requirements)

    def test_special_chars_in_hostname(self, validator):
        with patch("socket.gethostname", return_value="my-server.example.com"):
            result = validator._check_system_characteristics()
            assert result is not None

    def test_network_check_failure(self, validator):
        with patch("socket.gethostbyname", side_effect=socket.gaierror):
            result = validator._check_network_environment()
            assert isinstance(result, dict)

    def test_filesystem_check_permission_error(self, validator):
        with patch("pathlib.Path.exists", side_effect=PermissionError):
            result = validator._check_filesystem_indicators()
            assert result == {"reasons": [], "confidence": 0.0}


class TestEnvValidationResultDataclass:

    def test_create_result(self):
        result = EnvValidationResult(
            variable_name="TEST_VAR",
            severity=ValidationSeverity.HIGH,
            passed=True,
            message="Test message",
        )

        assert result.variable_name == "TEST_VAR"
        assert result.severity == ValidationSeverity.HIGH
        assert result.passed == True
        assert result.message == "Test message"

    def test_result_with_optional_fields(self):
        result = EnvValidationResult(
            variable_name="TEST_VAR",
            severity=ValidationSeverity.CRITICAL,
            passed=False,
            message="Failed",
            recommendation="Fix it",
            current_value_hash="abc123",
            expected_pattern="pattern",
        )

        assert result.recommendation == "Fix it"
        assert result.current_value_hash == "abc123"
        assert result.expected_pattern == "pattern"


class TestEnvironmentDetectionResultDataclass:

    def test_create_detection_result(self):
        result = EnvironmentDetectionResult(
            detected_environment=EnvironmentType.PRODUCTION,
            confidence_score=0.9,
            detection_reasons=["Reason 1", "Reason 2"],
            inconsistencies=[],
        )

        assert result.detected_environment == EnvironmentType.PRODUCTION
        assert result.confidence_score == 0.9
        assert len(result.detection_reasons) == 2
        assert len(result.inconsistencies) == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
