from __future__ import annotations

import pytest

from api.infrastructure.configuration.env_validator import (
    _DEV_FIXTURE_MARKERS,
    EnvironmentValidator,
    _detect_dev_fixture,
)


class TestDetectDevFixture:

    @pytest.mark.parametrize(
        "value,expected_marker",
        [
            (
                "test_jwt_secret_key_for_testing_minimum_32_characters",
                "_for_testing_",
            ),
            ("/home/bravo/.gadnet/zt-keys", "/home/bravo/"),
            (
                "dev-redis-password-for-local-wsl-preview-only-32chars-min",
                "dev-redis-password",
            ),
            ("JWT_SECRET_PLACEHOLDER", "_PLACEHOLDER"),
        ],
    )
    def test_detects_known_dev_markers(self, value: str, expected_marker: str) -> None:
        assert _detect_dev_fixture(value) == expected_marker

    def test_returns_none_for_real_random(self) -> None:
        sample = "v8YfQ3Lk9p2N_R7-Sm5BcXdEhWtUiOaZjPgKvHnMrFlQyTxAwGbDeCnUaZjPgKvHnMr"
        assert _detect_dev_fixture(sample) is None

    def test_marker_tuple_is_immutable(self) -> None:
        assert isinstance(_DEV_FIXTURE_MARKERS, tuple)
        assert "_for_testing_" in _DEV_FIXTURE_MARKERS


class TestValidatorEmitsFixtureFailureInProduction:

    def test_fixture_marker_blocks_startup_in_production(self) -> None:
        validator = EnvironmentValidator()
        validator.is_production = True

        spec = {"entropy_check": True}
        validator._validate_value_constraints(
            "JWT_SECRET_KEY",
            "test_jwt_secret_key_for_testing_minimum_32_characters",
            spec,
        )

        assert validator.critical_failures, (
            "Expected critical_failures to grow when a dev fixture is "
            "presented to a production validator."
        )
        messages = [cf["message"] for cf in validator.critical_failures]
        assert any(
            "DEV FIXTURE LEAKED INTO PRODUCTION" in m and "_for_testing_" in m
            for m in messages
        ), f"DEV FIXTURE failure not found in critical_failures: {messages}"

    def test_fixture_marker_is_warning_only_in_development(self) -> None:
        validator = EnvironmentValidator()
        validator.is_production = False

        spec = {"entropy_check": True}
        validator._validate_value_constraints(
            "JWT_SECRET_KEY",
            "test_jwt_secret_key_for_testing_minimum_32_characters",
            spec,
        )

        assert not validator.critical_failures, (
            "Dev environment must not record critical_failure entries for "
            "dev fixtures; otherwise run-dev-wsl.sh would refuse to start."
        )

    def test_real_random_secret_does_not_trip_detector(self) -> None:
        validator = EnvironmentValidator()
        validator.is_production = True

        real = "v8YfQ3Lk9p2N_R7-Sm5BcXdEhWtUiOaZjPgKvHnMrFlQyTxAwGbDeCnUaZjPgKvHnMr"
        spec = {"entropy_check": True}
        validator._validate_value_constraints(
            "JWT_SECRET_KEY",
            real,
            spec,
        )

        for cf in validator.critical_failures:
            assert "DEV FIXTURE LEAKED" not in cf["message"]
