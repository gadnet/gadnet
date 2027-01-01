#!/usr/bin/env python3

import sys
from pathlib import Path

project_root = Path(__file__).parent.parent.parent.parent
sys.path.insert(0, str(project_root))


def test_log_rotation_when_validator():
    from api.core.config import LoggingConfig

    print("Testing LOG_ROTATION_WHEN validator:")
    print("-" * 40)

    test_cases = [
        ("midnight", True, "midnight", "Default value"),
        ("MIDNIGHT", True, "midnight", "Case insensitive"),
        ("H", True, "H", "Hourly"),
        ("D", True, "D", "Daily"),
        ("W0", True, "W0", "Monday"),
        ("W6", True, "W6", "Sunday"),
        ("W7", False, None, "Invalid weekday"),
        ("daily", False, None, "Invalid value"),
        ("", True, "midnight", "Empty defaults to midnight"),
        ("12:00", False, None, "Invalid time format"),
    ]

    for value, should_pass, expected, description in test_cases:
        try:
            result = LoggingConfig.validate_rotation_when(value)
            if should_pass:
                if result == expected:
                    print(f"  OK: {description:20} '{value}' -> '{result}'")
                else:
                    print(
                        f"  FAIL: {description:20} '{value}' -> '{result}' (expected '{expected}')"
                    )
            else:
                print(
                    f"  FAIL: {description:20} '{value}' should have failed but returned '{result}'"
                )
        except ValueError as e:
            if not should_pass:
                print(f"  OK: {description:20} '{value}' correctly rejected")
            else:
                print(
                    f"  FAIL: {description:20} '{value}' should have passed but failed: {e}"
                )
        except Exception as e:
            print(f"  ERROR: {description:20} '{value}' raised unexpected error: {e}")


def test_log_max_size_validator():
    from api.core.config import LoggingConfig

    print("\nTesting LOG_MAX_SIZE validator:")
    print("-" * 40)

    test_cases = [
        ("10MB", True, "10MB", "Valid MB format"),
        ("5GB", True, "5GB", "Valid GB format"),
        ("100KB", True, "100KB", "Valid KB format"),
        ("1TB", True, "1TB", "Valid TB format"),
        ("10240", True, "10240", "Valid bytes format"),
        ("10M", False, None, "Missing B suffix"),
        ("10 MB", False, None, "Space in value"),
        ("ten", False, None, "Non-numeric value"),
        ("", True, "10MB", "Empty defaults to 10MB"),
    ]

    for value, should_pass, expected, description in test_cases:
        try:
            result = LoggingConfig.validate_log_size(value)
            if should_pass:
                if result == expected:
                    print(f"  OK: {description:20} '{value}' -> '{result}'")
                else:
                    print(
                        f"  FAIL: {description:20} '{value}' -> '{result}' (expected '{expected}')"
                    )
            else:
                print(
                    f"  FAIL: {description:20} '{value}' should have failed but returned '{result}'"
                )
        except ValueError as e:
            if not should_pass:
                print(f"  OK: {description:20} '{value}' correctly rejected")
            else:
                print(
                    f"  FAIL: {description:20} '{value}' should have passed but failed: {e}"
                )
        except Exception as e:
            print(f"  ERROR: {description:20} '{value}' raised unexpected error: {e}")


if __name__ == "__main__":
    print("LOG Configuration Validators Test")
    print("=" * 40)

    test_log_rotation_when_validator()
    test_log_max_size_validator()

    print("\n" + "=" * 40)
    print("Test completed!")
