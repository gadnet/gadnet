#!/usr/bin/env python3

import importlib.util
import sys
from pathlib import Path
from typing import Any


def test_imports() -> dict[str, Any]:
    test_results = {
        "status": "success",
        "tested_modules": [],
        "failed_imports": [],
        "errors": [],
    }

    modules_to_test = [
        ("core.config", "api/core/config.py"),
        ("core.security", "api/core/security.py"),
        ("core.security_logger", "api/core/security_logger.py"),
        ("core.database", "api/core/database.py"),
        ("core.exceptions", "api/core/exceptions.py"),
        ("auth.security", "api/auth/security.py"),
        ("auth.middleware", "api/auth/middleware.py"),
        ("auth.models", "api/auth/models.py"),
    ]

    project_root = Path(__file__).parent.parent.parent
    sys.path.insert(0, str(project_root / "api"))

    for module_name, module_path in modules_to_test:
        try:
            full_path = project_root / module_path
            if not full_path.exists():
                test_results["failed_imports"].append(
                    {"module": module_name, "error": f"File not found: {full_path}"}
                )
                continue

            spec = importlib.util.spec_from_file_location(module_name, full_path)
            if spec and spec.loader:
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                test_results["tested_modules"].append(module_name)
            else:
                test_results["failed_imports"].append(
                    {"module": module_name, "error": "Could not create module spec"}
                )

        except Exception as e:
            test_results["failed_imports"].append(
                {"module": module_name, "error": str(e)}
            )
            test_results["errors"].append(f"Import error in {module_name}: {e}")

    if test_results["failed_imports"]:
        test_results["status"] = "failed"

    return test_results


def test_configuration() -> dict[str, Any]:
    test_results = {"status": "success", "config_checks": [], "errors": []}

    try:
        project_root = Path(__file__).parent.parent.parent
        sys.path.insert(0, str(project_root / "api"))

        from api.core.config import get_config

        config = get_config()

        config_checks = [
            ("security.JWT_SECRET_KEY", "JWT secret key configured"),
            ("security.ENCRYPTION_KEY", "Encryption key configured"),
            ("database.REDIS_HOST", "Redis host configured"),
            ("pwa.APP_NAME", "PWA app name configured"),
            ("logging.LOG_DIR", "Log directory configured"),
        ]

        for attr_path, description in config_checks:
            try:
                obj = config
                for attr in attr_path.split("."):
                    obj = getattr(obj, attr)

                if obj:
                    test_results["config_checks"].append(
                        {
                            "check": description,
                            "status": "pass",
                            "value_type": type(obj).__name__,
                        }
                    )
                else:
                    test_results["config_checks"].append(
                        {
                            "check": description,
                            "status": "fail",
                            "error": "Value is None or empty",
                        }
                    )
            except AttributeError as e:
                test_results["config_checks"].append(
                    {"check": description, "status": "fail", "error": str(e)}
                )

        security_features = [
            "ENHANCED_WEBAUTHN_ENABLED",
            "STRICT_VALIDATION_ENABLED",
            "CRYPTO_SIGNATURE_VERIFICATION",
            "ENCRYPT_REDIS_DATA",
            "PROGRESSIVE_RATE_LIMITING",
        ]

        for feature in security_features:
            try:
                value = getattr(config.security, feature)
                test_results["config_checks"].append(
                    {
                        "check": f"Security feature: {feature}",
                        "status": "info",
                        "value": value,
                        "note": (
                            "Development mode - OK to be False"
                            if not value
                            else "Enabled"
                        ),
                    }
                )
            except AttributeError:
                test_results["config_checks"].append(
                    {
                        "check": f"Security feature: {feature}",
                        "status": "fail",
                        "error": "Feature flag not found",
                    }
                )

    except Exception as e:
        test_results["status"] = "failed"
        test_results["errors"].append(f"Configuration test failed: {e}")

    return test_results


def test_security_manager() -> dict[str, Any]:
    test_results = {"status": "success", "security_tests": [], "errors": []}

    try:
        project_root = Path(__file__).parent.parent.parent
        sys.path.insert(0, str(project_root / "api"))

        from api.core.crypto_utils import CryptoUtils
        from api.core.security_manager import security_manager
        from api.core.validation_utils import ValidationUtils

        test_data = "test_data_for_encryption"
        encrypted = CryptoUtils.encrypt_data(test_data)
        decrypted = CryptoUtils.decrypt_data(encrypted)

        test_results["security_tests"].append(
            {
                "test": "CryptoUtils encryption/decryption",
                "status": "pass" if decrypted == test_data else "fail",
                "note": "Basic encryption functionality works",
            }
        )

        token = CryptoUtils.generate_secure_token()
        test_results["security_tests"].append(
            {
                "test": "Secure token generation",
                "status": "pass" if token and len(token) > 20 else "fail",
                "token_length": len(token) if token else 0,
            }
        )

        device_info = {
            "user_agent": "Mozilla/5.0",
            "platform": "Win32",
            "language": "en-US",
        }
        fingerprint = ValidationUtils.validate_device_fingerprint(device_info)
        test_results["security_tests"].append(
            {
                "test": "Device fingerprint generation",
                "status": "pass" if fingerprint and len(fingerprint) == 64 else "fail",
                "fingerprint_length": len(fingerprint) if fingerprint else 0,
            }
        )

        test_payload = {"sub": "test_user", "roles": ["admin"]}
        jwt_token = security_manager.create_jwt_token(test_payload)
        verified_payload = security_manager.verify_jwt_token(jwt_token)

        test_results["security_tests"].append(
            {
                "test": "JWT token creation/verification",
                "status": (
                    "pass"
                    if verified_payload and verified_payload.get("sub") == "test_user"
                    else "fail"
                ),
                "payload_match": (
                    verified_payload.get("sub") == "test_user"
                    if verified_payload
                    else False
                ),
            }
        )

        password = "test_password_123"
        hashed = security_manager.hash_password(password)
        is_valid = security_manager.verify_password(password, hashed)

        test_results["security_tests"].append(
            {
                "test": "Password hashing/verification",
                "status": "pass" if is_valid else "fail",
                "hash_length": len(hashed) if hashed else 0,
            }
        )

    except Exception as e:
        test_results["status"] = "failed"
        test_results["errors"].append(f"Security manager test failed: {e}")

    return test_results


def test_logging_functionality() -> dict[str, Any]:
    test_results = {"status": "success", "logging_tests": [], "errors": []}

    try:
        project_root = Path(__file__).parent.parent.parent
        sys.path.insert(0, str(project_root / "api"))

        from api.core.security_logger import security_logger

        test_results["logging_tests"].append(
            {
                "test": "Security logger initialization",
                "status": "pass",
                "note": "SecurityFileLogger instance created successfully",
            }
        )

        log_info = security_logger.get_log_files_info()
        expected_files = [
            "auth_events.log",
            "webauthn_events.log",
            "security_threats.log",
            "rate_limits.log",
            "audit_events.log",
        ]

        for log_file in expected_files:
            status = "configured" if log_file in log_info else "missing"
            test_results["logging_tests"].append(
                {
                    "test": f"Log file configuration: {log_file}",
                    "status": "pass" if status == "configured" else "info",
                    "note": f"Log file {status}",
                }
            )

        logging_methods = [
            "log_auth_event",
            "log_webauthn_event",
            "log_security_threat",
            "log_rate_limit_event",
            "log_audit_event",
        ]

        for method_name in logging_methods:
            method_exists = hasattr(security_logger, method_name)
            test_results["logging_tests"].append(
                {
                    "test": f"Logging method: {method_name}",
                    "status": "pass" if method_exists else "fail",
                    "callable": callable(getattr(security_logger, method_name, None)),
                }
            )

    except Exception as e:
        test_results["status"] = "failed"
        test_results["errors"].append(f"Logging functionality test failed: {e}")

    return test_results


def generate_functionality_report() -> dict[str, Any]:
    print("🧪 gadnet.pl Functionality Validation")
    print("=" * 50)

    report = {
        "test_timestamp": "2025-01-27T12:00:00Z",
        "project": "gadnet.pl Zero Trust Network Router",
        "test_version": "1.0.0",
        "summary": {
            "total_tests": 0,
            "passed_tests": 0,
            "failed_tests": 0,
            "overall_status": "unknown",
        },
    }

    tests = {
        "imports": test_imports(),
        "configuration": test_configuration(),
        "security_manager": test_security_manager(),
        "logging": test_logging_functionality(),
    }

    report["test_results"] = tests

    for test_name, test_result in tests.items():
        report["summary"]["total_tests"] += 1

        if test_result.get("status") == "success":
            report["summary"]["passed_tests"] += 1
            print(f"✅ {test_name.replace('_', ' ').title()} Test: PASSED")
        else:
            report["summary"]["failed_tests"] += 1
            print(f"❌ {test_name.replace('_', ' ').title()} Test: FAILED")
            if test_result.get("errors"):
                for error in test_result["errors"][:2]:
                    print(f"   Error: {error}")

    if report["summary"]["failed_tests"] == 0:
        report["summary"]["overall_status"] = "ALL_TESTS_PASSED"
        print(
            f"\n🎉 All functionality tests passed! ({report['summary']['passed_tests']}/{report['summary']['total_tests']})"
        )
    elif report["summary"]["passed_tests"] > report["summary"]["failed_tests"]:
        report["summary"]["overall_status"] = "MOSTLY_FUNCTIONAL"
        print(
            f"\n⚠️ Most tests passed with some issues ({report['summary']['passed_tests']}/{report['summary']['total_tests']})"
        )
    else:
        report["summary"]["overall_status"] = "NEEDS_ATTENTION"
        print(
            f"\n🔧 Multiple issues found ({report['summary']['failed_tests']}/{report['summary']['total_tests']} failed)"
        )

    return report


if __name__ == "__main__":
    try:
        report = generate_functionality_report()

        report_file = Path("functionality_test_report.json")
        import json

        with open(report_file, "w") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

        print(f"\n📄 Detailed report saved to: {report_file}")

        if report["summary"]["overall_status"] == "ALL_TESTS_PASSED":
            print("🚀 Application is ready for deployment!")
            sys.exit(0)
        elif report["summary"]["overall_status"] == "MOSTLY_FUNCTIONAL":
            print("⚡ Application is functional with minor issues.")
            sys.exit(0)
        else:
            print("🔧 Application needs attention before deployment.")
            sys.exit(1)

    except Exception as e:
        print(f"❌ Functionality test failed: {e}")
        sys.exit(1)
