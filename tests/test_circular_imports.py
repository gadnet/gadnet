#!/usr/bin/env python3

import sys
from pathlib import Path

import pytest

project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))


def test_can_import_config_module():
    try:
        import api.core.config

        assert api.core.config is not None
        assert hasattr(api.core.config, "get_config")
    except ImportError as e:
        pytest.fail(f"Failed to import api.core.config: {e}")


def test_can_import_database_module():
    try:
        import api.core.database

        assert api.core.database is not None
    except ImportError as e:
        pytest.fail(f"Failed to import api.core.database: {e}")


def test_can_import_logger_factory():
    try:
        import api.infrastructure.logging.logger_factory

        assert api.infrastructure.logging.logger_factory is not None
        assert hasattr(api.infrastructure.logging.logger_factory, "get_logger")
    except ImportError as e:
        pytest.fail(f"Failed to import api.infrastructure.logging.logger_factory: {e}")


def test_can_import_middleware_modules():
    middleware_modules = [
        "api.infrastructure.middleware.security",
        "api.infrastructure.middleware.csrf",
        "api.infrastructure.middleware.error",
        "api.infrastructure.middleware.domain_routing",
        "api.infrastructure.middleware.security_headers",
        "api.auth.middleware",
    ]

    for module_name in middleware_modules:
        try:
            module = __import__(module_name, fromlist=[""])
            assert module is not None
        except ImportError as e:
            pytest.fail(f"Failed to import {module_name}: {e}")


def test_can_import_refactored_core_modules():
    refactored_modules = [
        "api.cache.advanced_cache",
        "api.certificates.acme_client",
        "api.infrastructure.error_handling.error_handler",
        "api.infrastructure.notifications.notification_system",
        "api.infrastructure.persistence.encrypted_file_backend",
        "api.security.alerting",
        "api.security.emergency_access",
        "api.security.monitor",
    ]

    for module_name in refactored_modules:
        try:
            module = __import__(module_name, fromlist=[""])
            assert module is not None
        except ImportError as e:
            pytest.fail(f"Failed to import {module_name}: {e}")


def test_can_import_refactored_auth_modules():
    auth_modules = [
        "api.auth.constants",
        "api.auth.dependencies",
        "api.auth.endpoints",
        "api.auth.models",
        "api.auth.schemas",
        "api.auth.user_authenticator",
        "api.auth.validators",
    ]

    for module_name in auth_modules:
        try:
            module = __import__(module_name, fromlist=[""])
            assert module is not None
        except ImportError as e:
            pytest.fail(f"Failed to import {module_name}: {e}")


def test_no_module_level_config_imports():
    import re
    from pathlib import Path

    api_dir = Path(__file__).parent.parent / "api"
    dangerous_pattern = re.compile(
        r"^from \.+(?:core\.)?config import config(?!\w)", re.MULTILINE
    )

    violations = []

    for py_file in api_dir.rglob("*.py"):
        if "__pycache__" in str(py_file) or "test_" in py_file.name:
            continue

        if "config.py" in py_file.name:
            continue

        try:
            with open(py_file, encoding="utf-8") as f:
                content = f.read()

            matches = dangerous_pattern.findall(content)
            if matches:
                violations.append(str(py_file.relative_to(api_dir.parent)))
        except Exception:
            pass

    if violations:
        pytest.fail(
            f"Found {len(violations)} files with dangerous module-level config imports:\\n"
            + "\\n".join(f"  - {v}" for v in violations)
        )


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
