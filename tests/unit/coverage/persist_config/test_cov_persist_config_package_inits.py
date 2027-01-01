from __future__ import annotations

import importlib

import pytest

cfg_pkg = importlib.import_module("api.infrastructure.configuration")
per_pkg = importlib.import_module("api.infrastructure.persistence")


@pytest.mark.parametrize(
    ("name", "module", "attr"),
    [
        ("EnvironmentValidator", "env_validator", "EnvironmentValidator"),
        ("env_validator", "env_validator", "env_validator"),
        ("EnvironmentInitializer", "env_initializer", "EnvironmentInitializer"),
        ("env_initializer", "env_initializer", "env_initializer"),
        (
            "EnhancedEnvValidator",
            "enhanced_env_validator",
            "EnhancedEnvironmentValidator",
        ),
        (
            "EnhancedEnvironmentValidator",
            "enhanced_env_validator",
            "EnhancedEnvironmentValidator",
        ),
        (
            "enhanced_env_validator",
            "enhanced_env_validator",
            "enhanced_env_validator",
        ),
    ],
)
def test_configuration_lazy_exports(name, module, attr):
    mod = importlib.import_module(f"api.infrastructure.configuration.{module}")
    assert cfg_pkg.__getattr__(name) is getattr(mod, attr)


def test_configuration_lazy_config_store_export():
    mod = importlib.import_module("api.infrastructure.configuration.config_store")
    assert cfg_pkg.__getattr__("ConfigStore") is mod.ConfigStore


def test_configuration_unknown_attribute():
    with pytest.raises(AttributeError, match="no attribute 'nope'"):
        cfg_pkg.__getattr__("nope")


@pytest.mark.parametrize(
    ("name", "module", "attr"),
    [
        ("EncryptedFileBackend", "encrypted_file_backend", "EncryptedFileBackend"),
        ("encrypted_file_backend", "encrypted_file_backend", "encrypted_file_backend"),
        ("persist_secret_to_env", "secret_persistence", "persist_secret_to_env"),
        ("persist_multiple_secrets", "secret_persistence", "persist_multiple_secrets"),
        ("DataRetentionManager", "retention_manager", "DataRetentionManager"),
        ("retention_manager", "retention_manager", "retention_manager"),
        ("DataCategory", "retention_manager", "DataCategory"),
    ],
)
def test_persistence_lazy_exports(name, module, attr):
    mod = importlib.import_module(f"api.infrastructure.persistence.{module}")
    assert per_pkg.__getattr__(name) is getattr(mod, attr)


def test_persistence_unknown_attribute():
    with pytest.raises(AttributeError, match="no attribute 'nope'"):
        per_pkg.__getattr__("nope")
