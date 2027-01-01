#!/usr/bin/env python3


def __getattr__(name):
    if name in ("EnvironmentValidator", "env_validator"):
        from .env_validator import EnvironmentValidator, env_validator

        if name == "EnvironmentValidator":
            return EnvironmentValidator
        if name == "env_validator":
            return env_validator
    elif name in ("EnvironmentInitializer", "env_initializer"):
        from .env_initializer import EnvironmentInitializer, env_initializer

        if name == "EnvironmentInitializer":
            return EnvironmentInitializer
        if name == "env_initializer":
            return env_initializer
    elif name in ("ConfigStore", "config_store"):
        from .config_store import ConfigStore, get_config_store

        if name == "ConfigStore":
            return ConfigStore
        if name == "config_store":
            return get_config_store()
    elif name in (
        "EnhancedEnvValidator",
        "EnhancedEnvironmentValidator",
        "enhanced_env_validator",
    ):
        from .enhanced_env_validator import (
            EnhancedEnvironmentValidator,
            enhanced_env_validator,
        )

        if name in ("EnhancedEnvValidator", "EnhancedEnvironmentValidator"):
            return EnhancedEnvironmentValidator
        if name == "enhanced_env_validator":
            return enhanced_env_validator
    raise AttributeError(
        f"module 'api.infrastructure.configuration' has no attribute '{name}'"
    )


__all__ = [
    "EnvironmentValidator",
    "env_validator",
    "EnvironmentInitializer",
    "env_initializer",
    "ConfigStore",
    "config_store",
    "EnhancedEnvValidator",
    "enhanced_env_validator",
]
