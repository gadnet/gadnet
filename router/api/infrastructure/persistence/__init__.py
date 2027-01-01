#!/usr/bin/env python3


def __getattr__(name):
    if name in ("EncryptedFileBackend", "encrypted_file_backend"):
        from .encrypted_file_backend import EncryptedFileBackend, encrypted_file_backend

        if name == "EncryptedFileBackend":
            return EncryptedFileBackend
        if name == "encrypted_file_backend":
            return encrypted_file_backend
    elif name == "persist_secret_to_env":
        from .secret_persistence import persist_secret_to_env

        return persist_secret_to_env
    elif name == "persist_multiple_secrets":
        from .secret_persistence import persist_multiple_secrets

        return persist_multiple_secrets
    elif name in ("DataRetentionManager", "retention_manager", "DataCategory"):
        from .retention_manager import (
            DataCategory,
            DataRetentionManager,
            retention_manager,
        )

        if name == "DataRetentionManager":
            return DataRetentionManager
        if name == "retention_manager":
            return retention_manager
        if name == "DataCategory":
            return DataCategory
    raise AttributeError(
        f"module 'api.infrastructure.persistence' has no attribute '{name}'"
    )


__all__ = [
    "EncryptedFileBackend",
    "encrypted_file_backend",
    "persist_secret_to_env",
    "persist_multiple_secrets",
    "DataRetentionManager",
    "retention_manager",
    "DataCategory",
]
