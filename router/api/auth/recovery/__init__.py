#!/usr/bin/env python3

from .manager import (
    AdminRecoveryManager,
    AdminSeedPhrase,
    admin_recovery_manager,
)

RecoveryManager = AdminRecoveryManager
recovery_manager = admin_recovery_manager

__all__ = [
    "AdminRecoveryManager",
    "AdminSeedPhrase",
    "admin_recovery_manager",
    "RecoveryManager",
    "recovery_manager",
]
