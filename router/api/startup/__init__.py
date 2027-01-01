#!/usr/bin/env python3

from .first_boot import FirstBootManager, is_first_boot, mark_first_boot_complete
from .lifespan import create_lifespan
from .middleware_config import configure_middleware
from .router_config import configure_exception_handlers, include_routers
from .startup_helpers import (
    check_and_start_setup_ap,
    ensure_encrypted_storage_directories,
    wait_for_critical_services,
)

__all__ = [
    "create_lifespan",
    "configure_middleware",
    "include_routers",
    "configure_exception_handlers",
    "wait_for_critical_services",
    "check_and_start_setup_ap",
    "ensure_encrypted_storage_directories",
    "is_first_boot",
    "mark_first_boot_complete",
    "FirstBootManager",
]
