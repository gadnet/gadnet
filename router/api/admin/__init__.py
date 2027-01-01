#!/usr/bin/env python3

from ..infrastructure.backup import backup_router

from ..network.ui import network_access_router, network_map_router
from .api import admin_api_router

from .dashboards import (
    anomaly_router,
    compliance_router,
    security_router,
    wifi_security_router,
)
from .pwa import admin_router, api_router, pwa_router
from .setup import DeviceSetupData, SetupManager, SetupQRCode, setup_manager

__all__ = [
    "SetupManager",
    "SetupQRCode",
    "DeviceSetupData",
    "setup_manager",
    "admin_router",
    "pwa_router",
    "api_router",
    "admin_api_router",
    "security_router",
    "anomaly_router",
    "compliance_router",
    "wifi_security_router",
    "network_map_router",
    "network_access_router",
    "backup_router",
]
