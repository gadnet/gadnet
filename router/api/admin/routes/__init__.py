#!/usr/bin/env python3

from .ai_access import ai_access_router
from .audit import audit_router
from .backup_config import backup_config_router
from .browser import browser_devices_router
from .cameras import cameras_router
from .certificates import certificates_router
from .config import config_router
from .credentials import credentials_router
from .dashboard_metrics import dashboard_metrics_router
from .device_static_ip import device_static_ip_router
from .devices import devices_router
from .dns_categories import dns_categories_router
from .dns_conditional import dns_conditional_router
from .dns_filter import dns_filter_router
from .dns_protocol import dns_protocol_router
from .escrow import escrow_router
from .est import est_admin_router
from .federation import federation_router
from .firewall_terminal import firewall_terminal_router
from .gdpr import gdpr_router
from .geoip import geoip_router
from .guardian import guardian_router
from .health import health_router
from .internet_access import internet_access_router
from .maintenance import maintenance_router
from .plugins import plugins_router
from .policies import policies_router
from .policy_catalog import policy_catalog_router
from .ports import ports_router
from .pqc_status import pqc_status_router
from .printing import printing_router
from .push_protection import push_protection_router
from .recovery import recovery_public_router, recovery_router
from .roles import roles_router
from .routing import routing_router
from .rum import rum_router
from .settings import settings_router
from .smart_home import smart_home_router
from .sni_mode import sni_mode_router
from .switch import switch_router
from .system_control import system_control_router
from .system_status import system_status_router
from .timeline import timeline_router
from .tls_fingerprint import tls_fingerprint_router
from .topology import topology_router
from .traffic_destinations import traffic_destinations_router
from .updates import updates_router
from .users import users_router
from .vm_simulator import vm_simulator_router
from .voice import voice_router
from .webauthn import webauthn_router
from .wifi import wifi_router
from .wp_agents import wp_agents_router
from .zones import zones_router

__all__ = [
    "backup_config_router",
    "certificates_router",
    "config_router",
    "credentials_router",
    "dashboard_metrics_router",
    "devices_router",
    "dns_categories_router",
    "policy_catalog_router",
    "dns_conditional_router",
    "cameras_router",
    "dns_filter_router",
    "dns_protocol_router",
    "federation_router",
    "escrow_router",
    "est_admin_router",
    "firewall_terminal_router",
    "audit_router",
    "timeline_router",
    "gdpr_router",
    "geoip_router",
    "maintenance_router",
    "guardian_router",
    "ai_access_router",
    "internet_access_router",
    "health_router",
    "policies_router",
    "pqc_status_router",
    "plugins_router",
    "browser_devices_router",
    "device_static_ip_router",
    "printing_router",
    "push_protection_router",
    "updates_router",
    "recovery_public_router",
    "recovery_router",
    "roles_router",
    "routing_router",
    "rum_router",
    "settings_router",
    "smart_home_router",
    "sni_mode_router",
    "switch_router",
    "system_control_router",
    "system_status_router",
    "tls_fingerprint_router",
    "topology_router",
    "ports_router",
    "traffic_destinations_router",
    "users_router",
    "vm_simulator_router",
    "voice_router",
    "webauthn_router",
    "wifi_router",
    "wp_agents_router",
    "zones_router",
]
