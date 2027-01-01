#!/usr/bin/env python3

from fastapi import APIRouter, Depends

from ..auth.dependencies import require_roles
from ..browser.routes import browser_admin_router
from .routes import (
    ai_access_router,
    audit_router,
    backup_config_router,
    browser_devices_router,
    cameras_router,
    certificates_router,
    config_router,
    credentials_router,
    dashboard_metrics_router,
    device_static_ip_router,
    devices_router,
    dns_categories_router,
    dns_conditional_router,
    dns_filter_router,
    dns_protocol_router,
    escrow_router,
    est_admin_router,
    federation_router,
    firewall_terminal_router,
    gdpr_router,
    geoip_router,
    guardian_router,
    health_router,
    internet_access_router,
    maintenance_router,
    plugins_router,
    policies_router,
    policy_catalog_router,
    ports_router,
    pqc_status_router,
    printing_router,
    push_protection_router,
    recovery_router,
    roles_router,
    routing_router,
    rum_router,
    settings_router,
    smart_home_router,
    sni_mode_router,
    switch_router,
    system_control_router,
    system_status_router,
    timeline_router,
    tls_fingerprint_router,
    topology_router,
    traffic_destinations_router,
    updates_router,
    users_router,
    vm_simulator_router,
    voice_router,
    webauthn_router,
    wifi_router,
    wp_agents_router,
    zones_router,
)
from .routes.browser_remote import browser_remote_router
from .routes.remote_network import remote_network_router
from .routes.security_news import security_news_router
from .routes.wireguard import wireguard_router
from .ssh.routes import ssh_router

admin_api_router = APIRouter(
    prefix="/admin/api",
    tags=["Admin API"],
    dependencies=[Depends(require_roles(["admin"]))],
)

admin_api_router.include_router(devices_router)
admin_api_router.include_router(security_news_router)
admin_api_router.include_router(policies_router)
admin_api_router.include_router(webauthn_router)
admin_api_router.include_router(credentials_router)
admin_api_router.include_router(config_router)
admin_api_router.include_router(wifi_router)
admin_api_router.include_router(zones_router)
admin_api_router.include_router(audit_router)
admin_api_router.include_router(timeline_router)
admin_api_router.include_router(health_router)
admin_api_router.include_router(pqc_status_router)
admin_api_router.include_router(rum_router)
admin_api_router.include_router(recovery_router)
admin_api_router.include_router(users_router)
admin_api_router.include_router(roles_router)
admin_api_router.include_router(guardian_router)
admin_api_router.include_router(ai_access_router)
admin_api_router.include_router(internet_access_router)
admin_api_router.include_router(wireguard_router)
admin_api_router.include_router(remote_network_router)
admin_api_router.include_router(browser_admin_router)
admin_api_router.include_router(dns_filter_router)
admin_api_router.include_router(dns_categories_router)
admin_api_router.include_router(policy_catalog_router)
admin_api_router.include_router(firewall_terminal_router)
admin_api_router.include_router(vm_simulator_router)
admin_api_router.include_router(voice_router)
admin_api_router.include_router(certificates_router)
admin_api_router.include_router(est_admin_router)
admin_api_router.include_router(dns_protocol_router)
admin_api_router.include_router(federation_router)
admin_api_router.include_router(wp_agents_router)
admin_api_router.include_router(plugins_router)
admin_api_router.include_router(switch_router)
admin_api_router.include_router(topology_router)
admin_api_router.include_router(ports_router)
admin_api_router.include_router(ssh_router)
admin_api_router.include_router(tls_fingerprint_router)
admin_api_router.include_router(traffic_destinations_router)
admin_api_router.include_router(dns_conditional_router)
admin_api_router.include_router(gdpr_router)
admin_api_router.include_router(geoip_router)
admin_api_router.include_router(push_protection_router)
admin_api_router.include_router(updates_router)
admin_api_router.include_router(escrow_router)
admin_api_router.include_router(maintenance_router)
admin_api_router.include_router(smart_home_router)
admin_api_router.include_router(printing_router)
admin_api_router.include_router(cameras_router)
admin_api_router.include_router(browser_devices_router)
admin_api_router.include_router(device_static_ip_router)
admin_api_router.include_router(browser_remote_router)
admin_api_router.include_router(sni_mode_router)
admin_api_router.include_router(system_status_router)
admin_api_router.include_router(system_control_router)
admin_api_router.include_router(dashboard_metrics_router)
admin_api_router.include_router(backup_config_router)
admin_api_router.include_router(settings_router)
admin_api_router.include_router(routing_router)


async def initialize_admin_api() -> None:
    from .startup import initialize_admin_managers

    await initialize_admin_managers(__name__)
