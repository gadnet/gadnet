from __future__ import annotations

import json
from functools import lru_cache
from typing import Literal, get_args

from pydantic import BaseModel, ConfigDict, Field, model_validator
from typing_extensions import TypedDict


class HelpExample(TypedDict):
    pl: str
    en: str
    keywords: tuple[str, ...]


LAST_DEVICE = "@last_device"
REQUEST_ACCOUNT = "@request_account"
SOFTWARE_PACKAGE_NAME = r"@?[A-Za-z0-9][A-Za-z0-9._+/@-]{0,99}"
TrafficClass = Literal["internet", "local", "router", "all"]
DeviceView = Literal[
    "dhcp_lease",
    "dhcp_gateway",
    "static_ip",
    "static_ip_options",
    "dhcp_dns",
    "ipv6_addresses",
    "zone_change",
    "link",
    "wifi_link",
    "wifi_security",
    "camera",
    "camera_credentials",
    "printer",
    "print_proxy",
    "print_quota",
    "isolation",
    "block_record",
    "ips_isolation",
    "internet",
    "internet_diagnostics",
    "internet_runtime",
    "internet_pause",
    "vpn_protection",
    "firewall",
    "internet_destination",
    "internet_refusals",
    "dns",
    "dns_override",
    "device_tags",
    "saved_diagnostics",
    "device_connection_rules",
    "dns_path",
    "dns_observation",
    "dns_conditional_observation",
    "dns_preview",
    "browser_simulation",
    "browser_diagnostics",
    "browser_only",
    "browser_posture",
    "safe_search",
    "route_preview",
    "history",
    "ai",
    "certificate",
    "session",
    "traffic",
    "destination_history",
]
DIAGNOSTIC_SERVICES = {
    "redis": "redis",
    "unbound": "unbound",
    "unbound-resolver": "unbound-resolver",
    "dnsmasq": "dnsmasq",
    "gadnet": "gadnet",
    "gadnet-worker": "gadnet-worker",
    "gadnet-enforcer": "gadnet-enforcer",
    "chronyd": "chronyd",
    "chrony": "chronyd",
    "swclock": "swclock",
    "unbound resolver": "unbound-resolver",
    "gadnet worker": "gadnet-worker",
    "gadnet enforcer": "gadnet-enforcer",
    "hostapd": "hostapd",
    "wifi": "hostapd",
    "wi fi": "hostapd",
    "ippeveprinter": "ippeveprinter",
    "drukowania": "ippeveprinter",
    "print proxy": "ippeveprinter",
    "avahi": "avahi-daemon",
    "avahi-daemon": "avahi-daemon",
    "avahi daemon": "avahi-daemon",
    "sshd": "sshd",
    "gadnet-browser-gateway": "gadnet-browser-gateway",
    "gadnet browser gateway": "gadnet-browser-gateway",
    "gadnet-conntrack": "gadnet-conntrack",
    "gadnet conntrack": "gadnet-conntrack",
    "gadnet-ipv6-ce": "gadnet-ipv6-ce",
    "gadnet ipv6 ce": "gadnet-ipv6-ce",
    "gadnet-watchdog": "gadnet-watchdog",
    "gadnet watchdog": "gadnet-watchdog",
    "gadnet-dnsmasq-guard": "gadnet-dnsmasq-guard",
    "gadnet dnsmasq guard": "gadnet-dnsmasq-guard",
    "dnsmasq-gadnet-setup": "dnsmasq-gadnet-setup",
    "dnsmasq gadnet setup": "dnsmasq-gadnet-setup",
    "frr": "frr",
    "crond": "crond",
    "cron": "crond",
    "cron scheduler": "crond",
    "harmonogram cron": "crond",
    "boot-window-cleanup": "boot-window-cleanup",
    "bridge-interfaces": "bridge-interfaces",
    "first-boot": "first-boot",
    "first-boot-stage2": "first-boot-stage2",
    "gadnet-boot-progress": "gadnet-boot-progress",
    "gadnet-initd-sync": "gadnet-initd-sync",
    "gadnet-net-recovery": "gadnet-net-recovery",
    "gadnet-shutdown-commit": "gadnet-shutdown-commit",
    "gadnet-update-recover": "gadnet-update-recover",
    "iptables-base": "iptables-base",
    "iptables-zones": "iptables-zones",
    "load-bridge-modules": "load-bridge-modules",
    "mount-boot-media": "mount-boot-media",
    "overlay-check": "overlay-check",
}


class RouteLookupSelectors(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    mark: int | None = Field(None, strict=True, ge=0, le=0xFFFFFFFF)
    protocol: Literal["tcp", "udp"] | None = None
    source_port: int | None = Field(None, strict=True, ge=1, le=65535)
    destination_port: int | None = Field(None, strict=True, ge=1, le=65535)

    @model_validator(mode="after")
    def validate_ports(self) -> RouteLookupSelectors:
        if self.protocol is None and (
            self.source_port is not None or self.destination_port is not None
        ):
            raise ValueError("Route ports require TCP or UDP")
        if self.mark is None and self.protocol is None:
            raise ValueError("Specify a mark or protocol")
        return self


class RoutineCommand(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_max_length=128)
    operation: Literal[
        "get_status",
        "get_doh_status",
        "get_doq_status",
        "get_voice_feedback_status",
        "list_piper_voices",
        "get_voice_synthesis_health",
        "get_speech_recognition_status",
        "get_internet_diagnostics",
        "get_wan_address",
        "get_router_lan_ipv4",
        "get_router_lan_ipv6",
        "get_wan_ipv4_subnet",
        "get_wan_dhcp_lease",
        "get_wan_interface_mtu",
        "get_wan_packet_status",
        "get_wan_live_traffic",
        "get_wan_uplink_addresses",
        "get_wan_ipv4_gateway",
        "get_wan_ipv6_gateway",
        "get_wan_change_status",
        "get_wan_connection_status",
        "get_policy_routing_status",
        "get_policy_rule",
        "get_vpn_kill_switch",
        "get_destination_route",
        "get_wan_sqm_status",
        "get_frr_status",
        "get_frr_blackhole",
        "get_frr_peers",
        "get_bgp_peer_status",
        "get_ospf_peer_status",
        "get_bfd_peer_status",
        "get_wan_ipv6_address",
        "get_ipv6_delegation_status",
        "get_zone_ipv6_warnings",
        "get_zone_labels",
        "get_zone_statistics",
        "get_online_device_count",
        "get_online_device_list",
        "get_zone_online_devices",
        "get_zone_configuration",
        "get_public_ipv4",
        "get_egress_ipv4",
        "get_egress_ipv6",
        "get_backup_status",
        "get_local_backup_storage",
        "get_backup_destinations",
        "get_backup_warning_status",
        "get_offsite_backup_status",
        "get_verified_recovery_point",
        "get_recovery_objectives",
        "get_certificate_expiry",
        "get_issued_certificate_inventory",
        "get_issued_certificate_detail",
        "get_local_certificate_inventory",
        "get_device_service_certificate_inventory",
        "get_ca_backup_inventory",
        "get_ca_certificate_expiry",
        "get_pq_certificate_expiry",
        "get_admin_certificate_chain",
        "get_distributed_ca_status",
        "get_admin_tls_status",
        "get_household_tls_status",
        "get_pq_tls_status",
        "get_client_tls_status",
        "get_client_tls_version",
        "get_admin_mtls_status",
        "get_current_admin_auth",
        "get_current_admin_identity",
        "get_my_voice_history_summary",
        "get_wifi_status",
        "get_requester_wifi_link",
        "get_wifi_setup_prompt_status",
        "get_config_value",
        "get_wifi_clients",
        "get_wifi_security",
        "get_wifi_pmf",
        "get_wifi_radio",
        "get_wifi_regulatory",
        "get_wifi_channel_countries",
        "get_wifi_country_channels",
        "get_wifi_security_modes",
        "get_wifi_transmit_power",
        "get_wifi_client_limits",
        "get_wifi_ssid_visibility",
        "get_wifi_health",
        "get_guest_wifi_policy",
        "get_wifi_client_isolation",
        "get_ports_status",
        "get_wired_port_status",
        "get_wired_port_diagnostics",
        "get_managed_switch_status",
        "get_managed_switch_port",
        "get_pending_devices",
        "get_device_tag_catalog",
        "get_device_merge_proposals",
        "get_device_stream_status",
        "get_isolation_status",
        "get_port_vlan",
        "get_failover_status",
        "get_wan_failover_event",
        "get_dns_protection",
        "get_dns_runtime",
        "get_dns_query_counts",
        "get_dns_filter_apply",
        "get_dns_upstream_resolvers",
        "get_dns_resolver_presets",
        "get_dnssec_exceptions",
        "get_dns_protocol_audit",
        "get_dns_refresh_jobs",
        "get_dns_ech_observations",
        "get_dns_c2_suspects",
        "get_dns_category_statistics",
        "get_dns_categories",
        "get_dns_category_sources",
        "get_dns_category_detail",
        "get_dns_category_source_detail",
        "get_dns_subscribed_sources",
        "get_dns_subscribed_source_detail",
        "get_dns_named_lists",
        "get_browser_filter_catalog",
        "get_dns_custom_domains",
        "get_dns_device_overrides",
        "get_dns_named_list_detail",
        "get_dns_list_assignments",
        "get_scoped_dns_list_assignments",
        "get_dns_policy_statistics",
        "get_dns_policy_detail",
        "get_dns_policy_assignments",
        "get_dns_policy_scope_assignments",
        "get_dns_policy_path",
        "get_dns_watchdog_status",
        "get_dns_watchdog_incident",
        "get_dot_upstream_health",
        "get_dnssec_runtime",
        "get_dnssec_rejection",
        "get_dnssec_path",
        "get_client_dns_decision",
        "get_client_dns_conditional_decision",
        "get_client_dns_preview",
        "get_client_safe_search",
        "get_dns_conditional_status",
        "get_dns_conditional_presets",
        "get_dns_conditional_activations",
        "get_dhcp_runtime",
        "get_dhcp_pool_status",
        "get_admin_static_pool",
        "get_dhcp_lease_limit",
        "get_dhcp_lease_duration",
        "get_dhcp_gateway_options",
        "get_router_health",
        "get_health_check_settings",
        "get_startup_status",
        "get_power_action_status",
        "get_admin_readiness",
        "get_hardware_status",
        "get_router_memory_status",
        "get_router_load_status",
        "get_metric_history",
        "get_gadnet_process_memory",
        "get_router_storage_status",
        "get_boot_media_watchdog_status",
        "get_watchdog_status",
        "get_clock_sync_status",
        "get_boot_clock_reference",
        "get_clock_sources",
        "get_clock_nts_status",
        "get_service_guard_status",
        "get_service_diagnostics",
        "get_firewall_health",
        "get_zone_enforcement_check",
        "get_firewall_backend",
        "get_geoblock_status",
        "get_p2p_block_status",
        "get_threat_ip_status",
        "get_threat_ip_sources",
        "get_threat_ip_history",
        "get_port_forwarding_status",
        "get_bridge_health",
        "get_loop_guard_status",
        "get_loop_guard_history",
        "get_redis_health",
        "get_redis_memory_status",
        "get_configuration_save_status",
        "get_log_sync_status",
        "get_maintenance_schedule",
        "get_maintenance_launch",
        "get_logrotate_status",
        "get_configuration_persistence",
        "get_boot_archive_staging",
        "get_lbu_drift_status",
        "get_router_configuration",
        "get_anomaly_status",
        "get_ips_config",
        "get_ips_blocked_inventory",
        "get_ips_drop_history",
        "get_anomaly_trend",
        "get_anomaly_alerts",
        "get_security_anomaly_alerts",
        "get_latest_anomaly_alert",
        "get_anomaly_model_status",
        "get_sni_status",
        "get_sni_observations",
        "get_tls_fingerprint_status",
        "get_tls_fingerprint_statistics",
        "get_tls_fingerprint_firewall",
        "get_tls_fingerprint_entries",
        "get_tls_fingerprint_entry",
        "get_tls_fingerprint_feeds",
        "get_tls_fingerprint_observed",
        "get_ddns_status",
        "get_wireguard_status",
        "get_wireguard_maintenance_status",
        "get_vpn_client_access",
        "get_vpn_handshake_status",
        "get_browser_relay_status",
        "get_browser_only_status",
        "get_browser_posture_requirements",
        "get_call_protection_settings",
        "get_smart_home_status",
        "get_smart_home_zone_assignments",
        "get_smart_home_devices",
        "get_mdns_operator_settings",
        "get_mdns_firewall_status",
        "get_cameras_status",
        "get_camera_grid_status",
        "get_printing_status",
        "get_printing_devices",
        "get_printing_config",
        "get_printing_jobs",
        "get_internet_access_status",
        "get_ai_access_status",
        "get_ai_usage",
        "get_scoped_ai_access",
        "get_scoped_internet_pause",
        "get_account_status",
        "get_account_history",
        "get_account_enrolment",
        "get_account_browser_defaults",
        "get_account_browser_devtools",
        "get_account_browser_pairing",
        "get_account_browser_posture",
        "get_account_call_protection",
        "get_account_browser_blocks",
        "get_account_guardian_status",
        "get_account_guardian_domain",
        "get_account_roles",
        "get_account_sessions",
        "get_account_session_policy",
        "get_zone_internet_access",
        "get_zone_tls_fingerprint_policy",
        "get_zone_access",
        "get_zone_matrix",
        "get_zone_history",
        "get_roles_status",
        "get_sessions_status",
        "get_session_check_status",
        "get_update_status",
        "get_update_outcome",
        "get_update_rollback_status",
        "get_update_reboot_status",
        "get_update_availability",
        "get_live_update_offer",
        "get_update_server_registration",
        "get_update_keys",
        "get_offline_update_package",
        "get_update_comparison",
        "get_vulnerability_status",
        "get_security_news_sources",
        "get_security_news",
        "get_installed_software",
        "get_update_download_space",
        "get_update_bundle_status",
        "get_update_schedule",
        "get_package_update_status",
        "get_system_update_status",
        "get_notification_status",
        "get_push_protection_rules",
        "get_notification_recipients",
        "get_native_notification_devices",
        "get_web_push_subscriptions",
        "get_push_coverage",
        "get_notification_delivery",
        "get_push_test_delivery",
        "get_notification_channels",
        "get_ssh_access_status",
        "get_ssh_sessions",
        "get_ssh_sign_in_audit",
        "get_admin_alert_settings",
        "get_audit_summary",
        "get_audit_viewer_settings",
        "get_audit_event_types",
        "get_audit_integrity",
        "get_settings_change",
        "get_sign_in_audit",
        "get_certificate_pin_audit",
        "get_traffic_summary",
        "get_router_traffic",
        "get_api_network_status",
        "get_api_listener_status",
        "get_admin_wan_listener_status",
        "get_admin_wan_input_status",
        "get_admin_wan_access_status",
        "get_api_address_policy",
        "get_retention_status",
        "get_retention_evidence",
        "get_retention_cleanup",
        "get_pqc_status",
        "get_recovery_status",
        "get_recovery_generation_status",
        "get_household_status",
        "get_topology_status",
        "get_network_map_overview",
        "get_saved_connection_rules",
        "get_connection_rule_audit",
        "get_my_passkeys",
        "get_my_last_passkey_use",
        "list_devices",
        "list_users",
        "list_household_members",
        "list_zones",
        "list_zone_devices",
        "list_policies",
        "list_internet_rules",
        "get_device",
        "get_device_access",
        "get_device_pair_traffic",
        "get_threat_connection_history",
        "get_mdns_device_path",
        "get_camera_recorder_path",
        "get_direct_print_path",
        "create_user",
        "disable_user",
        "enable_user",
        "assign_owner",
        "clear_owner",
        "move_device",
        "rename_device",
        "block_device",
        "authorize_device",
        "assign_policy",
        "remove_policy",
        "pause_internet",
        "resume_internet",
        "restore_internet",
        "apply_internet_profile",
        "restore_policy",
        "create_one_way_connection",
    ]
    scope: Literal["device", "user", "zone", "role"] | None = None
    target: str | None = None
    user: str | None = None
    zone: str | None = None
    policy: str | None = None
    name: str | None = None
    source_ip: str | None = None
    route_selectors: RouteLookupSelectors | None = None
    source_port: int | None = Field(None, ge=1, le=65535)
    minutes: int | None = Field(None, ge=1, le=1440, strict=True)
    child_profile: bool = False
    peer: str | None = None
    port: int | None = Field(None, ge=1, le=65535)
    destination_protocol: Literal["tcp", "udp"] | None = None
    vlan_id: int | None = Field(None, ge=1, le=4094)
    traffic_hours: int | None = Field(None, ge=1, le=168)
    traffic_class: TrafficClass | None = None
    protocol: Literal["tcp", "udp", "icmp"] = "tcp"
    all_traffic: bool = False
    presence_only: bool = False
    device_view: DeviceView | None = None

    @property
    def needs_connection_service(self) -> bool:
        return (
            self.operation == "create_one_way_connection"
            and self.port is None
            and self.protocol != "icmp"
            and not self.all_traffic
        )


OPERATIONS = get_args(RoutineCommand.model_fields["operation"].annotation)
READ_OPERATIONS = frozenset(op for op in OPERATIONS if op.startswith(("get_", "list_")))
OWN_PASSKEY_OPERATIONS = frozenset({"get_my_passkeys", "get_my_last_passkey_use"})
NAMED_ACCOUNT_OPERATIONS = frozenset(
    {
        "get_account_status",
        "get_account_history",
        "get_account_enrolment",
        "get_account_browser_defaults",
        "get_account_browser_devtools",
        "get_account_browser_pairing",
        "get_account_browser_posture",
        "get_account_call_protection",
        "get_account_browser_blocks",
        "get_account_guardian_status",
        "get_account_guardian_domain",
        "get_account_roles",
        "get_account_sessions",
        "get_account_session_policy",
    }
)
TRAFFIC_SUMMARY_OPERATIONS = frozenset({"get_traffic_summary", "get_router_traffic"})
STATUS_OPERATIONS = (
    "get_status",
    "get_doh_status",
    "get_doq_status",
    "get_voice_feedback_status",
    "list_piper_voices",
    "get_voice_synthesis_health",
    "get_speech_recognition_status",
    "get_internet_diagnostics",
    "get_wan_address",
    "get_router_lan_ipv4",
    "get_router_lan_ipv6",
    "get_wan_ipv4_subnet",
    "get_wan_dhcp_lease",
    "get_wan_interface_mtu",
    "get_wan_packet_status",
    "get_wan_live_traffic",
    "get_wan_uplink_addresses",
    "get_wan_ipv4_gateway",
    "get_wan_ipv6_gateway",
    "get_wan_change_status",
    "get_wan_connection_status",
    "get_policy_routing_status",
    "get_policy_rule",
    "get_vpn_kill_switch",
    "get_destination_route",
    "get_wan_sqm_status",
    "get_frr_status",
    "get_frr_blackhole",
    "get_frr_peers",
    "get_bgp_peer_status",
    "get_ospf_peer_status",
    "get_bfd_peer_status",
    "get_wan_ipv6_address",
    "get_ipv6_delegation_status",
    "get_zone_ipv6_warnings",
    "get_zone_labels",
    "get_zone_statistics",
    "get_online_device_count",
    "get_online_device_list",
    "get_zone_online_devices",
    "get_zone_configuration",
    "get_public_ipv4",
    "get_egress_ipv4",
    "get_egress_ipv6",
    "get_backup_status",
    "get_local_backup_storage",
    "get_backup_destinations",
    "get_backup_warning_status",
    "get_offsite_backup_status",
    "get_verified_recovery_point",
    "get_recovery_objectives",
    "get_certificate_expiry",
    "get_issued_certificate_inventory",
    "get_issued_certificate_detail",
    "get_local_certificate_inventory",
    "get_device_service_certificate_inventory",
    "get_ca_backup_inventory",
    "get_ca_certificate_expiry",
    "get_pq_certificate_expiry",
    "get_admin_certificate_chain",
    "get_distributed_ca_status",
    "get_admin_tls_status",
    "get_household_tls_status",
    "get_pq_tls_status",
    "get_client_tls_status",
    "get_client_tls_version",
    "get_admin_mtls_status",
    "get_current_admin_auth",
    "get_wifi_status",
    "get_requester_wifi_link",
    "get_wifi_setup_prompt_status",
    "get_config_value",
    "get_wifi_clients",
    "get_wifi_security",
    "get_wifi_pmf",
    "get_wifi_radio",
    "get_wifi_regulatory",
    "get_wifi_channel_countries",
    "get_wifi_country_channels",
    "get_wifi_security_modes",
    "get_wifi_transmit_power",
    "get_wifi_client_limits",
    "get_wifi_ssid_visibility",
    "get_wifi_health",
    "get_guest_wifi_policy",
    "get_wifi_client_isolation",
    "get_ports_status",
    "get_wired_port_status",
    "get_wired_port_diagnostics",
    "get_managed_switch_status",
    "get_pending_devices",
    "get_device_tag_catalog",
    "get_device_merge_proposals",
    "get_device_stream_status",
    "get_isolation_status",
    "get_failover_status",
    "get_wan_failover_event",
    "get_dns_protection",
    "get_dns_runtime",
    "get_dns_query_counts",
    "get_dns_filter_apply",
    "get_dns_upstream_resolvers",
    "get_dns_resolver_presets",
    "get_dnssec_exceptions",
    "get_dns_protocol_audit",
    "get_dns_refresh_jobs",
    "get_dns_ech_observations",
    "get_dns_c2_suspects",
    "get_dns_category_statistics",
    "get_dns_categories",
    "get_dns_category_sources",
    "get_dns_category_detail",
    "get_dns_category_source_detail",
    "get_dns_subscribed_sources",
    "get_dns_subscribed_source_detail",
    "get_dns_named_lists",
    "get_browser_filter_catalog",
    "get_dns_custom_domains",
    "get_dns_device_overrides",
    "get_dns_named_list_detail",
    "get_dns_list_assignments",
    "get_dns_policy_statistics",
    "get_dns_policy_detail",
    "get_dns_policy_assignments",
    "get_dns_policy_scope_assignments",
    "get_dns_policy_path",
    "get_dns_watchdog_status",
    "get_dns_watchdog_incident",
    "get_dot_upstream_health",
    "get_dnssec_runtime",
    "get_dnssec_rejection",
    "get_dnssec_path",
    "get_client_dns_decision",
    "get_client_dns_conditional_decision",
    "get_client_dns_preview",
    "get_client_safe_search",
    "get_dns_conditional_status",
    "get_dns_conditional_presets",
    "get_dns_conditional_activations",
    "get_dhcp_runtime",
    "get_dhcp_pool_status",
    "get_admin_static_pool",
    "get_dhcp_lease_limit",
    "get_dhcp_lease_duration",
    "get_dhcp_gateway_options",
    "get_router_health",
    "get_health_check_settings",
    "get_startup_status",
    "get_zone_matrix",
    "get_power_action_status",
    "get_admin_readiness",
    "get_hardware_status",
    "get_router_memory_status",
    "get_router_load_status",
    "get_metric_history",
    "get_gadnet_process_memory",
    "get_router_storage_status",
    "get_boot_media_watchdog_status",
    "get_watchdog_status",
    "get_clock_sync_status",
    "get_boot_clock_reference",
    "get_clock_sources",
    "get_clock_nts_status",
    "get_service_guard_status",
    "get_service_diagnostics",
    "get_firewall_health",
    "get_zone_enforcement_check",
    "get_firewall_backend",
    "get_geoblock_status",
    "get_p2p_block_status",
    "get_threat_ip_status",
    "get_threat_ip_sources",
    "get_threat_ip_history",
    "get_port_forwarding_status",
    "get_bridge_health",
    "get_loop_guard_status",
    "get_loop_guard_history",
    "get_redis_health",
    "get_redis_memory_status",
    "get_configuration_save_status",
    "get_log_sync_status",
    "get_maintenance_schedule",
    "get_maintenance_launch",
    "get_logrotate_status",
    "get_configuration_persistence",
    "get_boot_archive_staging",
    "get_lbu_drift_status",
    "get_router_configuration",
    "get_anomaly_status",
    "get_ips_config",
    "get_ips_blocked_inventory",
    "get_ips_drop_history",
    "get_anomaly_trend",
    "get_anomaly_alerts",
    "get_security_anomaly_alerts",
    "get_latest_anomaly_alert",
    "get_anomaly_model_status",
    "get_sni_status",
    "get_sni_observations",
    "get_tls_fingerprint_status",
    "get_tls_fingerprint_statistics",
    "get_tls_fingerprint_firewall",
    "get_tls_fingerprint_entries",
    "get_tls_fingerprint_entry",
    "get_tls_fingerprint_feeds",
    "get_tls_fingerprint_observed",
    "get_ddns_status",
    "get_wireguard_status",
    "get_wireguard_maintenance_status",
    "get_vpn_client_access",
    "get_vpn_handshake_status",
    "get_browser_relay_status",
    "get_browser_only_status",
    "get_browser_posture_requirements",
    "get_call_protection_settings",
    "get_smart_home_status",
    "get_smart_home_zone_assignments",
    "get_smart_home_devices",
    "get_mdns_operator_settings",
    "get_mdns_firewall_status",
    "get_cameras_status",
    "get_camera_grid_status",
    "get_printing_status",
    "get_printing_devices",
    "get_printing_config",
    "get_printing_jobs",
    "get_internet_access_status",
    "get_ai_access_status",
    "get_ai_usage",
    "get_roles_status",
    "get_sessions_status",
    "get_session_check_status",
    "get_update_status",
    "get_update_outcome",
    "get_update_rollback_status",
    "get_update_reboot_status",
    "get_update_availability",
    "get_live_update_offer",
    "get_update_server_registration",
    "get_update_keys",
    "get_offline_update_package",
    "get_update_comparison",
    "get_vulnerability_status",
    "get_security_news_sources",
    "get_security_news",
    "get_installed_software",
    "get_update_download_space",
    "get_update_bundle_status",
    "get_update_schedule",
    "get_package_update_status",
    "get_system_update_status",
    "get_notification_status",
    "get_push_protection_rules",
    "get_notification_recipients",
    "get_native_notification_devices",
    "get_web_push_subscriptions",
    "get_push_coverage",
    "get_notification_delivery",
    "get_push_test_delivery",
    "get_notification_channels",
    "get_ssh_access_status",
    "get_ssh_sessions",
    "get_ssh_sign_in_audit",
    "get_admin_alert_settings",
    "get_audit_summary",
    "get_audit_viewer_settings",
    "get_audit_event_types",
    "get_audit_integrity",
    "get_settings_change",
    "get_sign_in_audit",
    "get_certificate_pin_audit",
    "get_traffic_summary",
    "get_router_traffic",
    "get_api_network_status",
    "get_api_listener_status",
    "get_admin_wan_listener_status",
    "get_admin_wan_input_status",
    "get_admin_wan_access_status",
    "get_api_address_policy",
    "get_retention_status",
    "get_retention_evidence",
    "get_retention_cleanup",
    "get_pqc_status",
    "get_recovery_status",
    "get_recovery_generation_status",
    "get_household_status",
    "get_topology_status",
    "get_network_map_overview",
    "get_saved_connection_rules",
    "get_connection_rule_audit",
)
TOOL_GROUPS = {
    "status": (
        *STATUS_OPERATIONS,
        "get_scoped_ai_access",
        "get_port_vlan",
        "get_managed_switch_port",
    ),
    "inventory": (
        "list_devices",
        "get_device",
        "get_device_access",
        "get_device_pair_traffic",
        "get_threat_connection_history",
        "get_mdns_device_path",
        "get_camera_recorder_path",
        "get_direct_print_path",
    ),
    "ownership": ("assign_owner", "clear_owner"),
    "zone": (
        "list_zones",
        "list_zone_devices",
        "get_zone_internet_access",
        "get_zone_tls_fingerprint_policy",
        "get_zone_access",
        "get_zone_history",
        "move_device",
        "authorize_device",
    ),
    "internet": (
        "list_internet_rules",
        "get_scoped_internet_pause",
        "pause_internet",
        "resume_internet",
        "restore_internet",
        "apply_internet_profile",
    ),
    "account": (
        "list_users",
        "list_household_members",
        "get_account_status",
        "get_account_history",
        "get_account_enrolment",
        "get_account_browser_defaults",
        "get_account_browser_devtools",
        "get_account_browser_pairing",
        "get_account_browser_posture",
        "get_account_call_protection",
        "get_account_browser_blocks",
        "get_account_guardian_status",
        "get_account_guardian_domain",
        "get_account_roles",
        "get_account_sessions",
        "get_account_session_policy",
        "get_my_passkeys",
        "get_my_last_passkey_use",
        "create_user",
        "disable_user",
        "enable_user",
    ),
    "dns": ("list_policies", "assign_policy", "remove_policy", "restore_policy"),
    "block": ("block_device",),
    "name": ("rename_device",),
    "mixed": OPERATIONS,
    "unknown": (),
}


MAX_ROUTINE_STEPS = 6


class RoutinePlan(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    category: (
        Literal[
            "status",
            "inventory",
            "ownership",
            "zone",
            "internet",
            "account",
            "dns",
            "block",
            "name",
            "mixed",
            "unknown",
        ]
        | None
    ) = None
    steps: list[RoutineCommand] = Field(
        default_factory=list, max_length=MAX_ROUTINE_STEPS
    )
    question: str | None = Field(None, max_length=320)

    @model_validator(mode="after")
    def validate_category(self):
        if self.category is not None and any(
            step.operation not in TOOL_GROUPS[self.category] for step in self.steps
        ):
            raise ValueError("Operation does not match the selected tool category")
        steps = [step.model_dump_json(exclude_none=True) for step in self.steps]
        if len(steps) != len(set(steps)):
            raise ValueError("Repeated assistant operation; clarify the request")
        return self


def parse_routine_plan(content: str) -> RoutinePlan:
    if not isinstance(content, str) or len(content.encode("utf-8")) > 8192:
        raise ValueError("Invalid assistant response size")

    def unique_fields(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate assistant response field")
            result[key] = value
        return result

    def invalid_constant(value):
        raise ValueError("Invalid JSON constant")

    data = json.loads(
        content, object_pairs_hook=unique_fields, parse_constant=invalid_constant
    )
    return RoutinePlan.model_validate(data)


_PLANNER_OPERATIONS = tuple(
    op
    for op in OPERATIONS
    if op
    not in {
        "create_one_way_connection",
        "get_security_news",
        "get_connection_rule_audit",
        "get_issued_certificate_detail",
        "get_tls_fingerprint_entry",
        "get_config_value",
    }
)
_actions = " | ".join(
    json.dumps(json.dumps(operation)) for operation in _PLANNER_OPERATIONS
)
_DEVICE_VIEW_ARGUMENTS = {
    "internet_destination": " destination-port?",
    "traffic": " traffic-filters?",
    "destination_history": " traffic-range?",
}
_device_view_choices = " | ".join(
    json.dumps(json.dumps(view)) + _DEVICE_VIEW_ARGUMENTS.get(view, "")
    for view in get_args(DeviceView)
)
_BASE_GRAMMAR = r"""
root ::= "{" ws "\"steps\":" ws "[" ws (command (ws "," ws command){0,5})? ws "]" ws "," ws "\"question\":" ws nullable ws "}"
command ::= "{" ws "\"operation\":" ws operation (ws "," ws "\"scope\":" ws scope)? (ws "," ws "\"target\":" ws nullable)? (ws "," ws "\"peer\":" ws nullable)? (ws "," ws "\"user\":" ws nullable)? (ws "," ws "\"zone\":" ws nullable)? (ws "," ws "\"policy\":" ws nullable)? (ws "," ws "\"name\":" ws nullable)? (ws "," ws "\"source_ip\":" ws string)? (ws "," ws "\"vlan_id\":" ws integer)? (ws "," ws "\"port\":" ws integer)? (ws "," ws "\"minutes\":" ws (integer | "null"))? (ws "," ws "\"child_profile\":" ws "true")? (device-view | traffic-filters)? ws "}"
device-view ::= ws "," ws ("\"presence_only\":" ws "true" | "\"device_view\":" ws (DEVICE_VIEWS))
destination-port ::= ws "," ws "\"port\":" ws integer (ws "," ws "\"destination_protocol\":" ws ("\"tcp\"" | "\"udp\""))?
traffic-filters ::= traffic-range traffic-class-field? | traffic-class-field
traffic-range ::= ws "," ws "\"traffic_hours\":" ws integer
traffic-class-field ::= ws "," ws "\"traffic_class\":" ws ("\"internet\"" | "\"local\"" | "\"router\"" | "\"all\"")
operation ::= ACTIONS
scope ::= "\"device\"" | "\"user\"" | "\"zone\"" | "\"role\"" | "null"
nullable ::= string | "null"
string ::= "\"" ([^"\\\x00-\x1f] | "\\" (["\\/bfnrt] | "u" [0-9a-fA-F] [0-9a-fA-F] [0-9a-fA-F] [0-9a-fA-F]))* "\""
integer ::= [0-9]+
ws ::= [ \t\n\r]*
""".replace("ACTIONS", _actions).replace("DEVICE_VIEWS", _device_view_choices)


@lru_cache(maxsize=2)
def routine_grammar(allowed_operations=_PLANNER_OPERATIONS) -> str:
    lines = _BASE_GRAMMAR.strip().splitlines()
    command = next(line for line in lines if line.startswith("command ::="))
    groups = {
        group: tuple(op for op in operations if op in allowed_operations)
        for group, operations in TOOL_GROUPS.items()
    }
    groups = {
        group: operations
        for group, operations in groups.items()
        if operations or group == "unknown"
    }
    rules = ["root ::= " + " | ".join(f"plan-{group}" for group in groups)]
    rules.extend(
        line
        for line in lines
        if not line.startswith(("root ::=", "command ::=", "operation ::="))
    )
    for group, operations in groups.items():
        category = json.dumps(json.dumps(group))
        steps = (
            f'(command-{group} (ws "," ws command-{group}){{0,5}})?'
            if operations
            else '""'
        )
        rules.append(
            f'plan-{group} ::= "{{" ws "\\"category\\":" ws {category} ws "," ws "\\"steps\\":" ws "[" ws {steps} ws "]" ws "," ws "\\"question\\":" ws nullable ws "}}"'
        )
        if operations:
            rules.append(
                command.replace("command ::=", f"command-{group} ::=").replace(
                    "ws operation (", f"ws operation-{group} ("
                )
            )
            rules.append(
                f"operation-{group} ::= "
                + " | ".join(json.dumps(json.dumps(op)) for op in operations)
            )
    return "\n".join(rules)


ROUTINE_GRAMMAR = routine_grammar()


def read_grammar(
    device_ids: tuple[str, ...], owners: tuple[str, ...], zones: tuple[str, ...] = ()
) -> str:
    rules = []
    planned_reads = READ_OPERATIONS.intersection(_PLANNER_OPERATIONS)
    for line in routine_grammar(tuple(sorted(planned_reads))).splitlines():
        if line.startswith("plan-") and not line.startswith("plan-mixed"):
            group = line.split(" ::=", 1)[0].removeprefix("plan-")
            line = line.replace(f' (ws "," ws command-{group}){{0,5}}', "")
        elif line.startswith("command-inventory ::="):
            line = (
                "command-inventory ::= device-read | device-list | device-access-read"
            )
        elif line.startswith("command-zone ::="):
            line = r'command-zone ::= zone-internet-read | zone-tls-fingerprint-read | zone-access-read | zone-history-read | "{" ws "\"operation\":" ws operation-zone ws "}"'
        elif line.startswith("operation-zone ::="):
            line = r'operation-zone ::= "\"list_zones\"" | "\"list_zone_devices\""'
        elif line.startswith("command-status ::="):
            line = 'command-status ::= scoped-ai-read | wired-port-read | port-vlan-read | switch-port-read | port-forwarding-read | dns-observation-read | dns-list-detail-read | dns-category-read | address-read | frr-peer-read | traffic-read | role-read | process-memory-read | zone-configuration-read | zone-online-read | security-alert-read | ips-history-read | "{" ws "\\"operation\\":" ws operation-status ws "}"'
        elif line.startswith("operation-status ::="):
            line = "operation-status ::= " + " | ".join(
                json.dumps(json.dumps(operation))
                for operation in STATUS_OPERATIONS
                if operation in planned_reads
                and operation not in TRAFFIC_SUMMARY_OPERATIONS
                and operation
                not in {
                    "get_client_dns_decision",
                    "get_client_dns_conditional_decision",
                    "get_client_dns_preview",
                    "get_dns_named_list_detail",
                    "get_dns_category_detail",
                    "get_dns_category_source_detail",
                    "get_dns_subscribed_source_detail",
                    "get_dns_policy_detail",
                    "get_dns_policy_scope_assignments",
                    "get_port_forwarding_status",
                    "get_wired_port_status",
                    "get_api_address_policy",
                    "get_destination_route",
                    "get_frr_blackhole",
                    "get_policy_rule",
                    "get_threat_ip_sources",
                    "get_threat_ip_history",
                    "get_bgp_peer_status",
                    "get_ospf_peer_status",
                    "get_bfd_peer_status",
                    "get_roles_status",
                    "get_gadnet_process_memory",
                    "get_zone_configuration",
                    "get_zone_online_devices",
                    "get_online_device_list",
                    "get_anomaly_alerts",
                    "get_security_anomaly_alerts",
                    "get_ips_drop_history",
                }
            )
        elif line.startswith("command-mixed ::="):
            line = "command-mixed ::= device-read | device-list | device-access-read | zone-internet-read | zone-tls-fingerprint-read | zone-access-read | zone-history-read | scoped-ai-read | scoped-pause-read | scoped-dns-lists-read | account-read | wired-port-read | port-vlan-read | switch-port-read | port-forwarding-read | dns-observation-read | dns-list-detail-read | dns-category-read | address-read | frr-peer-read | traffic-read | role-read | process-memory-read | zone-online-read | security-alert-read | ips-history-read | simple-read"
        elif line.startswith("command-internet ::="):
            line = r'command-internet ::= scoped-pause-read | "{" ws "\"operation\":" ws "\"list_internet_rules\"" ws "}"'
        elif line.startswith("command-account ::="):
            line = r'command-account ::= account-read | "{" ws "\"operation\":" ws operation-account ws "}"'
        elif line.startswith("operation-account ::="):
            line = "operation-account ::= " + " | ".join(
                json.dumps(json.dumps(operation))
                for operation in (
                    "list_users",
                    "list_household_members",
                    *sorted(OWN_PASSKEY_OPERATIONS),
                )
            )
        elif line.startswith("command-"):
            group = line.split(" ::=", 1)[0].removeprefix("command-")
            line = f'command-{group} ::= "{{" ws "\\"operation\\":" ws operation-{group} ws "}}"'
        rules.append(line)
    simple_operations = " | ".join(
        json.dumps(json.dumps(operation))
        for operation in sorted(
            planned_reads
            - TRAFFIC_SUMMARY_OPERATIONS
            - {
                "get_device",
                "list_devices",
                "get_zone_internet_access",
                "get_zone_tls_fingerprint_policy",
                "get_zone_access",
                "get_zone_history",
                "get_device_access",
                "get_device_pair_traffic",
                "get_threat_connection_history",
                "get_mdns_device_path",
                "get_camera_recorder_path",
                "get_direct_print_path",
                "get_scoped_ai_access",
                "get_scoped_internet_pause",
                "get_scoped_dns_list_assignments",
                "get_account_status",
                "get_account_history",
                "get_account_enrolment",
                "get_account_browser_defaults",
                "get_account_browser_devtools",
                "get_account_browser_pairing",
                "get_account_browser_posture",
                "get_account_call_protection",
                "get_account_browser_blocks",
                "get_account_guardian_status",
                "get_account_guardian_domain",
                "get_account_roles",
                "get_account_sessions",
                "get_account_session_policy",
                "get_port_vlan",
                "get_wired_port_status",
                "get_managed_switch_port",
                "get_client_dns_decision",
                "get_client_dns_conditional_decision",
                "get_client_dns_preview",
                "get_dns_named_list_detail",
                "get_dns_category_detail",
                "get_dns_category_source_detail",
                "get_dns_subscribed_source_detail",
                "get_dns_policy_detail",
                "get_dns_policy_scope_assignments",
                "get_port_forwarding_status",
                "get_api_address_policy",
                "get_destination_route",
                "get_frr_blackhole",
                "get_policy_rule",
                "get_threat_ip_sources",
                "get_threat_ip_history",
                "get_bgp_peer_status",
                "get_ospf_peer_status",
                "get_bfd_peer_status",
                "get_roles_status",
                "get_gadnet_process_memory",
                "get_zone_configuration",
                "get_zone_online_devices",
                "get_online_device_list",
                "get_anomaly_alerts",
                "get_security_anomaly_alerts",
                "get_ips_drop_history",
            }
        )
    )
    rules.extend(
        [
            r'device-read ::= "{" ws "\"operation\":" ws "\"get_device\"" ws "," ws "\"target\":" ws device-target (ws "," ws "\"name\":" ws nullable)? (ws "," ws "\"source_ip\":" ws string)? device-view? ws "}"',
            r'device-list ::= "{" ws "\"operation\":" ws "\"list_devices\"" (ws "," ws "\"scope\":" ws "\"user\"" ws "," ws "\"target\":" ws owner-target)? ws "}"',
            r'device-access-read ::= "{" ws "\"operation\":" ws ("\"get_device_access\"" | "\"get_mdns_device_path\"") ws "," ws "\"target\":" ws device-target ws "," ws "\"peer\":" ws device-target ws "}" | device-family-read',
            r'device-family-read ::= "{" ws "\"operation\":" ws ("\"get_camera_recorder_path\"" | "\"get_direct_print_path\"" | "\"get_device_pair_traffic\"") ws "," ws "\"target\":" ws device-target ws "," ws "\"peer\":" ws device-target (ws "," ws "\"name\":" ws ("\"ipv4\"" | "\"ipv6\""))? ws "}" | threat-connection-read',
            r'threat-connection-read ::= "{" ws "\"operation\":" ws "\"get_threat_connection_history\"" ws "," ws "\"target\":" ws device-target ws "," ws "\"peer\":" ws string ws "," ws "\"protocol\":" ws ("\"tcp\"" | "\"udp\"") ws "," ws "\"port\":" ws integer (ws "," ws "\"source_ip\":" ws string ws "," ws "\"source_port\":" ws integer)? ws "}"',
            r'zone-internet-read ::= "{" ws "\"operation\":" ws "\"get_zone_internet_access\"" ws "," ws "\"target\":" ws zone-target ws "}"',
            r'zone-tls-fingerprint-read ::= "{" ws "\"operation\":" ws "\"get_zone_tls_fingerprint_policy\"" ws "," ws "\"target\":" ws zone-target ws "}"',
            r'zone-access-read ::= "{" ws "\"operation\":" ws "\"get_zone_access\"" ws "," ws "\"target\":" ws zone-target ws "," ws "\"peer\":" ws zone-target ws "}"',
            r'history-filter ::= ws "," ws "\"name\":" ws ("\"sign_in\"" | "\"address\"" | "\"zone\"" | "\"security\"" | "\"change\"")',
            r'zone-history-read ::= "{" ws "\"operation\":" ws "\"get_zone_history\"" ws "," ws "\"target\":" ws zone-target history-filter? ws "}"',
            r'zone-configuration-read ::= "{" ws "\"operation\":" ws "\"get_zone_configuration\"" ws "," ws "\"target\":" ws zone-target ws "}"',
            r'zone-online-read ::= "{" ws "\"operation\":" ws ("\"get_zone_online_devices\"" | "\"get_online_device_list\"") (ws "," ws "\"target\":" ws zone-target)? ws "}"',
            r'security-alert-read ::= "{" ws "\"operation\":" ws ("\"get_anomaly_alerts\"" | "\"get_security_anomaly_alerts\"") (ws "," ws "\"target\":" ws ("\"critical\"" | "\"high\"" | "\"medium\"" | "\"low\""))? ws "}"',
            r'ips-history-read ::= "{" ws "\"operation\":" ws "\"get_ips_drop_history\"" (ws "," ws "\"target\":" ws ("\"today\"" | "\"last_24h\"" | "\"last_7_days\""))? ws "}"',
            r'scoped-ai-read ::= "{" ws "\"operation\":" ws "\"get_scoped_ai_access\"" ws "," ws ("\"scope\":" ws "\"zone\"" ws "," ws "\"target\":" ws zone-target | "\"scope\":" ws "\"user\"" ws "," ws "\"target\":" ws owner-target) (ws "," ws "\"name\":" ws nullable)? ws "}"',
            r'scoped-pause-read ::= "{" ws "\"operation\":" ws "\"get_scoped_internet_pause\"" ws "," ws "\"scope\":" ws ("\"zone\"" ws "," ws "\"target\":" ws zone-target | "\"user\"" ws "," ws "\"target\":" ws owner-target | "\"role\"" ws "," ws "\"target\":" ws string) ws "}"',
            r'scoped-dns-lists-read ::= "{" ws "\"operation\":" ws "\"get_scoped_dns_list_assignments\"" ws "," ws "\"scope\":" ws ("\"zone\"" ws "," ws "\"target\":" ws zone-target | "\"user\"" ws "," ws "\"target\":" ws owner-target | "\"role\"" ws "," ws "\"target\":" ws string | "\"device\"" ws "," ws "\"target\":" ws device-target) ws "}"',
            r'dns-list-detail-read ::= "{" ws "\"operation\":" ws ("\"get_dns_named_list_detail\"" | "\"get_dns_custom_domains\"") ws "," ws "\"target\":" ws string ws "}"',
            r'dns-category-read ::= "{" ws "\"operation\":" ws ("\"get_dns_category_detail\"" | "\"get_dns_category_source_detail\"" | "\"get_dns_category_sources\"" | "\"get_dns_subscribed_source_detail\"" | "\"get_dns_policy_detail\"" | "\"get_dns_policy_assignments\"" | "\"get_dns_policy_scope_assignments\"") ws "," ws "\"target\":" ws string ws "}"',
            r'account-named-op ::= "\"get_account_status\"" | "\"get_account_enrolment\"" | "\"get_account_browser_defaults\"" | "\"get_account_browser_devtools\"" | "\"get_account_browser_pairing\"" | "\"get_account_browser_posture\"" | "\"get_account_call_protection\"" | "\"get_account_guardian_status\"" | "\"get_account_roles\"" | "\"get_account_sessions\""',
            r'account-read ::= "{" ws "\"operation\":" ws (account-named-op ws "," ws "\"target\":" ws owner-target | "\"get_account_guardian_domain\"" ws "," ws "\"target\":" ws owner-target ws "," ws "\"name\":" ws string | "\"get_account_browser_blocks\"" ws "," ws "\"target\":" ws owner-target (ws "," ws "\"name\":" ws ("\"today\"" | "\"week\""))? | "\"get_account_history\"" ws "," ws "\"target\":" ws owner-target history-filter? | "\"get_account_session_policy\"" ws "," ws "\"target\":" ws owner-target (ws "," ws "\"peer\":" ws device-target)?) ws "}"',
            r'port-vlan-read ::= "{" ws "\"operation\":" ws "\"get_port_vlan\"" (ws "," ws "\"target\":" ws nullable (ws "," ws "\"vlan_id\":" ws integer)?)? ws "}"',
            r'wired-port-read ::= "{" ws "\"operation\":" ws "\"get_wired_port_status\"" ws "," ws "\"target\":" ws string ws "}"',
            r'switch-port-read ::= "{" ws "\"operation\":" ws "\"get_managed_switch_port\"" (ws "," ws "\"target\":" ws nullable)? ws "," ws "\"port\":" ws integer ws "}"',
            r'port-forwarding-read ::= "{" ws "\"operation\":" ws "\"get_port_forwarding_status\"" (ws "," ws "\"target\":" ws nullable)? ws "}"',
            r'dns-observation-read ::= "{" ws "\"operation\":" ws ("\"get_client_dns_decision\"" | "\"get_client_dns_conditional_decision\"" | "\"get_client_dns_preview\"" | "\"get_dns_conditional_status\"") ws "," ws "\"target\":" ws string ws "}"',
            r'address-read ::= "{" ws "\"operation\":" ws ("\"get_api_address_policy\"" ws "," ws "\"target\":" ws nullable | ("\"get_destination_route\"" | "\"get_frr_blackhole\"" | "\"get_policy_rule\"" | "\"get_threat_ip_sources\"" | "\"get_threat_ip_history\"") ws "," ws "\"target\":" ws string) ws "}"',
            r'frr-peer-read ::= "{" ws "\"operation\":" ws ("\"get_bgp_peer_status\"" | "\"get_ospf_peer_status\"" | "\"get_bfd_peer_status\"") ws "," ws "\"target\":" ws string ws "}"',
            r'traffic-read ::= "{" ws "\"operation\":" ws ("\"get_traffic_summary\"" | "\"get_router_traffic\"") traffic-filters? ws "}"',
            r'process-memory-read ::= "{" ws "\"operation\":" ws "\"get_gadnet_process_memory\"" (ws "," ws "\"target\":" ws string)? ws "}"',
            r'simple-read ::= "{" ws "\"operation\":" ws simple-operation ws "}"',
            f"simple-operation ::= {simple_operations}",
        ]
    )
    rules.append(
        r'role-read ::= "{" ws "\"operation\":" ws "\"get_roles_status\"" (ws "," ws "\"target\":" ws string)? ws "}"'
    )
    for name, identifiers in (
        ("device-target", device_ids),
        ("owner-target", owners),
        ("zone-target", zones),
    ):
        choices = " | ".join(
            json.dumps(json.dumps(value)) for value in sorted(set(identifiers))
        )
        rules.append(f'{name} ::= "null"' + (" | " + choices if choices else ""))
    return "\n".join(rules)
