#!/usr/bin/env python3


class DatabaseKeys:

    USERS_PREFIX = "users:"
    USERNAME_INDEX_PREFIX = "username_index:"
    EMAIL_INDEX_PREFIX = "email_index:"

    @staticmethod
    def user_key_by_uuid(user_uuid: str) -> str:
        if not user_uuid:
            raise ValueError("User UUID cannot be empty")
        return f"{DatabaseKeys.USERS_PREFIX}{user_uuid}"

    @staticmethod
    def username_index_key(username: str) -> str:
        if not username:
            raise ValueError("Username cannot be empty")
        return f"{DatabaseKeys.USERNAME_INDEX_PREFIX}{username.lower()}"

    @staticmethod
    def email_index_key(email: str) -> str:
        if not email:
            raise ValueError("Email cannot be empty")
        return f"{DatabaseKeys.EMAIL_INDEX_PREFIX}{email.lower()}"

    DEVICE_INFO_PREFIX = "device_info:"
    DEVICE_BLOCK_PREFIX = "device_block:"
    DEVICE_SESSION_PREFIX = "device_session:"
    DEVICE_PREFIX = "device:"
    DEVICE_UUID_PREFIX = "device_uuid:"
    DEVICE_SESSION_UUID_PREFIX = "device_session:device:"
    DHCP_LEASE_PREFIX = "dhcp_lease:"

    @staticmethod
    def normalize_mac_for_key(mac_address: str) -> str:
        if not mac_address:
            raise ValueError("MAC address cannot be empty")
        from ..infrastructure.validation.validators.unified import validate_mac_address

        normalized = validate_mac_address(mac_address)
        if not normalized:
            raise ValueError(f"Invalid MAC address: {mac_address}")
        return normalized

    @staticmethod
    def device_key(mac_address: str) -> str:
        normalized = DatabaseKeys.normalize_mac_for_key(mac_address)
        return f"{DatabaseKeys.DEVICE_PREFIX}{normalized}"

    @staticmethod
    def device_info_key(mac_address: str) -> str:
        normalized = DatabaseKeys.normalize_mac_for_key(mac_address)
        return f"{DatabaseKeys.DEVICE_INFO_PREFIX}{normalized}"

    TRAFFIC_DEST_PREFIX = "traffic:dest:"
    TRAFFIC_DEST_INDEX_PREFIX = "traffic:dest:index:"
    TRAFFIC_AGGREGATE_DEVICE_ID = "__all__"
    TRAFFIC_ACCT_NO_BYTES_KEY = "traffic:acct:no_bytes"
    TRAFFIC_ACCT_WORKING_SET_KEY = "traffic:acct:working_set"
    TRAFFIC_ROUTER_DEVICE_ID = "__router__"
    TRAFFIC_SERIES_SINCE_KEY = "traffic:acct:series_since"
    TRAFFIC_FLOW_PREFIX = "traffic:flow:"
    TRAFFIC_FLOW_INDEX_PREFIX = "traffic:flow:index:"
    TRAFFIC_FLOW_HOURS_PREFIX = "traffic:flow:hours:"

    @staticmethod
    def traffic_dest_key(device_id: str, dst_ip: str) -> str:
        return f"{DatabaseKeys.TRAFFIC_DEST_PREFIX}{device_id.lower()}:{dst_ip}"

    @staticmethod
    def traffic_series_key(device_id: str, bucket: int) -> str:
        return f"{DatabaseKeys.TRAFFIC_DEST_PREFIX}{device_id.lower()}:ts:{int(bucket)}"

    @staticmethod
    def traffic_hourly_key(device_id: str, hour: int) -> str:
        return f"{DatabaseKeys.TRAFFIC_DEST_PREFIX}{device_id.lower()}:hr:{int(hour)}"

    @staticmethod
    def traffic_dest_novelty_key(device_id: str) -> str:
        return f"{DatabaseKeys.TRAFFIC_DEST_PREFIX}{device_id.lower()}:novelty"

    @staticmethod
    def traffic_dest_index_key(device_id: str) -> str:
        return f"{DatabaseKeys.TRAFFIC_DEST_INDEX_PREFIX}{device_id.lower()}"

    @staticmethod
    def traffic_flow_key(device_id: str, dst_tag: str, ts_bucket: int) -> str:
        return (
            f"{DatabaseKeys.TRAFFIC_FLOW_PREFIX}"
            f"{device_id.lower()}:{dst_tag}:{ts_bucket}"
        )

    @staticmethod
    def traffic_flow_index_key(device_id: str, ts_bucket: int) -> str:
        return (
            f"{DatabaseKeys.TRAFFIC_FLOW_INDEX_PREFIX}"
            f"{device_id.lower()}:{ts_bucket}"
        )

    @staticmethod
    def traffic_flow_hours_key(device_id: str) -> str:
        return f"{DatabaseKeys.TRAFFIC_FLOW_HOURS_PREFIX}{device_id.lower()}"

    @staticmethod
    def device_session_key(mac_address: str) -> str:
        normalized = DatabaseKeys.normalize_mac_for_key(mac_address)
        return f"{DatabaseKeys.DEVICE_SESSION_PREFIX}{normalized}"

    @staticmethod
    def dhcp_lease_key(mac_address: str) -> str:
        normalized = DatabaseKeys.normalize_mac_for_key(mac_address)
        return f"{DatabaseKeys.DHCP_LEASE_PREFIX}{normalized}"

    @staticmethod
    def device_uuid_key(device_uuid: str) -> str:
        if not device_uuid:
            raise ValueError("Device UUID cannot be empty")
        return f"{DatabaseKeys.DEVICE_UUID_PREFIX}{device_uuid}"

    @staticmethod
    def device_session_by_uuid_key(device_uuid: str) -> str:
        if not device_uuid:
            raise ValueError("Device UUID cannot be empty")
        return f"{DatabaseKeys.DEVICE_SESSION_UUID_PREFIX}{device_uuid}"

    CONNECTION_RULE_PREFIX = "connection_rule:"
    CONNECTION_RULE_BY_DEVICE_PREFIX = "connection_rule_by_device:"
    CONNECTION_RULE_BY_SCOPE_IP_PREFIX = "connection_rule_by_scope_ip:"
    RULE_AUDIT_PREFIX = "rule_audit:"
    RULE_AUDITS_LIST_PREFIX = "rule_audits:"

    @staticmethod
    def connection_rule_key(rule_id: str) -> str:
        if not rule_id:
            raise ValueError("Rule ID cannot be empty")
        return f"{DatabaseKeys.CONNECTION_RULE_PREFIX}{rule_id}"

    @staticmethod
    def connection_rule_by_device_key(mac_address: str) -> str:
        if not mac_address:
            raise ValueError("MAC address cannot be empty")
        return f"{DatabaseKeys.CONNECTION_RULE_BY_DEVICE_PREFIX}{mac_address.lower()}"

    @staticmethod
    def connection_rule_by_scope_ip_key(ip_address: str) -> str:
        if not ip_address:
            raise ValueError("IP address cannot be empty")
        return f"{DatabaseKeys.CONNECTION_RULE_BY_SCOPE_IP_PREFIX}{ip_address.lower()}"

    @staticmethod
    def rule_audit_key(audit_id: str) -> str:
        if not audit_id:
            raise ValueError("Audit ID cannot be empty")
        return f"{DatabaseKeys.RULE_AUDIT_PREFIX}{audit_id}"

    @staticmethod
    def rule_audits_list_key(rule_id: str) -> str:
        if not rule_id:
            raise ValueError("Rule ID cannot be empty")
        return f"{DatabaseKeys.RULE_AUDITS_LIST_PREFIX}{rule_id}"

    FIREWALL_RULE_PREFIX = "firewall_rule:"
    NETWORK_ZONE_PREFIX = "network_zone:"

    @staticmethod
    def firewall_rule_key(rule_id: str) -> str:
        if not rule_id:
            raise ValueError("Rule ID cannot be empty")
        return f"{DatabaseKeys.FIREWALL_RULE_PREFIX}{rule_id}"

    @staticmethod
    def network_zone_key(zone_name: str) -> str:
        if not zone_name:
            raise ValueError("Zone name cannot be empty")
        return f"{DatabaseKeys.NETWORK_ZONE_PREFIX}{zone_name}"

    AUDIT_LOG_PREFIX = "audit_log:"
    SECURITY_EVENT_PREFIX = "security_event:"
    SESSION_PREFIX = "session:"
    DEVICE_AUTH_LOG_PREFIX = "device_auth_log:"
    UNLOCK_CHALLENGE_PREFIX = "unlock_challenge:"
    CERT_PARTIAL_AUTH_PREFIX = "cert_partial_auth:"
    DEVICE_SESSION_CERT_PREFIX = "device_session:cert:"

    USER_SESSION_POLICY_PREFIX = "user_session_policy:"
    USER_SESSION_POLICY_ANY_DEVICE = "__any__"

    @staticmethod
    def user_session_policy_key(username: str, device_mac: str | None) -> str:
        if not username:
            raise ValueError("Username cannot be empty")
        suffix = (
            DatabaseKeys.normalize_mac_for_key(device_mac)
            if device_mac
            else DatabaseKeys.USER_SESSION_POLICY_ANY_DEVICE
        )
        return f"{DatabaseKeys.USER_SESSION_POLICY_PREFIX}{username}:{suffix}"

    @staticmethod
    def user_session_policy_pattern(username: str | None = None) -> str:
        if username:
            return f"{DatabaseKeys.USER_SESSION_POLICY_PREFIX}{username}:*"
        return f"{DatabaseKeys.USER_SESSION_POLICY_PREFIX}*"

    ACTIVE_USER_SESSION_PREFIX = "active_user_session:"
    ACTIVE_SESSIONS_INDEX = "active_sessions"

    @staticmethod
    def active_user_session_key(mac_address: str) -> str:
        normalized = DatabaseKeys.normalize_mac_for_key(mac_address)
        return f"{DatabaseKeys.ACTIVE_USER_SESSION_PREFIX}{normalized}"

    @staticmethod
    def device_auth_log_key(timestamp: int) -> str:
        return f"{DatabaseKeys.DEVICE_AUTH_LOG_PREFIX}{timestamp}"

    @staticmethod
    def unlock_challenge_key(username: str) -> str:
        if not username:
            raise ValueError("Username cannot be empty")
        return f"{DatabaseKeys.UNLOCK_CHALLENGE_PREFIX}{username}"

    @staticmethod
    def cert_partial_auth_key(token: str) -> str:
        if not token:
            raise ValueError("Token cannot be empty")
        return f"{DatabaseKeys.CERT_PARTIAL_AUTH_PREFIX}{token}"

    @staticmethod
    def device_session_by_cert_key(cert_serial: str) -> str:
        if not cert_serial:
            raise ValueError("Certificate serial cannot be empty")
        return f"{DatabaseKeys.DEVICE_SESSION_CERT_PREFIX}{cert_serial}"

    @staticmethod
    def audit_log_key(log_id: str) -> str:
        if not log_id:
            raise ValueError("Log ID cannot be empty")
        return f"{DatabaseKeys.AUDIT_LOG_PREFIX}{log_id}"

    @staticmethod
    def security_event_key(event_id: str) -> str:
        if not event_id:
            raise ValueError("Event ID cannot be empty")
        return f"{DatabaseKeys.SECURITY_EVENT_PREFIX}{event_id}"

    @staticmethod
    def session_key(session_id: str) -> str:
        if not session_id:
            raise ValueError("Session ID cannot be empty")
        return f"{DatabaseKeys.SESSION_PREFIX}{session_id}"

    WEBAUTHN_CREDENTIAL_PREFIX = "webauthn_credential:"
    CREDENTIAL_PREFIX = "credential:"

    @staticmethod
    def webauthn_credential_key(credential_id: str) -> str:
        if not credential_id:
            raise ValueError("Credential ID cannot be empty")
        return f"{DatabaseKeys.WEBAUTHN_CREDENTIAL_PREFIX}{credential_id}"

    @staticmethod
    def credential_key(credential_id: str) -> str:
        if not credential_id:
            raise ValueError("Credential ID cannot be empty")
        return f"{DatabaseKeys.CREDENTIAL_PREFIX}{credential_id}"

    CONFIG_PREFIX = "config:"
    SYSTEM_SETTING_PREFIX = "system_setting:"

    @staticmethod
    def config_key(config_name: str) -> str:
        if not config_name:
            raise ValueError("Config name cannot be empty")
        return f"{DatabaseKeys.CONFIG_PREFIX}{config_name}"

    @staticmethod
    def system_setting_key(setting_name: str) -> str:
        if not setting_name:
            raise ValueError("Setting name cannot be empty")
        return f"{DatabaseKeys.SYSTEM_SETTING_PREFIX}{setting_name}"

    CACHE_PREFIX = "cache:"
    TEMP_PREFIX = "temp:"
    RATE_LIMIT_PREFIX = "rate_limit:"

    @staticmethod
    def cache_key(cache_name: str) -> str:
        if not cache_name:
            raise ValueError("Cache name cannot be empty")
        return f"{DatabaseKeys.CACHE_PREFIX}{cache_name}"

    @staticmethod
    def temp_key(temp_id: str) -> str:
        if not temp_id:
            raise ValueError("Temporary ID cannot be empty")
        return f"{DatabaseKeys.TEMP_PREFIX}{temp_id}"

    @staticmethod
    def rate_limit_key(identifier: str) -> str:
        if not identifier:
            raise ValueError("Rate limit identifier cannot be empty")
        return f"{DatabaseKeys.RATE_LIMIT_PREFIX}{identifier}"

    CERT_IP_BINDING_BY_UUID_PREFIX = "cert_ip_binding:device:"
    CERT_PIN_BY_UUID_PREFIX = "cert_pin:device:"
    ZONE_TRANSITION_BY_UUID_PREFIX = "zone_transition:device:"
    DEVICE_UUID_TO_CERT_PREFIX = "device_uuid_cert:"
    CERT_TO_DEVICE_UUID_PREFIX = "cert_device_uuid:"
    ZONE_ASSIGNMENT_BY_UUID_PREFIX = "zone_assignment:device:"

    @staticmethod
    def cert_ip_binding_by_uuid_key(device_uuid: str) -> str:
        if not device_uuid:
            raise ValueError("Device UUID cannot be empty")
        return f"{DatabaseKeys.CERT_IP_BINDING_BY_UUID_PREFIX}{device_uuid}"

    @staticmethod
    def cert_pin_by_uuid_key(device_uuid: str) -> str:
        if not device_uuid:
            raise ValueError("Device UUID cannot be empty")
        return f"{DatabaseKeys.CERT_PIN_BY_UUID_PREFIX}{device_uuid}"

    @staticmethod
    def zone_transition_by_uuid_key(device_uuid: str) -> str:
        if not device_uuid:
            raise ValueError("Device UUID cannot be empty")
        return f"{DatabaseKeys.ZONE_TRANSITION_BY_UUID_PREFIX}{device_uuid}"

    @staticmethod
    def device_uuid_to_cert_key(device_uuid: str) -> str:
        if not device_uuid:
            raise ValueError("Device UUID cannot be empty")
        return f"{DatabaseKeys.DEVICE_UUID_TO_CERT_PREFIX}{device_uuid}"

    @staticmethod
    def cert_to_device_uuid_key(cert_serial: str) -> str:
        if not cert_serial:
            raise ValueError("Certificate serial cannot be empty")
        return f"{DatabaseKeys.CERT_TO_DEVICE_UUID_PREFIX}{cert_serial}"

    @staticmethod
    def zone_assignment_by_uuid_key(device_uuid: str) -> str:
        if not device_uuid:
            raise ValueError("Device UUID cannot be empty")
        return f"{DatabaseKeys.ZONE_ASSIGNMENT_BY_UUID_PREFIX}{device_uuid}"

    DNS_CUSTOM_LIST_PREFIX = "dns:custom_list:"
    DNS_CUSTOM_LIST_DOMAINS_PREFIX = "dns:custom_list_domains:"
    DNS_LIST_ASSIGNMENT_PREFIX = "dns:list_assignment:"
    DNS_LIST_ASSIGNMENTS_BY_ZONE_PREFIX = "dns:list_assignments_by_zone:"
    DNS_LIST_ASSIGNMENTS_BY_DEVICE_PREFIX = "dns:list_assignments_by_device:"
    DNS_LIST_ASSIGNMENTS_BY_USER_PREFIX = "dns:list_assignments_by_user:"
    DNS_LIST_ASSIGNMENTS_BY_ROLE_PREFIX = "dns:list_assignments_by_role:"

    ROLE_PREFIX = "role:"
    ROLES_INDEX = "roles:index"
    ROLE_MEMBERS_PREFIX = "role_members:"

    @staticmethod
    def role_key(slug: str) -> str:
        if not slug:
            raise ValueError("Role slug cannot be empty")
        return f"{DatabaseKeys.ROLE_PREFIX}{slug}"

    @staticmethod
    def role_members_key(slug: str) -> str:
        if not slug:
            raise ValueError("Role slug cannot be empty")
        return f"{DatabaseKeys.ROLE_MEMBERS_PREFIX}{slug}"

    @staticmethod
    def dns_list_assignments_by_role_key(slug: str) -> str:
        if not slug:
            raise ValueError("Role slug cannot be empty")
        return f"{DatabaseKeys.DNS_LIST_ASSIGNMENTS_BY_ROLE_PREFIX}{slug}"

    @staticmethod
    def dns_custom_list_key(list_id: str) -> str:
        if not list_id:
            raise ValueError("List ID cannot be empty")
        return f"{DatabaseKeys.DNS_CUSTOM_LIST_PREFIX}{list_id}"

    @staticmethod
    def dns_custom_list_domains_key(list_id: str) -> str:
        if not list_id:
            raise ValueError("List ID cannot be empty")
        return f"{DatabaseKeys.DNS_CUSTOM_LIST_DOMAINS_PREFIX}{list_id}"

    @staticmethod
    def dns_list_assignment_key(assignment_id: str) -> str:
        if not assignment_id:
            raise ValueError("Assignment ID cannot be empty")
        return f"{DatabaseKeys.DNS_LIST_ASSIGNMENT_PREFIX}{assignment_id}"

    @staticmethod
    def dns_list_assignments_by_zone_key(zone_id: str) -> str:
        if not zone_id:
            raise ValueError("Zone ID cannot be empty")
        return f"{DatabaseKeys.DNS_LIST_ASSIGNMENTS_BY_ZONE_PREFIX}{zone_id}"

    @staticmethod
    def dns_list_assignments_by_device_key(device_uuid: str) -> str:
        if not device_uuid:
            raise ValueError("Device UUID cannot be empty")
        return f"{DatabaseKeys.DNS_LIST_ASSIGNMENTS_BY_DEVICE_PREFIX}{device_uuid}"

    @staticmethod
    def dns_list_assignments_by_user_key(username: str) -> str:
        if not username:
            raise ValueError("Username cannot be empty")
        return f"{DatabaseKeys.DNS_LIST_ASSIGNMENTS_BY_USER_PREFIX}{username}"

    DNS_LIST_SOURCE_PREFIX = "dns:list_source:"
    DNS_SOURCE_DOMAINS_PREFIX = "dns:source_domains:"
    DNS_SOURCE_ALLOW_PREFIX = "dns:source_allow:"
    DNS_CUSTOM_DOMAIN_PREFIX = "dns:custom_domain:"
    DNS_ZONE_ASSIGNMENT_PREFIX = "dns:zone_assignment:"
    DNS_DEVICE_OVERRIDE_PREFIX = "dns:device_override:"
    DNS_SETTINGS_KEY = "dns:settings"
    DNS_CATEGORY_SOURCE_PREFIX = "dns:category_source:"
    DNS_CATEGORY_DOMAINS_PREFIX = "dns:category_domains:"
    DNS_POLICY_PREFIX = "dns:policy:"
    DNS_POLICY_ASSIGNMENT_PREFIX = "dns:policy_assignment:"

    @staticmethod
    def dns_list_source_key(source_id: str) -> str:
        if not source_id:
            raise ValueError("Source ID cannot be empty")
        return f"{DatabaseKeys.DNS_LIST_SOURCE_PREFIX}{source_id}"

    @staticmethod
    def dns_source_domains_key(source_id: str) -> str:
        if not source_id:
            raise ValueError("Source ID cannot be empty")
        return f"{DatabaseKeys.DNS_SOURCE_DOMAINS_PREFIX}{source_id}"

    @staticmethod
    def dns_source_allow_key(source_id: str) -> str:
        if not source_id:
            raise ValueError("Source ID cannot be empty")
        return f"{DatabaseKeys.DNS_SOURCE_ALLOW_PREFIX}{source_id}"

    @staticmethod
    def dns_custom_domain_key(domain_id: str) -> str:
        if not domain_id:
            raise ValueError("Domain ID cannot be empty")
        return f"{DatabaseKeys.DNS_CUSTOM_DOMAIN_PREFIX}{domain_id}"

    @staticmethod
    def dns_zone_assignment_key(zone_id: str) -> str:
        if not zone_id:
            raise ValueError("Zone ID cannot be empty")
        return f"{DatabaseKeys.DNS_ZONE_ASSIGNMENT_PREFIX}{zone_id}"

    @staticmethod
    def dns_device_override_key(device_uuid: str) -> str:
        if not device_uuid:
            raise ValueError("Device UUID cannot be empty")
        return f"{DatabaseKeys.DNS_DEVICE_OVERRIDE_PREFIX}{device_uuid}"

    @staticmethod
    def dns_settings_key() -> str:
        return DatabaseKeys.DNS_SETTINGS_KEY

    @staticmethod
    def dns_category_source_key(source_id: str) -> str:
        if not source_id:
            raise ValueError("Source ID cannot be empty")
        return f"{DatabaseKeys.DNS_CATEGORY_SOURCE_PREFIX}{source_id}"

    @staticmethod
    def dns_category_domains_key(category: str, source_id: str) -> str:
        if not category:
            raise ValueError("Category cannot be empty")
        if not source_id:
            raise ValueError("Source ID cannot be empty")
        return f"{DatabaseKeys.DNS_CATEGORY_DOMAINS_PREFIX}{category}:{source_id}"

    @staticmethod
    def dns_policy_key(policy_id: str) -> str:
        if not policy_id:
            raise ValueError("Policy ID cannot be empty")
        return f"{DatabaseKeys.DNS_POLICY_PREFIX}{policy_id}"

    @staticmethod
    def dns_policy_assignment_key(assignment_id: str) -> str:
        if not assignment_id:
            raise ValueError("Assignment ID cannot be empty")
        return f"{DatabaseKeys.DNS_POLICY_ASSIGNMENT_PREFIX}{assignment_id}"

    class Patterns:

        ALL_USERS = "users:*"
        ALL_USERNAME_INDEXES = "username_index:*"
        ALL_EMAIL_INDEXES = "email_index:*"
        ALL_DEVICES = "device_info:*"
        ALL_DEVICE_NAME_TAGS = "device:*"
        ALL_DEVICE_SESSIONS = "device_session:*"
        ALL_DEVICE_UUIDS = "device_uuid:*"
        ALL_DEVICE_SESSIONS_BY_UUID = (
            "device_session:device:*"
        )
        ALL_CONNECTION_RULES = "connection_rule:*"
        ALL_RULE_AUDITS = "rule_audit:*"
        ALL_RULE_AUDITS_LISTS = "rule_audits:*"
        ALL_FIREWALL_RULES = "firewall_rule:*"
        ALL_NETWORK_ZONES = "network_zone:*"
        ALL_AUDIT_LOGS = "audit_log:*"
        ALL_SECURITY_EVENTS = "security_event:*"
        ALL_SESSIONS = "session:*"
        ALL_DEVICE_AUTH_LOGS = "device_auth_log:*"
        ALL_UNLOCK_CHALLENGES = "unlock_challenge:*"
        ALL_CERT_PARTIAL_AUTHS = "cert_partial_auth:*"
        ALL_DEVICE_SESSIONS_BY_CERT = "device_session:cert:*"
        ALL_WEBAUTHN_CREDENTIALS = "webauthn_credential:*"
        ALL_CREDENTIALS = "credential:*"
        ALL_CONFIG = "config:*"
        ALL_SYSTEM_SETTINGS = "system_setting:*"
        ALL_CACHE = "cache:*"
        ALL_TEMP = "temp:*"
        ALL_RATE_LIMITS = "rate_limit:*"
        ALL_DNS_CUSTOM_LISTS = "dns:custom_list:*"
        ALL_DNS_CUSTOM_LIST_DOMAINS = "dns:custom_list_domains:*"
        ALL_DNS_LIST_ASSIGNMENTS = "dns:list_assignment:*"
        ALL_DNS_LIST_ASSIGNMENTS_BY_ZONE = "dns:list_assignments_by_zone:*"
        ALL_DNS_LIST_ASSIGNMENTS_BY_DEVICE = "dns:list_assignments_by_device:*"
        ALL_DNS_LIST_ASSIGNMENTS_BY_USER = "dns:list_assignments_by_user:*"
        ALL_DNS_LIST_ASSIGNMENTS_BY_ROLE = "dns:list_assignments_by_role:*"
        ALL_ROLES = "role:*"
        ALL_ROLE_MEMBERS = "role_members:*"
        ALL_DNS_LIST_SOURCES = "dns:list_source:*"
        ALL_DNS_SOURCE_DOMAINS = "dns:source_domains:*"
        ALL_DNS_CUSTOM_DOMAINS = "dns:custom_domain:*"
        ALL_DNS_ZONE_ASSIGNMENTS = "dns:zone_assignment:*"
        ALL_DNS_DEVICE_OVERRIDES = "dns:device_override:*"
        ALL_DNS_CATEGORY_SOURCES = "dns:category_source:*"
        ALL_DNS_CATEGORY_DOMAINS = "dns:category_domains:*"
        ALL_DNS_POLICIES = "dns:policy:*"
        ALL_DNS_POLICY_ASSIGNMENTS = "dns:policy_assignment:*"
        ALL_CERT_IP_BINDINGS_BY_UUID = "cert_ip_binding:device:*"
        ALL_CERT_PINS_BY_UUID = "cert_pin:device:*"
        ALL_ZONE_TRANSITIONS_BY_UUID = "zone_transition:device:*"
        ALL_DEVICE_UUID_TO_CERT = "device_uuid_cert:*"
        ALL_CERT_TO_DEVICE_UUID = "cert_device_uuid:*"
        ALL_ZONE_ASSIGNMENTS_BY_UUID = "zone_assignment:device:*"
        ALL_NMAP_SCANS = "nmap_scan:*"
        ALL_NMAP_SCAN_STATUSES = "nmap_scan_status:*"

    NMAP_SCAN_PREFIX = "nmap_scan:"
    NMAP_SCAN_STATUS_PREFIX = "nmap_scan_status:"

    @staticmethod
    def nmap_scan_key(mac: str) -> str:
        if not mac:
            raise ValueError("MAC address cannot be empty")
        normalized = DatabaseKeys.normalize_mac_for_key(mac)
        return f"{DatabaseKeys.NMAP_SCAN_PREFIX}{normalized}"

    @staticmethod
    def nmap_scan_status_key(scan_id: str) -> str:
        if not scan_id:
            raise ValueError("Scan ID cannot be empty")
        return f"{DatabaseKeys.NMAP_SCAN_STATUS_PREFIX}{scan_id}"


Patterns = DatabaseKeys.Patterns
