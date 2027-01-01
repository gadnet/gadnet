from __future__ import annotations

import asyncio
import re
import secrets
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field, replace
from ipaddress import IPv6Address, ip_address
from typing import TYPE_CHECKING, Literal

from fastapi import HTTPException

from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.utilities import get_client_ip
from . import assistant_actions as actions
from . import help_catalog, incident_context, knowledge, panel_guide
from .assistant_context import (
    Clarification,
    Inventory,
    complete_read_inventory,
    load_inventory,
    load_zone_inventory,
    normalized,
    planning_catalog_is_current,
)
from .assistant_models import (
    LAST_DEVICE,
    NAMED_ACCOUNT_OPERATIONS,
    OWN_PASSKEY_OPERATIONS,
    READ_OPERATIONS,
    REQUEST_ACCOUNT,
    SOFTWARE_PACKAGE_NAME,
    STATUS_OPERATIONS,
    DeviceView,
    RouteLookupSelectors,
    RoutineCommand,
    RoutinePlan,
    TrafficClass,
)
from .assistant_prompt import (
    NAMED_ZONE_SCOPE,
    dns_assignment_scopes,
    dns_assignment_topic,
)
from .command_intent import (
    compound_splits,
    connection_service_reply,
    has_clause_boundary,
    polite_prompt_candidate,
    quick_plan_request,
)
from .dispatcher import VoiceDispatcher
from .intent import (
    DNS_CAUSE_FOLLOWUPS,
    ONLINE_COUNT_SHORT_PROMPTS,
    OWN_WEBSITE_FAILURE_REFERENCES,
    REQUEST_DEVICE,
    WEBSITE_FAILURE_REFERENCES,
    anomaly_severity_followup,
    browser_domain_reply,
    collapse_address_abbreviations,
    destination_protocol_followup,
    device_diagnostic_followup,
    dns_followup_request,
    forwarding_followup_request,
    protected_topic_status_request,
    route_selectors_requested,
    route_source_reply,
    simple_read_request,
    untyped_saved_dns_subject,
    update_storage_read_pair,
    wan_family_read_pair,
)
from .status_reads import read_status
from .status_sources import optional_read
from .tts import MAX_TTS_LENGTH

if TYPE_CHECKING:
    from fastapi import Request

    from ...auth.models import User


@dataclass(frozen=True)
class _RouteSourceRequest:
    device_id: str
    mac: str
    destination: str
    asked_at: float
    selectors: RouteLookupSelectors | None = None


class _RouteSourcePlan(RoutinePlan):
    context: _RouteSourceRequest


@dataclass(frozen=True)
class _DeviceDiagnosticRequest:
    device_id: str
    mac: str
    asked_at: float
    dns_domain: str | None = None
    requester_ip: str | None = None
    endpoint: tuple[str, int] | None = None
    wifi: bool = False


class _DeviceDiagnosticPlan(RoutinePlan):
    context: _DeviceDiagnosticRequest


@dataclass(frozen=True)
class _AddressContext:
    scope: Literal["device", "lan", "wan"]
    version: Literal[4, 6] | None
    observed_at: float
    gateway: bool = False
    link_only: bool = False


@dataclass(frozen=True)
class _DnsQuestion:
    domain: str
    observed_at: float
    preview: bool


@dataclass(frozen=True)
class _DiagnosticDomainRequest:
    view: DeviceView
    asked_at: float


@dataclass(frozen=True)
class _AIUsageQuestion:
    target: str | None
    observed_at: float


_ZoneCountOperation = Literal["get_zone_statistics", "get_zone_online_devices"]
_AnomalyAlertOperation = Literal["get_anomaly_alerts", "get_security_anomaly_alerts"]


@dataclass(frozen=True)
class _ZoneCountQuestion:
    operation: _ZoneCountOperation
    asked_at: float
    zone_id: str | None = None


@dataclass
class Conversation:
    references: dict = field(default_factory=dict)
    turns: deque = field(default_factory=lambda: deque(maxlen=10))
    touched: float = field(default_factory=time.monotonic)
    connection_request: tuple[RoutineCommand, float] | None = None
    dns_request: _DnsQuestion | None = None
    diagnostic_domain_request: _DiagnosticDomainRequest | None = None
    panel_topic: tuple[tuple[panel_guide.PanelPage, ...], float] | None = None
    dns_filter_seen_at: float | None = None
    wifi_seen_at: float | None = None
    service_health_seen_at: float | None = None
    backup_question: tuple[str, float] | None = None
    zone_count_question: _ZoneCountQuestion | None = None
    anomaly_alert_question: tuple[_AnomalyAlertOperation, float] | None = None
    admin_wan_seen_at: float | None = None
    ips_history_seen_at: float | None = None
    port_forwarding_at: float | None = None
    route_source_request: _RouteSourceRequest | None = None
    device_diagnostic_request: _DeviceDiagnosticRequest | None = None
    last_device_read: tuple[str, str, float] | None = None
    incident_observation: incident_context.IncidentObservation | None = None
    address_context: _AddressContext | None = None
    memory_status_seen_at: float | None = None
    zone_address_question_at: float | None = None
    dns_assignment_question: tuple[str, float] | None = None
    threat_ip_target: tuple[str, float] | None = None
    package_target: tuple[str, float] | None = None
    ai_usage_question: _AIUsageQuestion | None = None
    read_generation: int = 0


@dataclass
class Pending:
    owner: tuple[str, str]
    steps: list
    prompt: str
    created: float = field(default_factory=time.monotonic)
    result: dict | None = None
    running: bool = False
    history_id: str | None = None


@dataclass
class _ConfirmationProgress:
    results: list[dict] = field(default_factory=list)
    change_dispatched: bool = False


_conversations: OrderedDict[tuple[str, str], Conversation] = OrderedDict()
_pending: OrderedDict[str, Pending] = OrderedDict()
_CONFIRMATION_TTL_SECONDS = 600
_audit = VoiceDispatcher()
logger = get_module_logger(__name__)

_DNS_QUESTION_TTL_SECONDS = 300
_MEMORY_CONTEXT_TTL_SECONDS = 300
_ZONE_ADDRESS_QUESTION_TTL_SECONDS = 300
_ALL_ZONE_ADDRESS_SCOPE = re.compile(
    r"\b(?:strefy (?:maja|mialy)|maja (?:wszystkie )?strefy|(?:wszystkich )?stref|"
    r"(?:we wszystkich|w poszczegolnych|w kazdej|wedlug) stref\w*|"
    r"(?:all |each |the )?zones|(?:per|every|each) zone|zone (?:ip |ipv[46] )?addresses)\b"
)
_ZONE_ADDRESS_TERMS = re.compile(
    r"\b(?:adres\w*|ip|address\w*|podsie\w*|subnets?|bram\w*|gateways?)\b"
)
_ZONE_ADDRESS_TYPES: dict[str, re.Pattern[str]] = {
    "subnets": re.compile(r"\b(?:podsie\w*|subnets?)\b"),
    "gateways": re.compile(r"\b(?:bram\w*|gateways?)\b"),
    "devices": re.compile(r"\b(?:urzadzen\w*|devices?|clients?|klient\w*)\b"),
}
_ZONE_BRIDGE_ADDRESS_TERMS = re.compile(r"\b(?:most\w*|bridges?)\b")
_ZONE_LIVE_ADDRESS_TERMS = re.compile(
    r"\b(?:faktyczn\w*|rzeczywisc\w*|przypisan\w*|actually|assigned|live|bound)\b"
)
_ZONE_ROUTER_TERMS = re.compile(r"\b(?:router\w*|ruter\w*)\b")
_ZONE_ADDRESS_CHOICES = {
    "podsieci": "subnets",
    "subnets": "subnets",
    "bramy": "gateways",
    "gateways": "gateways",
    "adresy bram": "gateways",
    "gateway addresses": "gateways",
    "adresy na mostach": "assigned",
    "adresy routera": "assigned",
    "bridge addresses": "assigned",
    "router addresses": "assigned",
    "urzadzenia": "devices",
    "devices": "devices",
    "adresy urzadzen": "devices",
    "device addresses": "devices",
}
_MEMORY_STATUS_OPERATIONS = frozenset(
    {"get_router_memory_status", "get_redis_memory_status"}
)
_MEMORY_FOLLOWUPS = re.compile(
    r"(?:a(?: co z)?|and|what about) (?:the )?"
    r"(?:(?P<redis>redis(?:em| memory)?|pamiec redis)|ram(?: em)?|router ram|pamiec operacyjna)"
)
_DNS_FILTER_FOLLOWUPS = frozenset(
    {
        "czy filtr juz wrocil",
        "czy filtr wrocil",
        "czy filtr znow dziala",
        "is the filter back",
        "is the filter back now",
        "is the filter working again",
    }
)
_DNS_FILTER_STATUS_OPERATIONS = frozenset(
    {"get_dns_watchdog_incident", "get_dns_watchdog_status", "get_dns_policy_path"}
)
_READS_WITHOUT_INVENTORY = frozenset(
    {
        "get_current_admin_identity",
        "get_my_voice_history_summary",
        "get_port_vlan",
        "get_managed_switch_port",
        "list_zones",
        "list_policies",
        "list_internet_rules",
        "list_users",
        "list_household_members",
    }
)
_FORWARDING_QUESTION_TTL_SECONDS = 300
_ROUTE_SOURCE_TTL_SECONDS = 300
_DEVICE_DIAGNOSTIC_TTL_SECONDS = 300
_MODEL_DEVICE_FOLLOWUP = re.compile(
    r"\b(?:jego|jej|tego urzadzenia|tego telefonu|tego komputera|tej drukarki|"
    r"its|that device|this device|that phone|that computer|that printer)\b"
)
_MODEL_DEVICE_PAIR_READS = frozenset(
    {
        "get_device_access",
        "get_device_pair_traffic",
        "get_mdns_device_path",
        "get_camera_recorder_path",
        "get_direct_print_path",
    }
)
_ADDRESS_CONTEXT_TTL_SECONDS = 300
_SERVICE_HEALTH_TTL_SECONDS = 300
_ServiceHealthOperation = Literal[
    "get_dns_runtime",
    "get_dhcp_runtime",
    "get_redis_health",
    "get_firewall_health",
    "get_wifi_health",
    "get_bridge_health",
    "get_router_health",
]
_SERVICE_HEALTH_NAMES: dict[str, _ServiceHealthOperation] = {
    "dns": "get_dns_runtime",
    "dhcp": "get_dhcp_runtime",
    "redis": "get_redis_health",
    "zapora": "get_firewall_health",
    "firewall": "get_firewall_health",
    "wi fi": "get_wifi_health",
    "wifi": "get_wifi_health",
    "mosty": "get_bridge_health",
    "network bridges": "get_bridge_health",
    "bridges": "get_bridge_health",
    "router": "get_router_health",
    "ruter": "get_router_health",
}
_SERVICE_HEALTH_OPERATIONS = frozenset(_SERVICE_HEALTH_NAMES.values()) | {
    "get_status",
    "get_internet_diagnostics",
}
_SERVICE_HEALTH_FOLLOWUP = re.compile(
    r"(?:a(?: co z)?|and(?: the)?|what about(?: the)?) (.+)"
)
_REQUEST_ADDRESS_METADATA_TIMEOUT = 0.8
_ADMIN_WAN_CONTEXT_TTL_SECONDS = 300
_ADMIN_WAN_OPERATIONS = frozenset(
    {
        "get_admin_wan_listener_status",
        "get_admin_wan_input_status",
        "get_admin_wan_access_status",
    }
)
_WIFI_CONTEXT_TTL_SECONDS = 300
_BACKUP_CONTEXT_TTL_SECONDS = 300
_ZONE_INVENTORY_CONTEXT_TTL_SECONDS = 300
_ANOMALY_ALERT_CONTEXT_TTL_SECONDS = 300
_IPS_HISTORY_CONTEXT_TTL_SECONDS = 300
_ZONE_INVENTORY_OPERATIONS = {
    "list_zones",
    "list_zone_devices",
    "get_zone_labels",
}
_MODEL_SCOPED_ACCOUNT_READS = frozenset(
    {
        "get_scoped_ai_access",
        "get_scoped_internet_pause",
        "get_scoped_dns_list_assignments",
    }
)
_MODEL_ROLE_READS = {"get_scoped_internet_pause", "get_scoped_dns_list_assignments"}
_UNSCOPED_DNS_ASSIGNMENT_READS = {
    "list_policies",
    "get_dns_list_assignments",
    "get_dns_named_lists",
    "get_dns_policy_assignments",
    "get_dns_policy_detail",
    "get_dns_policy_scope_assignments",
    "get_dns_policy_statistics",
    "get_dns_policy_path",
    "get_dns_protection",
    "get_dns_runtime",
    "get_dns_upstream_resolvers",
}
_MODEL_EFFECTIVE_DNS_SCOPE = re.compile(
    r"\b(?:effective|inherited|inherit\w*|truly applied|actually (?:apply|applies|used)|"
    r"faktyczn\w*|rzeczywisc\w*|odziedzicz\w*|dziedzicz\w*|wynikow\w*)\b"
)
_MODEL_OWN_ACCOUNT = re.compile(
    r"\b(?:my (?:own )?account|moje konto|mojego konta|mojemu kontu|moim koncie)\b"
)
_MODEL_NAMED_ZONE_READS = frozenset(
    {
        "get_zone_configuration",
        "get_zone_history",
        "get_zone_internet_access",
        "get_zone_tls_fingerprint_policy",
    }
)
_MODEL_OPTIONAL_ZONE_READS = frozenset(
    {
        "get_zone_online_devices",
        "get_online_device_list",
        "get_dhcp_pool_status",
        "get_dhcp_lease_duration",
        "get_dhcp_gateway_options",
    }
)
_MODEL_SCOPED_ZONE_READS = frozenset(
    {
        "get_scoped_ai_access",
        "get_scoped_internet_pause",
        "get_scoped_dns_list_assignments",
    }
)
_MODEL_GLOBAL_ZONE_READS = _ZONE_INVENTORY_OPERATIONS | {
    "get_zone_statistics",
    "get_online_device_count",
}
_MODEL_ZONE_DIRECTION = re.compile(
    r"\b(?:from|z|ze|od) (?P<source>.+?) (?:to|do) (?P<destination>.+)"
)
_ZONE_COUNT_FOLLOWUPS = {
    "a w kazdej",
    "and in each zone",
    "and in each",
    "a ile w kazdej",
    "ile w kazdej",
    "a ile urzadzen w kazdej",
    "ile urzadzen jest w kazdej",
    "a ile urzadzen jest w kazdej",
    "and how many in each",
    "how many in each",
    "how many are in each",
    "and how many devices in each",
    "how many devices are in each",
}
_ZONE_SCOPED_ONLINE_FOLLOWUPS = ONLINE_COUNT_SHORT_PROMPTS | {
    "a ile online",
    "a ile z nich jest online",
    "and how many are online",
    "how many of them are online",
}
_ZONE_ONLINE_FOLLOWUPS = _ZONE_SCOPED_ONLINE_FOLLOWUPS | {
    "a ile online w kazdej",
    "and how many online in each",
}
_PRESENCE_COUNT_FOLLOWUPS = {"a ile", "and how many"}
_PRESENCE_LIST_FOLLOWUPS = {"a ktore", "ktore z nich", "and which ones", "which ones"}
_PRESENCE_FOLLOWUPS = _PRESENCE_COUNT_FOLLOWUPS | _PRESENCE_LIST_FOLLOWUPS
_ZONE_ASSIGNED_FOLLOWUPS = {"a ile przypisanych", "and how many are assigned"}
_ZONE_FOLLOWUPS = (
    _ZONE_COUNT_FOLLOWUPS
    | _ZONE_ONLINE_FOLLOWUPS
    | _ZONE_ASSIGNED_FOLLOWUPS
    | _PRESENCE_FOLLOWUPS
)
_AI_USAGE_CONTEXT_TTL_SECONDS = 300
_BACKUP_LOCAL_OPERATIONS = {"get_backup_status", "get_local_backup_storage"}
_BACKUP_TOPIC_OPERATIONS = _BACKUP_LOCAL_OPERATIONS | {
    "get_offsite_backup_status",
    "get_backup_destinations",
}
_STORAGE_TOPIC_OPERATIONS = {
    "get_router_storage_status",
    "get_boot_archive_staging",
}
_UPDATE_STORAGE_OUTCOMES = {"apply_space_blocked", "boot_archive_space_blocked"}
_UPDATE_STORAGE_CHECKS = {"get_boot_archive_staging", "get_update_download_space"}
_PANEL_LOCATION_TTL_SECONDS = 300
_SPACE_SHORTFALL_FOLLOWUPS = {
    "ile brakuje",
    "a ile brakuje",
    "ile miejsca brakuje",
    "a ile miejsca brakuje",
    "how much is missing",
    "how much space is missing",
    "how much more space do i need",
    "and how much more space",
}
_STORAGE_BACKUP_FOLLOWUPS = {
    "a kopie",
    "a kopie bazy",
    "a kopie zapasowe",
    "and backups",
    "and database backups",
    "what about backups",
}
_BOOT_STAGING_FOLLOWUPS = {
    "a miejsce na zapis ustawien",
    "and boot archive space",
    "what about boot archive space",
}
_SHORT_BOOT_STAGING_FOLLOWUP = "a miejsce na zapis"
_BACKUP_STORAGE_FOLLOWUPS = {
    "a ile miejsca",
    "a ile miejsca zajmuja",
    "a retencja",
    "and how much space",
    "how much space do they use",
    "and the retention",
    "what about retention",
}
_BACKUP_OFFSITE_FOLLOWUPS = {
    "a poza routerem",
    "a kopie poza routerem",
    "and offsite",
    "and off site",
    "what about offsite",
    "what about off site",
}
_BACKUP_AND_STORAGE_FOLLOWUPS = (
    _BACKUP_STORAGE_FOLLOWUPS
    | _BACKUP_OFFSITE_FOLLOWUPS
    | _STORAGE_BACKUP_FOLLOWUPS
    | _BOOT_STAGING_FOLLOWUPS
    | _SPACE_SHORTFALL_FOLLOWUPS
    | {_SHORT_BOOT_STAGING_FOLLOWUP}
)
_AI_USAGE_FOLLOWUPS = {
    **dict.fromkeys(("a dzis", "a dzisiaj", "and today", "what about today"), "today"),
    **dict.fromkeys(
        (
            "a w ostatnich 7 dniach",
            "a z ostatnich 7 dni",
            "a przez ostatnie 7 dni",
            "a w ciagu ostatnich 7 dni",
            "and the last 7 days",
            "and over the last 7 days",
            "what about the last 7 days",
        ),
        "week",
    ),
}
_LAST_24_HOURS_FOLLOWUPS = {
    "a w ostatnich 24 godzinach",
    "a z ostatnich 24 godzin",
    "and the last 24 hours",
    "what about the last 24 hours",
}
_PACKAGE_CONTEXT_TTL_SECONDS = 300
_PACKAGE_FOLLOWUPS: dict[
    str, Literal["get_vulnerability_status", "get_installed_software"]
] = {
    **dict.fromkeys(
        (
            "a czy jest podatny",
            "a czy jest podatna",
            "czy jest podatny",
            "czy jest podatna",
            "czy ten pakiet jest podatny",
            "a jakie ma podatnosci",
            "a jakie podatnosci",
            "a czy ma jakies podatnosci",
            "a jakie cve",
            "is it vulnerable",
            "and is it vulnerable",
            "does it have any known vulnerabilities",
            "what vulnerabilities does it have",
            "what about its vulnerabilities",
        ),
        "get_vulnerability_status",
    ),
    **dict.fromkeys(
        (
            "a jaka wersja",
            "jaka wersje tego pakietu mam",
            "jaka wersja tego pakietu jest zainstalowana",
            "which version of that package is installed",
            "what version is it",
            "and which version",
        ),
        "get_installed_software",
    ),
}
_THREAT_IP_TARGET_TTL_SECONDS = 300
_THREAT_IP_READS = {
    "get_threat_ip_status",
    "get_threat_ip_sources",
    "get_threat_ip_history",
    "get_threat_connection_history",
}
_THREAT_IP_FOLLOWUPS: dict[
    str, Literal["get_threat_ip_sources", "get_threat_ip_history"]
] = {
    "z ktorej listy pochodzi ten adres": "get_threat_ip_sources",
    "z ktorej listy zagrozen pochodzi ten adres": "get_threat_ip_sources",
    "z ktorej listy pochodzi to ip": "get_threat_ip_sources",
    "ktora lista zagrozen zawiera ten adres": "get_threat_ip_sources",
    "which feed listed this address": "get_threat_ip_sources",
    "which threat feed lists this ip": "get_threat_ip_sources",
    "which threat feed listed this address": "get_threat_ip_sources",
    "which list did this address come from": "get_threat_ip_sources",
    "czy router blokowal ruch do tego adresu": "get_threat_ip_history",
    "czy router blokowal polaczenia do tego adresu": "get_threat_ip_history",
    "czy zapora blokowala polaczenia do tego adresu": "get_threat_ip_history",
    "did the router block connections to this address": "get_threat_ip_history",
    "did the firewall block traffic to this address": "get_threat_ip_history",
}
_WAN_ADDRESS_FOLLOWUPS = {
    "wan",
    "a wan",
    "a na wan",
    "a na wanie",
    "jaki jest wan",
    "and wan",
    "and the wan",
    "what about wan",
    "what about the wan",
}
_LAN_ADDRESS_FOLLOWUPS = {
    "a lan",
    "a w lan",
    "a na lan",
    "a w lan ie",
    "a w lanie",
    "and lan",
    "what about the lan",
    "what about lan",
    "and on lan",
}
_OWN_ADDRESS_FOLLOWUPS = {"a moj", "a moje", "and mine", "what about mine"}
_ADDRESS_CHANGE_FOLLOWUPS = {
    "a czemu ten adres sie zmienia",
    "a dlaczego ten adres sie zmienia",
    "czemu ten adres sie zmienia",
    "dlaczego ten adres sie zmienia",
    "and why does this address change",
    "why does that address change",
    "why does this address change",
    "why does this ip change",
}
_ROUTER_ADDRESS_WITHOUT_SCOPE = re.compile(
    r"(?:(?:jaki(?: jest)?|pokaz(?: mi)?|podaj(?: mi)?|sprawdz) )?"
    r"(?:adres(?: ip)?|ip) (?:routera|rutera)"
    r"|(?:(?:what is|what s|show(?: me)?|check) )?(?:(?:the |my |our )?router(?: s)? )"
    r"(?:ip(?: address)?|address)"
)
_WAN_PUBLIC_ADDRESS_WITHOUT_SCOPE = re.compile(
    r"(?:(?:jaki jest|podaj|pokaz) )?zewnetrzny (?:adres ip|ip) (?:na )?wan(?: ?ie)?"
    r"|(?:(?:what is|what s|whats|show(?: me)?|check) )?(?:the |my |our )?"
    r"external (?:ip(?:v4)?(?: address)?|address) on (?:the )?wan"
)
_WAN_GATEWAY_FOLLOWUPS = {
    "a brama",
    "a brama domyslna",
    "and the gateway",
    "what about the gateway",
}
_BOTH_WAN_FAMILIES = {"oba", "obie", "obydwa", "obydwie", "both", "both families"}
_BOTH_WAN_GATEWAYS = {"a obie bramy", "and both gateways", "what about both gateways"}
_WAN_FAMILY_FOLLOWUP = re.compile(
    r"(?:a (?:co z )?(?:(?P<pl>adres|brama) )?ipv(?P<pl_version>[46])"
    r"|(?:and|what about) (?:the )?ipv(?P<en_version>[46])(?: (?P<en>address|gateway))?)"
)
_WAN_IPV6_REFERENCE = re.compile(
    r"(?:a )?(?:jaki jest )?(?:jego|jej) (?:adres )?ipv6"
    r"|(?:and )?(?:what about )?its ipv6(?: address)?"
)
_WAN_IPV4_VISIBILITY_FOLLOWUPS: dict[
    str, Literal["get_public_ipv4", "get_egress_ipv4"]
] = {
    "a publiczny": "get_public_ipv4",
    "czy jest publiczny": "get_public_ipv4",
    "czy ten adres jest publiczny": "get_public_ipv4",
    "is it public": "get_public_ipv4",
    "is that address public": "get_public_ipv4",
    "a z zewnatrz": "get_egress_ipv4",
    "a z internetu": "get_egress_ipv4",
    "a od strony internetu": "get_egress_ipv4",
    "and from outside": "get_egress_ipv4",
    "and from the internet": "get_egress_ipv4",
    "what about from the internet": "get_egress_ipv4",
    "what about from outside": "get_egress_ipv4",
}
_WAN_ADDRESS_OPERATIONS: dict[str, Literal[4, 6]] = {
    "get_wan_address": 4,
    "get_wan_ipv6_address": 6,
    "get_wan_ipv4_gateway": 4,
    "get_wan_ipv6_gateway": 6,
    "get_public_ipv4": 4,
    "get_wan_ipv4_subnet": 4,
    "get_wan_dhcp_lease": 4,
}
_WanDetailOperation = Literal[
    "get_wan_ipv4_subnet",
    "get_wan_dhcp_lease",
    "get_wan_interface_mtu",
    "get_wan_connection_status",
    "get_wan_packet_status",
    "get_wan_live_traffic",
]
_WAN_DETAIL_FOLLOWUPS: dict[str, _WanDetailOperation] = {
    "a maska": "get_wan_ipv4_subnet",
    "a maska podsieci": "get_wan_ipv4_subnet",
    "and the subnet mask": "get_wan_ipv4_subnet",
    "what about the subnet mask": "get_wan_ipv4_subnet",
    "a dzierzawa dhcp": "get_wan_dhcp_lease",
    "and the dhcp lease": "get_wan_dhcp_lease",
    "what about the dhcp lease": "get_wan_dhcp_lease",
    "a mtu": "get_wan_interface_mtu",
    "and the mtu": "get_wan_interface_mtu",
    "what about the mtu": "get_wan_interface_mtu",
    "a predkosc lacza": "get_wan_connection_status",
    "and the link speed": "get_wan_connection_status",
    "what about the link speed": "get_wan_connection_status",
    "a bledy pakietow": "get_wan_packet_status",
    "and the packet errors": "get_wan_packet_status",
    "what about the packet errors": "get_wan_packet_status",
    "a ruch na laczu": "get_wan_live_traffic",
    "and the link traffic": "get_wan_live_traffic",
    "what about the link traffic": "get_wan_live_traffic",
}
_WAN_LINK_OPERATIONS = {
    "get_wan_interface_mtu",
    "get_wan_connection_status",
    "get_wan_packet_status",
    "get_wan_live_traffic",
}
_WIFI_FOLLOWUPS: dict[
    str,
    Literal[
        "get_wifi_radio",
        "get_wifi_clients",
        "get_wifi_security",
        "get_wifi_pmf",
        "get_wifi_status",
        "get_wifi_ssid_visibility",
        "get_wifi_transmit_power",
        "get_wifi_regulatory",
    ],
] = {
    "a kanal": "get_wifi_radio",
    "a szerokosc kanalu": "get_wifi_radio",
    "and the channel": "get_wifi_radio",
    "what about the channel": "get_wifi_radio",
    "and the channel width": "get_wifi_radio",
    "ilu klientow": "get_wifi_clients",
    "a ilu klientow": "get_wifi_clients",
    "a liczba klientow": "get_wifi_clients",
    "a kto jest polaczony": "get_wifi_clients",
    "and how many clients": "get_wifi_clients",
    "and the client count": "get_wifi_clients",
    "and who is connected": "get_wifi_clients",
    "a zabezpieczenia wi fi": "get_wifi_security",
    "and the wi fi security": "get_wifi_security",
    "a pmf": "get_wifi_pmf",
    "and pmf": "get_wifi_pmf",
    "what about pmf": "get_wifi_pmf",
    "a ssid": "get_wifi_status",
    "a nazwa sieci": "get_wifi_status",
    "and the ssid": "get_wifi_status",
    "and the network name": "get_wifi_status",
    "a widocznosc ssid": "get_wifi_ssid_visibility",
    "and ssid visibility": "get_wifi_ssid_visibility",
    "a moc nadawania": "get_wifi_transmit_power",
    "and the transmit power": "get_wifi_transmit_power",
    "a kraj wi fi": "get_wifi_regulatory",
    "and the wi fi country": "get_wifi_regulatory",
}
_WIFI_TOPIC_OPERATIONS = frozenset(_WIFI_FOLLOWUPS.values()) | {
    "get_wifi_health",
    "get_wifi_client_isolation",
    "get_wifi_client_limits",
}
_DEVICE_WIFI_VIEWS = {"wifi_link", "wifi_security"}
_DEVICE_WIFI_FOLLOWUPS: dict[str, Literal["wifi_link", "wifi_security"]] = {
    "a sygnal": "wifi_link",
    "a jego sygnal": "wifi_link",
    "a jej sygnal": "wifi_link",
    "a sygnal wi fi": "wifi_link",
    "and the signal": "wifi_link",
    "what about its wi fi signal": "wifi_link",
    "and its signal": "wifi_link",
    "a szybkosc polaczenia wi fi": "wifi_link",
    "and its wi fi link rate": "wifi_link",
    "a zabezpieczenia wi fi": "wifi_security",
    "and the wi fi security": "wifi_security",
    "a jego szyfr wi fi": "wifi_security",
    "and its wi fi cipher": "wifi_security",
    "a pmf": "wifi_security",
    "and pmf": "wifi_security",
    "what about pmf": "wifi_security",
}
_CRITICAL_REQUEST = re.compile(
    r"\b(?:zresetuj|resetuj|reset|(?:z)?restart\w*|reboot|shutdown|poweroff|firmware|ssh|sudo|doas|"
    r"shell|bash|powershell|factory|fabryczn\w*|hasl\w*|password\w*|credentials?)\b"
    r"|\b(?:wylacz|uruchom ponownie)\b.*\b(?:router\w*|ruter\w*|system)\b"
    r"|\b(?:rola|role|roles|uprawnien\w*|privileg\w*)\b.*\badmin\w*\b"
    r"|\b(?:grant|assign|add|give|set)\b.*\badmin(?:istrator)? (?:roles?|permissions?|privileges?)\b"
    r"|\b(?:zatwierdz|zaakceptuj|odrzuc|zaufaj)\b.*\bklucz\w*\b.*\baktualizac\w*\b"
    r"|\b(?:approve|accept|confirm|reject|trust)\b.*\b(?:release|update) signing keys?\b"
    r"|(?:__import__|os\.system|subprocess|eval\s*\(|exec\s*\()"
)
_READ_REQUEST = re.compile(
    r"^(?:(?:czy )?(?:mozesz|moglbys|moglabys)|(?:can|could|would) you|please|prosze)?\s*"
    r"(?:pokaz|podaj|wyswietl|wymien\w*|sprawdz|czy|jak\w*|ile|gdzie|ktor\w*|list|show|check|what|where|which|who|when|why|how|is|are|was|does|did|has|have)\b"
)
_CHANGE_REQUEST = re.compile(
    r"\b(?:zrob\w*|przenies\w*|zmien\w*|ustaw\w*|utworz\w*|stworz\w*|dodaj\w*|usun\w*|"
    r"przypisz\w*|zablokuj\w*|odblokuj\w*|wstrzymaj\w*|przywroc\w*|wlacz\w*|wylacz\w*|"
    r"move|rename|set|create|add|delete|remove|assign|block|unblock|pause|resume|restore|"
    r"enable|disable|authorize|apply|change)\b"
)
_READ_CLAUSE = re.compile(
    r"\b(?:pokaz|podaj|wyswietl|wymien\w*|sprawdz|list|show|check)\b"
)
_READ_QUESTION = re.compile(
    r"\b(?:what|which|where|when|whose|how (?:many|much|long)|jak(?:i|a|ie|im|iego| dlugo)|ktore|czyje|gdzie|kiedy|ile)\b"
    r"|^(?:tell me|powiedz mi|potrzebuje|interesuje mnie)\b"
)
_NEGATION = re.compile(r"\b(?:nie|not|never|dont|don t)\b")


def read_only_request(prompt):
    text = normalized(prompt)
    return bool(
        simple_read_request(prompt) is not None
        or (
            (_READ_REQUEST.search(text) or _READ_QUESTION.search(text))
            and not _CHANGE_REQUEST.search(text)
        )
        or (_NEGATION.search(text) and _READ_CLAUSE.search(text))
    )


def _known_protected_topic(prompt: str, text: str) -> bool:
    if (
        protected_topic_status_request(text)
        or knowledge.is_credential_disclosure_question(text)
        or knowledge.matches_prompt(prompt)
        or panel_guide.destination_for_prompt(prompt) is not None
    ):
        return True
    direct = quick_plan_request(prompt, "")
    return (
        isinstance(direct, RoutineCommand) and direct.operation == "get_account_roles"
    )


def is_critical_request(prompt: str) -> bool:
    text = normalized(prompt)
    if not (
        _CRITICAL_REQUEST.search(text) or _CRITICAL_REQUEST.search(prompt.casefold())
    ):
        return False
    if _known_protected_topic(prompt, text):
        return False
    candidate = polite_prompt_candidate(prompt)
    return candidate is None or not _known_protected_topic(
        candidate, normalized(candidate)
    )


def _allows_protected_clause(text: str, steps: tuple[RoutineCommand, ...]) -> bool:
    folded = normalized(text)
    if _CRITICAL_REQUEST.search(folded) or _CRITICAL_REQUEST.search(text.casefold()):
        return protected_topic_status_request(folded) and all(
            step.operation in READ_OPERATIONS for step in steps
        )
    return True


def protected_compound_plan(prompt: str, username: str) -> RoutinePlan | None:
    candidate = quick_plan_request(
        prompt, username, check_clause=_allows_protected_clause
    )
    return candidate if isinstance(candidate, RoutinePlan) and candidate.steps else None


def _active_route_source(state: Conversation | None) -> _RouteSourceRequest | None:
    request = state.route_source_request if state is not None else None
    if (
        request is not None
        and time.monotonic() - request.asked_at < _ROUTE_SOURCE_TTL_SECONDS
    ):
        return request
    return None


def _active_device_diagnostic(
    state: Conversation | None,
) -> _DeviceDiagnosticRequest | None:
    context = state.device_diagnostic_request if state is not None else None
    if (
        context is not None
        and time.monotonic() - context.asked_at < _DEVICE_DIAGNOSTIC_TTL_SECONDS
    ):
        return context
    return None


def _active_dns_question(state: Conversation | None) -> _DnsQuestion | None:
    previous = state.dns_request if state is not None else None
    if previous and time.monotonic() - previous.observed_at < _DNS_QUESTION_TTL_SECONDS:
        return previous
    return None


def _pending_diagnostic_domain(
    state: Conversation | None, prompt: str
) -> tuple[DeviceView, str] | None:
    pending = state.diagnostic_domain_request if state is not None else None
    if (
        pending is not None
        and time.monotonic() - pending.asked_at < _DNS_QUESTION_TTL_SECONDS
        and (domain := browser_domain_reply(prompt)) is not None
    ):
        return pending.view, domain
    return None


def _dns_followup(prompt: str, state: Conversation | None) -> RoutineCommand | None:
    previous = _active_dns_question(state)
    if previous:
        return dns_followup_request(prompt, previous.domain, preview=previous.preview)
    return dns_followup_request(prompt, None)


def _active_address_context(state: Conversation | None) -> _AddressContext | None:
    context = state.address_context if state is not None else None
    if (
        context is not None
        and time.monotonic() - context.observed_at < _ADDRESS_CONTEXT_TTL_SECONDS
    ):
        return context
    return None


def _address_followup(text: str, state: Conversation | None) -> (
    Literal[
        "get_device",
        "get_wan_address",
        "get_router_lan_ipv4",
        "get_router_lan_ipv6",
        "get_wan_ipv6_address",
        "get_wan_ipv4_gateway",
        "get_wan_ipv6_gateway",
        "get_public_ipv4",
        "get_egress_ipv4",
        "get_egress_ipv6",
    ]
    | _WanDetailOperation
    | None
):
    context = _active_address_context(state)
    if context is None:
        return None
    if text in _OWN_ADDRESS_FOLLOWUPS and not (context.gateway or context.link_only):
        return "get_device"
    if text in _WAN_ADDRESS_FOLLOWUPS and context.version is not None:
        return "get_wan_ipv6_address" if context.version == 6 else "get_wan_address"
    if text in _LAN_ADDRESS_FOLLOWUPS:
        return "get_router_lan_ipv6" if context.version == 6 else "get_router_lan_ipv4"
    if context.scope not in {"lan", "wan"}:
        return None
    if (context.version is None or context.scope == "lan") and text in {"ipv4", "ipv6"}:
        text = f"and {text}"
    if family := _WAN_FAMILY_FOLLOWUP.fullmatch(text):
        ipv6 = (family["pl_version"] or family["en_version"]) == "6"
        subject = family["pl"] or family["en"]
        gateway = (
            context.gateway if subject is None else subject in {"brama", "gateway"}
        )
        if context.scope == "lan":
            if gateway:
                return None
            return "get_router_lan_ipv6" if ipv6 else "get_router_lan_ipv4"
        if gateway:
            return "get_wan_ipv6_gateway" if ipv6 else "get_wan_ipv4_gateway"
        return "get_wan_ipv6_address" if ipv6 else "get_wan_address"
    if context.scope != "wan":
        return None
    if detail := _WAN_DETAIL_FOLLOWUPS.get(text):
        if detail in _WAN_LINK_OPERATIONS or context.version == 4:
            return detail
        return None
    if _WAN_IPV6_REFERENCE.fullmatch(text):
        return "get_wan_ipv6_gateway" if context.gateway else "get_wan_ipv6_address"
    if text in _WAN_GATEWAY_FOLLOWUPS and context.version is not None:
        return (
            "get_wan_ipv6_gateway" if context.version == 6 else "get_wan_ipv4_gateway"
        )
    if not (context.gateway or context.link_only):
        visibility = _WAN_IPV4_VISIBILITY_FOLLOWUPS.get(text)
        if context.version == 6 and visibility == "get_egress_ipv4":
            return "get_egress_ipv6"
        if context.version == 4:
            return visibility
    return None


def _has_recent_dns_filter_topic(state: Conversation | None) -> bool:
    seen_at = state.dns_filter_seen_at if state is not None else None
    return (
        seen_at is not None and time.monotonic() - seen_at < _DNS_QUESTION_TTL_SECONDS
    )


def _admin_wan_followup(text: str, state: Conversation | None) -> bool:
    seen_at = state.admin_wan_seen_at if state is not None else None
    return (
        _WAN_IPV4_VISIBILITY_FOLLOWUPS.get(text) == "get_egress_ipv4"
        and seen_at is not None
        and time.monotonic() - seen_at < _ADMIN_WAN_CONTEXT_TTL_SECONDS
    )


def _has_recent_wifi_topic(state: Conversation | None) -> bool:
    seen_at = state.wifi_seen_at if state is not None else None
    return (
        seen_at is not None and time.monotonic() - seen_at < _WIFI_CONTEXT_TTL_SECONDS
    )


def _active_device_wifi(state: Conversation | None) -> _DeviceDiagnosticRequest | None:
    context = _active_device_diagnostic(state)
    return context if context is not None and context.wifi else None


def _backup_followup(text: str, state: Conversation | None) -> (
    Literal[
        "get_local_backup_storage",
        "get_offsite_backup_status",
        "get_boot_archive_staging",
        "get_update_download_space",
        "get_update_outcome",
        "update_storage_checks",
    ]
    | None
):
    question = state.backup_question if state is not None else None
    if question is None:
        return None
    operation, asked_at = question
    if time.monotonic() - asked_at >= _BACKUP_CONTEXT_TTL_SECONDS:
        return None
    if text in _SPACE_SHORTFALL_FOLLOWUPS:
        if operation == "update_storage_checks":
            return "update_storage_checks"
        if operation == "get_boot_archive_staging":
            return "get_boot_archive_staging"
        if operation == "get_update_download_space":
            return "get_update_download_space"
        if operation == "get_update_outcome":
            return "get_update_outcome"
    if text in _BACKUP_OFFSITE_FOLLOWUPS and operation in _BACKUP_TOPIC_OPERATIONS:
        return "get_offsite_backup_status"
    if text in _BACKUP_STORAGE_FOLLOWUPS and operation in _BACKUP_LOCAL_OPERATIONS:
        return "get_local_backup_storage"
    if text in _STORAGE_BACKUP_FOLLOWUPS and operation in _STORAGE_TOPIC_OPERATIONS:
        return "get_local_backup_storage"
    if text in _BOOT_STAGING_FOLLOWUPS and (
        operation in _STORAGE_TOPIC_OPERATIONS or operation in _BACKUP_LOCAL_OPERATIONS
    ):
        return "get_boot_archive_staging"
    if text == _SHORT_BOOT_STAGING_FOLLOWUP and operation in _STORAGE_TOPIC_OPERATIONS:
        return "get_boot_archive_staging"
    return None


def _zone_count_observation(
    operation: str,
    observed_at: float,
    success: bool,
    *,
    requested_zone: str | None = None,
    resolved_zone: object = None,
) -> _ZoneCountQuestion | None:
    if operation in {
        "get_zone_online_devices",
        "get_online_device_count",
        "get_online_device_list",
    }:
        if requested_zone is None:
            return _ZoneCountQuestion("get_zone_online_devices", observed_at)
        if success and isinstance(resolved_zone, str) and resolved_zone:
            return _ZoneCountQuestion(
                "get_zone_online_devices", observed_at, resolved_zone
            )
        return None
    if operation == "get_zone_statistics" or (
        operation in _ZONE_INVENTORY_OPERATIONS and success
    ):
        return _ZoneCountQuestion("get_zone_statistics", observed_at)
    return None


def _zone_count_followup(
    text: str, state: Conversation | None
) -> RoutineCommand | None:
    question = state.zone_count_question if state is not None else None
    if question is None:
        return None
    if time.monotonic() - question.asked_at >= _ZONE_INVENTORY_CONTEXT_TTL_SECONDS:
        return None
    if text in _PRESENCE_FOLLOWUPS:
        if question.operation != "get_zone_online_devices":
            return None
        if text in _PRESENCE_LIST_FOLLOWUPS:
            return RoutineCommand(
                operation="get_online_device_list", target=question.zone_id
            )
        if question.zone_id is None:
            return RoutineCommand(operation="get_online_device_count")
        return RoutineCommand(
            operation="get_zone_online_devices", target=question.zone_id
        )
    if text in _ZONE_ONLINE_FOLLOWUPS:
        zone_id = question.zone_id if text in _ZONE_SCOPED_ONLINE_FOLLOWUPS else None
        return RoutineCommand(operation="get_zone_online_devices", target=zone_id)
    if text in _ZONE_ASSIGNED_FOLLOWUPS:
        return RoutineCommand(operation="get_zone_statistics")
    return (
        RoutineCommand(operation=question.operation)
        if text in _ZONE_COUNT_FOLLOWUPS
        else None
    )


def _anomaly_alert_observation(
    operation: str, observed_at: float
) -> tuple[_AnomalyAlertOperation, float] | None:
    if operation == "get_anomaly_alerts":
        return "get_anomaly_alerts", observed_at
    if operation == "get_security_anomaly_alerts":
        return "get_security_anomaly_alerts", observed_at
    return None


def _active_anomaly_alert_scope(
    state: Conversation | None,
) -> _AnomalyAlertOperation | None:
    question = state.anomaly_alert_question if state is not None else None
    if question is None:
        return None
    operation, asked_at = question
    if time.monotonic() - asked_at < _ANOMALY_ALERT_CONTEXT_TTL_SECONDS:
        return operation
    return None


def _service_health_followup(text: str) -> _ServiceHealthOperation | None:
    match = _SERVICE_HEALTH_FOLLOWUP.fullmatch(text)
    return _SERVICE_HEALTH_NAMES.get(match[1]) if match is not None else None


def _has_recent_service_health_topic(state: Conversation | None) -> bool:
    seen_at = state.service_health_seen_at if state is not None else None
    return (
        seen_at is not None and time.monotonic() - seen_at < _SERVICE_HEALTH_TTL_SECONDS
    )


def _has_recent_memory_status(state: Conversation | None) -> bool:
    seen_at = state.memory_status_seen_at if state is not None else None
    return (
        seen_at is not None and time.monotonic() - seen_at < _MEMORY_CONTEXT_TTL_SECONDS
    )


def _asks_for_all_zone_addresses(prompt: str, text: str) -> bool:
    return bool(
        _ALL_ZONE_ADDRESS_SCOPE.search(text)
        and _ZONE_ADDRESS_TERMS.search(text)
        and (
            read_only_request(prompt)
            or (_ZONE_ADDRESS_TERMS.match(text) and not _CHANGE_REQUEST.search(text))
        )
        and not has_clause_boundary(prompt)
        and not re.search(r"\b(?:public\w*|zewnetrzn\w*|wan)\b", text)
    )


def _zone_address_route(
    prompt: str, text: str, state: Conversation | None
) -> RoutineCommand | None:
    asked_at = state.zone_address_question_at if state is not None else None
    choice = _ZONE_ADDRESS_CHOICES.get(text)
    if choice is not None:
        if (
            asked_at is None
            or time.monotonic() - asked_at >= _ZONE_ADDRESS_QUESTION_TTL_SECONDS
        ):
            return None
    elif _asks_for_all_zone_addresses(prompt, text):
        choices = [
            kind
            for kind, pattern in _ZONE_ADDRESS_TYPES.items()
            if pattern.search(text)
        ]
        if (not choices or choices == ["gateways"]) and (
            _ZONE_BRIDGE_ADDRESS_TERMS.search(text)
            or (
                _ZONE_LIVE_ADDRESS_TERMS.search(text)
                and (choices or _ZONE_ROUTER_TERMS.search(text))
            )
        ):
            return RoutineCommand(operation="list_zones", target="assigned")
        if len(choices) != 1:
            return None
        choice = choices[0]
    else:
        return None
    if choice == "devices":
        return RoutineCommand(operation="list_zone_devices")
    return RoutineCommand(operation="list_zones", target=choice)


_DNS_ASSIGNMENT_SCOPE_REPLY: dict[str, Literal["zone", "device", "user", "role"]] = {
    "strefa": "zone",
    "zone": "zone",
    "urzadzenie": "device",
    "device": "device",
    "konto": "user",
    "account": "user",
    "rola": "role",
    "role": "role",
}


def _dns_assignment_scope_reply(
    text: str, state: Conversation | None
) -> RoutineCommand | None:
    pending = state.dns_assignment_question if state is not None else None
    scope = _DNS_ASSIGNMENT_SCOPE_REPLY.get(text)
    if pending and scope and time.monotonic() - pending[1] < _DNS_QUESTION_TTL_SECONDS:
        return RoutineCommand(
            operation="get_scoped_dns_list_assignments", scope=scope, target=pending[0]
        )
    return None


def direct_request(prompt, username, identifier):
    state = _conversations.get((username, str(identifier)))
    text = normalized(prompt)
    if route := _dns_assignment_scope_reply(text, state):
        return route
    if route := _zone_address_route(prompt, text, state):
        return route
    if (memory := _MEMORY_FOLLOWUPS.fullmatch(text)) and _has_recent_memory_status(
        state
    ):
        return RoutineCommand(
            operation=(
                "get_redis_memory_status"
                if memory["redis"]
                else "get_router_memory_status"
            )
        )
    if (level := anomaly_severity_followup(text)) and (
        alert_operation := _active_anomaly_alert_scope(state)
    ):
        return RoutineCommand(operation=alert_operation, target=level)
    if zone_followup := _zone_count_followup(text, state):
        return zone_followup
    if backup_operation := _backup_followup(text, state):
        if backup_operation == "update_storage_checks":
            return RoutinePlan(steps=list(update_storage_read_pair()))
        return RoutineCommand(operation=backup_operation)
    if text in _DNS_FILTER_FOLLOWUPS:
        if _has_recent_dns_filter_topic(state):
            return RoutineCommand(operation="get_dns_policy_path")
        return None
    if wifi_view := _DEVICE_WIFI_FOLLOWUPS.get(text):
        if context := _active_device_wifi(state):
            return _DeviceDiagnosticPlan(
                context=context,
                steps=[
                    RoutineCommand(
                        operation="get_device",
                        target=context.device_id,
                        device_view=wifi_view,
                    )
                ],
            )
    if wifi_operation := _WIFI_FOLLOWUPS.get(text):
        if _has_recent_wifi_topic(state):
            return RoutineCommand(operation=wifi_operation)
        return None
    if threat_operation := _THREAT_IP_FOLLOWUPS.get(text):
        target = _active_threat_ip_target(state)
        if target is not None:
            return RoutineCommand(operation=threat_operation, target=target)
        return None
    if package_operation := _PACKAGE_FOLLOWUPS.get(text):
        target = _active_package_target(state)
        if target is not None:
            return RoutineCommand(operation=package_operation, target=target)
        return None
    if ips_period := _ips_history_followup(text, state):
        return RoutineCommand(operation="get_ips_drop_history", target=ips_period)
    if period := _AI_USAGE_FOLLOWUPS.get(text):
        context = _active_ai_usage_question(state)
        if context is not None:
            return RoutineCommand(
                operation="get_ai_usage", target=context.target, name=period
            )
        return None
    if _admin_wan_followup(text, state):
        return RoutineCommand(operation="get_admin_wan_access_status")
    if context := _active_address_context(state):
        if context.scope == "wan" and (
            text in _BOTH_WAN_GATEWAYS
            or (context.version is None and text in _BOTH_WAN_FAMILIES)
        ):
            return RoutinePlan(
                steps=list(
                    wan_family_read_pair(
                        gateway=context.gateway or text in _BOTH_WAN_GATEWAYS
                    )
                )
            )
    if state is not None and (
        address_operation := _address_followup(
            collapse_address_abbreviations(text), state
        )
    ):
        return RoutineCommand(
            operation=address_operation,
            target=REQUEST_DEVICE if address_operation == "get_device" else None,
            device_view=(
                "ipv6_addresses"
                if address_operation == "get_device"
                and context
                and context.version == 6
                else None
            ),
        )
    diagnostic = _active_device_diagnostic(state)
    if (
        diagnostic is not None
        and diagnostic.endpoint
        and (protocol := destination_protocol_followup(text))
    ):
        destination, port = diagnostic.endpoint
        return _DeviceDiagnosticPlan(
            context=diagnostic,
            steps=[
                RoutineCommand(
                    operation="get_device",
                    target=diagnostic.device_id,
                    device_view="internet_destination",
                    name=destination,
                    port=port,
                    destination_protocol=protocol,
                )
            ],
        )
    if diagnostic is not None and (
        followup := device_diagnostic_followup(
            prompt, allow_plain_domain_reference=True
        )
    ):
        domain = followup.resolve_domain(diagnostic.dns_domain)
        if followup.requires_domain and domain is None:
            return None
        return _DeviceDiagnosticPlan(
            context=diagnostic,
            steps=[
                RoutineCommand(
                    operation="get_device",
                    target=diagnostic.device_id,
                    device_view=followup.view,
                    name=domain,
                )
            ],
        )
    if _has_recent_service_health_topic(state) and (
        operation := _service_health_followup(text)
    ):
        return RoutineCommand(operation=operation)
    route = _active_route_source(state)
    if route is not None and (source := route_source_reply(prompt, allow_bare=True)):
        return _RouteSourcePlan(
            context=route,
            steps=[
                RoutineCommand(
                    operation="get_device",
                    target=route.device_id,
                    device_view="route_preview",
                    name=route.destination,
                    source_ip=source,
                    route_selectors=route.selectors,
                )
            ],
        )
    domain = None
    view: DeviceView = "browser_diagnostics"
    if text in WEBSITE_FAILURE_REFERENCES:
        if diagnostic is not None and text in OWN_WEBSITE_FAILURE_REFERENCES:
            domain = diagnostic.dns_domain
        if domain is None and (previous_dns := _active_dns_question(state)):
            domain = previous_dns.domain
    elif pending_domain := _pending_diagnostic_domain(state, prompt):
        view, domain = pending_domain
        if state is not None and state.device_diagnostic_request is not None:
            if diagnostic is None:
                return None
            return _DeviceDiagnosticPlan(
                context=diagnostic,
                steps=[
                    RoutineCommand(
                        operation="get_device",
                        target=diagnostic.device_id,
                        device_view=view,
                        name=domain,
                    ),
                ],
            )
        if view == "dns_observation":
            return RoutineCommand(operation="get_client_dns_decision", target=domain)
    if domain:
        return RoutineCommand(
            operation="get_device",
            target=REQUEST_DEVICE,
            device_view=view,
            name=domain,
        )
    if followup := _dns_followup(prompt, state):
        return followup
    if state is not None and state.connection_request is not None:
        command, started = state.connection_request
        if time.monotonic() - started <= 600 and (
            service := connection_service_reply(prompt)
        ):
            return command.model_copy(update=service)
    if (
        state is not None
        and state.port_forwarding_at is not None
        and time.monotonic() - state.port_forwarding_at
        < _FORWARDING_QUESTION_TTL_SECONDS
        and (followup := forwarding_followup_request(prompt))
    ):
        return followup
    direct = quick_plan_request(prompt, username)
    if (
        isinstance(direct, RoutineCommand)
        and direct.operation == "get_device"
        and direct.device_view is None
        and (reference := _MODEL_DEVICE_FOLLOWUP.search(text))
        and normalized(direct.target or "") in {reference[0], reference[0].split()[-1]}
    ):
        return direct.model_copy(update={"target": LAST_DEVICE})
    return direct


def _active_threat_ip_target(state: Conversation | None) -> str | None:
    if state is not None and state.threat_ip_target is not None:
        target, observed_at = state.threat_ip_target
        if time.monotonic() - observed_at < _THREAT_IP_TARGET_TTL_SECONDS:
            return target
    return None


def _threat_ip_observation(
    operation: str, target: str | None, observed_at: float
) -> tuple[str, float] | None:
    if operation in _THREAT_IP_READS and target is not None:
        return target, observed_at
    return None


def _active_package_target(state: Conversation | None) -> str | None:
    if state is not None and state.package_target is not None:
        target, observed_at = state.package_target
        if time.monotonic() - observed_at < _PACKAGE_CONTEXT_TTL_SECONDS:
            return target
    return None


def _active_ai_usage_question(state: Conversation | None) -> _AIUsageQuestion | None:
    if (
        state is not None
        and (context := state.ai_usage_question) is not None
        and time.monotonic() - context.observed_at < _AI_USAGE_CONTEXT_TTL_SECONDS
    ):
        return context
    return None


def _ips_history_followup(text: str, state: Conversation | None) -> str | None:
    seen_at = state.ips_history_seen_at if state is not None else None
    if (
        seen_at is None
        or time.monotonic() - seen_at >= _IPS_HISTORY_CONTEXT_TTL_SECONDS
    ):
        return None
    if text in _LAST_24_HOURS_FOLLOWUPS:
        return "last_24h"
    period = _AI_USAGE_FOLLOWUPS.get(text)
    return "last_7_days" if period == "week" else period


def _package_observation(
    operation: str, details: object, observed_at: float
) -> tuple[str, float] | None:
    if not isinstance(details, dict):
        return None
    target = details.get("package")
    if not isinstance(target, str) or not re.fullmatch(SOFTWARE_PACKAGE_NAME, target):
        return None
    if operation == "get_installed_software" and details.get("match_count"):
        return target, observed_at
    if operation == "get_vulnerability_status" and (
        details.get("checked_components") or details.get("unchecked_components")
    ):
        return target, observed_at
    return None


def _curated_reply(prompt: str, language: str) -> dict | None:
    reply = knowledge.answer(prompt, language) or panel_guide.answer(prompt, language)
    if reply is None and (candidate := polite_prompt_candidate(prompt)):
        return knowledge.answer(candidate, language) or panel_guide.answer(
            candidate, language
        )
    return reply


async def compound_information_reply(
    prompt: str,
    identifier,
    request,
    user,
    language: str,
    *,
    allow_clarification: bool,
) -> dict | None:
    inquiry_found = False
    for left, right in compound_splits(prompt):
        for info_first, info_prompt, read_prompt in (
            (True, left, right),
            (False, right, left),
        ):
            explanation = _curated_reply(info_prompt, language)
            if explanation is None:
                continue
            inquiry_found = True
            direct = (
                protected_compound_plan(read_prompt, user.username)
                if is_critical_request(read_prompt)
                else quick_plan_request(read_prompt, user.username)
            )
            steps = direct.steps if isinstance(direct, RoutinePlan) else [direct]
            if not steps or any(
                step is None or step.operation not in READ_OPERATIONS for step in steps
            ):
                continue
            result = await plan(
                None, read_prompt, identifier, request, user, language, direct=direct
            )
            parts = (explanation, result) if info_first else (result, explanation)
            details = {**explanation.get("details", {}), **result.get("details", {})}
            sources = []
            for part in parts:
                for source in part.get("details", {}).get("sources", []):
                    if source not in sources:
                        sources.append(source)
            if sources:
                details["sources"] = sources[:12]
            return {
                "success": result.get("success", False),
                **(
                    {"needs_clarification": True}
                    if result.get("needs_clarification")
                    else {}
                ),
                "message": "\n\n".join(part["message"] for part in parts),
                "speech_text": _read_speech(
                    [
                        {
                            "_speech_text": part.get("speech_text"),
                            "message": part["message"],
                        }
                        for part in parts
                    ],
                    language,
                ),
                "details": details,
            }
    if inquiry_found and allow_clarification:
        message = (
            "Zadaj pytanie o wyjaśnienie i pozostałe polecenie osobno."
            if language == "pl"
            else "Ask for the explanation and submit the other request separately."
        )
        _remember(conversation(user.username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    return None


_UNQUALIFIED_OWN_GATEWAY = re.compile(
    r"(?:jaka jest )?moja brama(?: domyslna)?|jaka (?:mam|dostalem|dostalam) brame"
    r"|jaka brame (?:mam|dostalem|dostalam)"
    r"|(?:(?:what is|what s|show|check) )?my (?:default )?gateway"
    r"|what (?:default )?gateway did i (?:get|receive)"
)


def informational_reply(
    prompt: str, username: str, identifier, language: str
) -> dict | None:
    state = _conversations.get((username, str(identifier)))
    text = normalized(prompt)
    if _UNQUALIFIED_OWN_GATEWAY.fullmatch(text):
        message = (
            "Chodzi o bramę otrzymaną przez urządzenie z DHCP, aktywną trasę w urządzeniu czy bramę WAN routera?"
            if language == "pl"
            else "Do you mean the gateway from DHCP, the device's active route, or the router's WAN gateway?"
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if text in _DNS_ASSIGNMENT_SCOPE_REPLY and _dns_assignment_scope_reply(text, state):
        return None
    if subject := untyped_saved_dns_subject(prompt):
        message = (
            "Is that a zone, device, account or role? Reply with the type."
            if language == "en"
            else "Czy chodzi o strefę, urządzenie, konto czy rolę? Podaj typ."
        )
        _remember(
            conversation(username, identifier),
            prompt,
            message,
            dns_assignment_question=(subject, time.monotonic()),
        )
        return {"success": False, "message": message, "needs_clarification": True}
    if text in _ZONE_ADDRESS_CHOICES and _zone_address_route(prompt, text, state):
        return None
    if _asks_for_all_zone_addresses(prompt, text) and not _zone_address_route(
        prompt, text, state
    ):
        message = (
            "Czy chodzi o podsieci stref, zapisane adresy bram, adresy routera na mostach czy adresy urządzeń?"
            if language == "pl"
            else "Do you mean zone subnets, saved gateway addresses, router addresses on bridges, or device addresses?"
        )
        _remember(
            conversation(username, identifier),
            prompt,
            message,
            zone_address_question_at=time.monotonic(),
        )
        return {"success": False, "message": message, "needs_clarification": True}
    if _MEMORY_FOLLOWUPS.fullmatch(text):
        if _has_recent_memory_status(state) or (
            _has_recent_service_health_topic(state) and _service_health_followup(text)
        ):
            return None
        message = (
            "Co mam sprawdzić: użycie RAM routera, pamięć Redis czy stan usługi Redis?"
            if language == "pl"
            else "What should I check: router RAM, Redis memory use, or the Redis service status?"
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if help_reply := help_catalog.capabilities_answer(prompt, language):
        _remember(conversation(username, identifier), prompt, help_reply["message"])
        return help_reply
    if state is not None and state.panel_topic is not None and state.turns:
        pages, observed_at = state.panel_topic
        if (
            len(pages) > 1
            and time.monotonic() - observed_at < _PANEL_LOCATION_TTL_SECONDS
            and normalized(state.turns[-1]["request"])
            in panel_guide.PANEL_LOCATION_FOLLOWUPS
        ):
            matches = [
                page
                for page in pages
                if text in {normalized(page.pl), normalized(page.en)}
            ]
            if len(matches) == 1:
                reply = panel_guide.navigation_reply(matches[0], language)
                _remember(state, prompt, reply["message"])
                return reply
    if text in panel_guide.PANEL_LOCATION_FOLLOWUPS:
        if state is not None and (panel_topic := state.panel_topic) is not None:
            pages, observed_at = panel_topic
            if time.monotonic() - observed_at < _PANEL_LOCATION_TTL_SECONDS:
                if len(pages) == 1:
                    reply = panel_guide.navigation_reply(pages[0], language)
                else:
                    labels = ", ".join(
                        f"„{page.pl}”" if language == "pl" else f"“{page.en}”"
                        for page in pages
                    )
                    message = (
                        f"Którą sekcję panelu chcesz otworzyć? {labels}."
                        if language == "pl"
                        else f"Which admin section do you want to open? {labels}."
                    )
                    reply = {
                        "success": False,
                        "message": message,
                        "needs_clarification": True,
                    }
                _remember(state, prompt, reply["message"], panel_topic=panel_topic)
                return reply
        message = (
            "Podaj nazwę ustawienia, którego szukasz w panelu."
            if language == "pl"
            else "Specify which setting you are looking for in the admin panel."
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if text in WEBSITE_FAILURE_REFERENCES:
        diagnostic = _active_device_diagnostic(state)
        if (diagnostic is not None and diagnostic.dns_domain) or _active_dns_question(
            state
        ):
            return None
        message = (
            "Podaj nazwę domeny, np. example.com."
            if language == "pl"
            else "What domain should I check? For example, example.com."
        )
        _remember(
            conversation(username, identifier),
            prompt,
            message,
            diagnostic_domain_request=_DiagnosticDomainRequest(
                "browser_diagnostics", time.monotonic()
            ),
            device_diagnostic_request=(
                diagnostic if text not in OWN_WEBSITE_FAILURE_REFERENCES else None
            ),
        )
        return {"success": False, "message": message, "needs_clarification": True}
    if (
        state is not None
        and state.device_diagnostic_request is not None
        and _active_device_diagnostic(state) is None
        and _pending_diagnostic_domain(state, prompt)
    ):
        message = _device_diagnostic_expired(language)
        _remember(state, prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if anomaly_severity_followup(text):
        if _active_anomaly_alert_scope(state):
            return None
        message = (
            "Chodzi o wszystkie alerty anomalii czy o alerty bezpieczeństwa?"
            if language == "pl"
            else "Do you mean all anomaly alerts or the security anomaly alerts?"
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if text in _ZONE_FOLLOWUPS:
        if _zone_count_followup(text, state):
            return None
        if text in ONLINE_COUNT_SHORT_PROMPTS:
            return None
        if text in _PRESENCE_FOLLOWUPS:
            message = (
                "Chodzi Ci o urządzenia online w konkretnej strefie czy w całej sieci?"
                if language == "pl"
                else "Do you mean online devices in a specific zone or across the network?"
            )
        elif text in _ZONE_ONLINE_FOLLOWUPS:
            message = (
                "Chodzi Ci o liczbę urządzeń online w każdej strefie?"
                if language == "pl"
                else "Do you mean how many devices are online in each zone?"
            )
        else:
            message = (
                "Podać liczbę urządzeń przypisanych czy urządzeń online w każdej strefie?"
                if language == "pl"
                else "Should I count assigned devices or online devices in each zone?"
            )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if text in _BACKUP_AND_STORAGE_FOLLOWUPS:
        if _backup_followup(text, state):
            return None
        message = (
            "Jakich danych lub kopii dotyczy pytanie?"
            if language == "pl"
            else "Which data or backups are you asking about?"
        )
        if text in _SPACE_SHORTFALL_FOLLOWUPS:
            message = (
                "Chodzi o pobranie aktualizacji, jej instalację czy zapis archiwum rozruchowego?"
                if language == "pl"
                else "Do you mean downloading the update, installing it, or saving the boot archive?"
            )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if text in _DNS_FILTER_FOLLOWUPS:
        if _has_recent_dns_filter_topic(state):
            return None
        message = (
            "Chodzi Ci o filtr DNS? Zapytaj, czy filtrowanie DNS już działa."
            if language == "pl"
            else "Do you mean the DNS filter? Ask if DNS filtering is working again."
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if text in _WIFI_FOLLOWUPS or text in _DEVICE_WIFI_FOLLOWUPS:
        if text in _DEVICE_WIFI_FOLLOWUPS and _active_device_wifi(state) is not None:
            return None
        if text in _WIFI_FOLLOWUPS and _has_recent_wifi_topic(state):
            return None
        message = (
            "Chodzi Ci o punkt dostępowy Wi-Fi routera czy połączenie konkretnego urządzenia?"
            if language == "pl"
            else "Do you mean the router’s Wi-Fi access point or a specific device’s connection?"
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if text in _THREAT_IP_FOLLOWUPS:
        if _active_threat_ip_target(state) is not None:
            return None
        message = (
            "Podaj adres IPv4 albo IPv6 do sprawdzenia."
            if language == "pl"
            else "Specify the IPv4 or IPv6 address to check."
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if text in _PACKAGE_FOLLOWUPS:
        if _active_package_target(state) is not None:
            return None
        message = (
            "Podaj nazwę pakietu, którego dotyczy pytanie."
            if language == "pl"
            else "Specify which package you mean."
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if text in _AI_USAGE_FOLLOWUPS or text in _LAST_24_HOURS_FOLLOWUPS:
        if _ips_history_followup(text, state) or (
            text in _AI_USAGE_FOLLOWUPS and _active_ai_usage_question(state) is not None
        ):
            return None
        message = (
            "Jakich danych ma dotyczyć ten okres?"
            if language == "pl"
            else "Which data should I check for that period?"
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    address_text = collapse_address_abbreviations(text)
    if address_text in _ADDRESS_CHANGE_FOLLOWUPS:
        address_context = _active_address_context(state)
        if (
            address_context is not None
            and address_context.scope == "device"
            and address_context.version == 6
        ):
            if reply := knowledge.answer("temporary ipv6 address", language):
                _remember(
                    conversation(username, identifier),
                    prompt,
                    reply["message"],
                    address_context=address_context,
                )
                return reply
        message = (
            "Który adres się zmienia — adres urządzenia, adres WAN czy prefiks IPv6?"
            if language == "pl"
            else "Which address is changing — a device address, the WAN address, or the IPv6 prefix?"
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if address_text in _OWN_ADDRESS_FOLLOWUPS:
        if _address_followup(address_text, state) is not None:
            return None
        message = (
            "Co mam sprawdzić? Jeśli chodzi o adres tego urządzenia, zapytaj „Jaki mam IP?”."
            if language == "pl"
            else "What should I check? For this device's address, ask “What is my IP?”"
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if address_text in _BOTH_WAN_GATEWAYS:
        address_context = _active_address_context(state)
        if address_context is not None and address_context.scope == "wan":
            return None
        message = (
            "Czy chodzi Ci o obie bramy WAN routera?"
            if language == "pl"
            else "Do you mean both WAN gateways on the router?"
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if address_text in {"ipv4", "ipv6"} and _address_followup(address_text, state):
        return None
    visibility = _WAN_IPV4_VISIBILITY_FOLLOWUPS.get(address_text)
    if visibility is not None or _WAN_PUBLIC_ADDRESS_WITHOUT_SCOPE.fullmatch(
        address_text
    ):
        if visibility is not None and (
            _address_followup(address_text, state) is not None
            or _admin_wan_followup(text, state)
        ):
            return None
        if visibility == "get_egress_ipv4":
            message = (
                "Chodzi Ci o dostęp do panelu czy o adres IP widoczny w internecie?"
                if language == "pl"
                else "Do you mean access to the admin panel or the IP address seen on the internet?"
            )
        else:
            message = (
                "Chodzi Ci o IPv4 na interfejsie WAN czy o adres widziany w internecie?"
                if language == "pl"
                else "Do you mean the WAN interface IPv4 or the address seen on the internet?"
            )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if _WAN_FAMILY_FOLLOWUP.fullmatch(address_text):
        if _address_followup(address_text, state) is not None:
            return None
        message = (
            "Chodzi Ci o adres urządzenia, adres WAN czy bramę WAN?"
            if language == "pl"
            else "Do you mean the device address, WAN address, or WAN gateway?"
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if (
        _ROUTER_ADDRESS_WITHOUT_SCOPE.fullmatch(address_text)
        or address_text in _LAN_ADDRESS_FOLLOWUPS
    ):
        if _address_followup(address_text, state) is not None:
            return None
        message = (
            "Chodzi Ci o adres routera w LAN czy o jego adres WAN?"
            if language == "pl"
            else "Do you mean the router's LAN address or its WAN address?"
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if address_text in _WAN_ADDRESS_FOLLOWUPS or address_text in _WAN_GATEWAY_FOLLOWUPS:
        if _address_followup(address_text, state) is not None:
            return None
        address_context = _active_address_context(state)
        if address_context is not None and address_context.version is None:
            message = (
                "Chodzi Ci o IPv4 czy IPv6 na WAN?"
                if language == "pl"
                else "Do you mean IPv4 or IPv6 on WAN?"
            )
            address_context = replace(
                address_context, gateway=address_text in _WAN_GATEWAY_FOLLOWUPS
            )
        else:
            address_context = None
            message = (
                "Chodzi Ci o adres IP, bramę czy stan łącza WAN?"
                if language == "pl"
                else "Do you mean the WAN IP address, gateway, or link status?"
            )
        _remember(
            conversation(username, identifier),
            prompt,
            message,
            address_context=address_context,
        )
        return {"success": False, "message": message, "needs_clarification": True}
    if address_text in _WAN_DETAIL_FOLLOWUPS:
        if _address_followup(address_text, state) is not None:
            return None
        message = (
            "Chodzi Ci o łącze WAN, sieć lokalną czy konkretne urządzenie?"
            if language == "pl"
            else "Do you mean the WAN link, the local network, or a specific device?"
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    context = _active_device_diagnostic(state)
    if (protocol := destination_protocol_followup(text)) is not None:
        if context is not None and context.endpoint:
            return None
        if text != protocol:
            message = (
                "Podaj nazwę urządzenia, publiczny adres IPv4 celu i port."
                if language == "pl"
                else "Specify the device, public IPv4 destination and port."
            )
            _remember(conversation(username, identifier), prompt, message)
            return {"success": False, "message": message, "needs_clarification": True}
    followup = device_diagnostic_followup(
        prompt, allow_plain_domain_reference=context is not None
    )
    if _service_health_followup(text) is not None and (
        context is None or followup is None
    ):
        if _has_recent_service_health_topic(state):
            return None
        message = (
            "Chcesz sprawdzić stan usługi routera czy połączenie konkretnego urządzenia?"
            if language == "pl"
            else "Should I check the router service status or a specific device's connection?"
        )
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if followup:
        if context is not None and (
            not followup.requires_domain or followup.resolve_domain(context.dns_domain)
        ):
            return None
        dns_cause = text in DNS_CAUSE_FOLLOWUPS
        if context is None and (
            dns_cause or followup.view == "dns_conditional_observation"
        ):
            if _dns_followup(prompt, state) is not None:
                return None
            if dns_cause:
                message = (
                    "Podaj domenę, żeby sprawdzić decyzję DNS dla tego połączenia."
                    if language == "pl"
                    else "Specify the domain to check the DNS decision for this connection."
                )
            else:
                message = (
                    "Podaj domenę i opcjonalnie nazwę urządzenia."
                    if language == "pl"
                    else "Specify the domain and, optionally, the device name."
                )
        elif context is None:
            message = _device_diagnostic_expired(language)
        else:
            message = (
                "Podaj jedną nazwę domeny do sprawdzenia dla tego urządzenia."
                if language == "pl"
                else "Specify one domain name to check for this device."
            )
        _remember(
            conversation(username, identifier),
            prompt,
            message,
            device_diagnostic_request=context,
            diagnostic_domain_request=(
                _DiagnosticDomainRequest(followup.view, time.monotonic())
                if dns_cause or (context is not None and followup.requires_domain)
                else None
            ),
        )
        return {"success": False, "message": message, "needs_clarification": True}
    if reply := _curated_reply(prompt, language):
        _remember(conversation(username, identifier), prompt, reply["message"])
        return reply
    if _active_route_source(state) is None and route_source_reply(prompt):
        message = _route_source_expired(language)
        _remember(conversation(username, identifier), prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    previous = state.incident_observation if state is not None else None
    reply = incident_context.answer(prompt, language, previous, time.monotonic())
    if reply is not None:
        _remember(
            conversation(username, identifier),
            prompt,
            reply["message"],
            incident_observation=previous if reply["success"] else None,
            anomaly_alert_question=(
                state.anomaly_alert_question if reply["success"] and state else None
            ),
        )
    return reply


def conversation(username, identifier):
    now = time.monotonic()
    key = (username, str(identifier))
    for old in list(_conversations):
        if now - _conversations[old].touched > 3600:
            del _conversations[old]
    if key not in _conversations:
        _conversations[key] = Conversation()
    _conversations.move_to_end(key)
    while len(_conversations) > 128:
        _conversations.popitem(last=False)
    current = _conversations[key]
    current.touched = now
    return current


def _remember(
    state,
    prompt,
    message,
    status="message",
    *,
    incident_observation: incident_context.IncidentObservation | None = None,
    dns_request: _DnsQuestion | None = None,
    diagnostic_domain_request: _DiagnosticDomainRequest | None = None,
    panel_topic: tuple[tuple[panel_guide.PanelPage, ...], float] | None = None,
    dns_filter_seen_at: float | None = None,
    wifi_seen_at: float | None = None,
    service_health_seen_at: float | None = None,
    backup_question: tuple[str, float] | None = None,
    zone_count_question: _ZoneCountQuestion | None = None,
    anomaly_alert_question: tuple[_AnomalyAlertOperation, float] | None = None,
    admin_wan_seen_at: float | None = None,
    ips_history_seen_at: float | None = None,
    port_forwarding_at: float | None = None,
    route_source_request: _RouteSourceRequest | None = None,
    device_diagnostic_request: _DeviceDiagnosticRequest | None = None,
    last_device_read: tuple[str, str, float] | None = None,
    address_context: _AddressContext | None = None,
    memory_status_seen_at: float | None = None,
    zone_address_question_at: float | None = None,
    dns_assignment_question: tuple[str, float] | None = None,
    threat_ip_target: tuple[str, float] | None = None,
    package_target: tuple[str, float] | None = None,
    ai_usage_question: _AIUsageQuestion | None = None,
):
    state.incident_observation = incident_observation
    state.dns_request = dns_request
    state.diagnostic_domain_request = diagnostic_domain_request
    state.panel_topic = panel_topic
    state.dns_filter_seen_at = dns_filter_seen_at
    state.wifi_seen_at = wifi_seen_at
    state.service_health_seen_at = service_health_seen_at
    state.backup_question = backup_question
    state.zone_count_question = zone_count_question
    state.anomaly_alert_question = anomaly_alert_question
    state.admin_wan_seen_at = admin_wan_seen_at
    state.ips_history_seen_at = ips_history_seen_at
    state.port_forwarding_at = port_forwarding_at
    state.route_source_request = route_source_request
    state.device_diagnostic_request = device_diagnostic_request
    state.last_device_read = last_device_read
    state.address_context = address_context
    state.memory_status_seen_at = memory_status_seen_at
    state.zone_address_question_at = zone_address_question_at
    state.dns_assignment_question = dns_assignment_question
    state.threat_ip_target = threat_ip_target
    state.package_target = package_target
    state.ai_usage_question = ai_usage_question
    state.read_generation += 1
    state.turns.append(
        {
            "request": prompt[:1024],
            "reply": message[:320],
            "status": status,
            "references": {
                k: v
                for k, v in state.references.items()
                if isinstance(v, str) and k != "_device_mac"
            },
        }
    )


@dataclass(frozen=True)
class _PlanningInput:
    prompt: str
    owner: tuple[str, str]
    request: Request | None
    user: User
    language: str
    last_device_read: tuple[str, str, float] | None = None


def _route_source_expired(language: str) -> str:
    return (
        "Zadaj ponownie pytanie o trasę urządzenia i podaj w nim adres źródłowy."
        if language == "pl"
        else "Ask about the device route again and include the source address."
    )


def _device_diagnostic_expired(language: str) -> str:
    return (
        "Podaj nazwę urządzenia, którego dotyczy to pytanie."
        if language == "pl"
        else "Specify the device your question is about."
    )


def _diagnostic_requester_ip(request, language: str) -> str:
    address = get_client_ip(request) if request is not None else "unknown"
    try:
        parsed = ip_address(address)
        ip = parsed.ipv4_mapped if isinstance(parsed, IPv6Address) else parsed
        if ip is not None and not (
            ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast
        ):
            return str(ip)
    except ValueError:
        pass
    raise Clarification(_device_diagnostic_expired(language))


async def _check_direct_plan(
    plan_input: _PlanningInput,
    state: Conversation,
    direct: RoutineCommand | RoutinePlan | None,
) -> tuple[RoutineCommand | RoutinePlan | None, dict | None]:
    prompt, language = plan_input.prompt, plan_input.language
    if is_critical_request(prompt):
        if protected := protected_compound_plan(prompt, plan_input.owner[0]):
            state.connection_request = None
            return protected, None
        state.incident_observation = None
        state.dns_request = None
        state.diagnostic_domain_request = None
        state.panel_topic = None
        state.dns_filter_seen_at = None
        state.wifi_seen_at = None
        state.service_health_seen_at = None
        state.backup_question = None
        state.zone_count_question = None
        state.anomaly_alert_question = None
        state.admin_wan_seen_at = None
        state.ips_history_seen_at = None
        state.port_forwarding_at = None
        state.route_source_request = None
        state.device_diagnostic_request = None
        state.last_device_read = None
        state.address_context = None
        state.memory_status_seen_at = None
        state.zone_address_question_at = None
        state.dns_assignment_question = None
        state.threat_ip_target = None
        state.package_target = None
        state.ai_usage_question = None
        state.read_generation += 1
        message = (
            "Krytyczne ustawienia i polecenia systemowe są niedostępne przez asystenta. Użyj panelu."
            if language == "pl"
            else "Critical settings and system commands are unavailable through the assistant. Use the panel."
        )
        await _audit._safe_log_audit(
            "assistant_refused", plan_input.owner[0], {"reason": "critical_intent"}
        )
        return None, panel_guide.refusal_reply(prompt, language) or {
            "success": False,
            "message": message,
            "needs_clarification": True,
        }
    if direct is None:
        if reply := informational_reply(prompt, *plan_input.owner, language):
            return None, reply
        direct = direct_request(prompt, *plan_input.owner)
    if isinstance(direct, _RouteSourcePlan) and direct.context != _active_route_source(
        state
    ):
        message = _route_source_expired(language)
        return None, {"success": False, "message": message, "needs_clarification": True}
    if isinstance(
        direct, _DeviceDiagnosticPlan
    ) and direct.context != _active_device_diagnostic(state):
        message = _device_diagnostic_expired(language)
        return None, {"success": False, "message": message, "needs_clarification": True}
    state.connection_request = None
    if isinstance(direct, RoutineCommand) and direct.operation in STATUS_OPERATIONS:
        return None, await plan_status(
            prompt,
            plan_input.owner[1],
            plan_input.user,
            language,
            operation=direct.operation,
            request=plan_input.request,
            target=direct.target,
            traffic_hours=direct.traffic_hours,
            traffic_class=direct.traffic_class,
            **(
                {"calendar_period": direct.name}
                if direct.operation == "get_ai_usage"
                else {}
            ),
        )
    if isinstance(direct, RoutineCommand) and direct.needs_connection_service:
        state.connection_request = (direct, time.monotonic())
        message = (
            f"Połączenie ma iść od {direct.target} do {direct.peer}. Wybierz cały ruch, ping albo protokół i port, np. TCP 445."
            if language == "pl"
            else f"The connection is from {direct.target} to {direct.peer}. Choose all traffic, ping, or a protocol and port such as TCP 445."
        )
        _remember(state, prompt, message)
        return None, {"success": False, "message": message, "needs_clarification": True}
    if isinstance(direct, RoutinePlan) and direct.question:
        _remember(state, prompt, direct.question)
        return None, {
            "success": False,
            "message": direct.question,
            "needs_clarification": True,
        }
    return direct, None


def _confirmation_expired(pending: Pending) -> bool:
    return time.monotonic() - pending.created >= _CONFIRMATION_TTL_SECONDS


def _pending_model_context(owner: tuple[str, str]) -> dict:
    proposal = next(
        (
            item
            for item in reversed(_pending.values())
            if item.owner == owner
            and item.result is None
            and not _confirmation_expired(item)
        ),
        None,
    )
    return (
        {
            "proposed_plan": [
                {
                    "operation": step.operation,
                    "parameters": {
                        key: value
                        for key, value in step.params.items()
                        if key
                        not in {
                            "previous_rule",
                            "restore_rule",
                            "undo_rule",
                            "expected_profiles",
                        }
                    },
                }
                for step in proposal.steps
            ]
        }
        if proposal is not None
        else {}
    )


def _request_address_read(command: RoutineCommand) -> bool:
    return (
        command.operation == "get_device"
        and command.target == REQUEST_DEVICE
        and command.device_view in (None, "ipv6_addresses", "dhcp_gateway")
        and not command.presence_only
    )


_ACCOUNT_READ_QUESTION = re.compile(
    r"^(?:do(?:es)?|has|have|can|could|czy|chce wiedziec|powiedz mi)\b"
)
_ACCOUNT_PASSIVE_STATE = re.compile(r"\b(?:wlaczon\w*|wylaczon\w*|zablokowan\w*)\b")


async def _short_account_plan(
    engine, plan_input: _PlanningInput, read_only: bool
) -> tuple[Inventory, RoutinePlan, bool] | None:
    import anyio

    from .assistant_prompt import short_account_read_candidates

    text = normalized(plan_input.prompt)
    if not read_only and (
        not _ACCOUNT_READ_QUESTION.search(text)
        or _CHANGE_REQUEST.search(_ACCOUNT_PASSIVE_STATE.sub("", text))
    ):
        return None
    candidates = short_account_read_candidates(plan_input.prompt)
    if not candidates:
        return None
    inventory = Inventory(loaded_reads=frozenset(), cache_user_directory=True)
    await complete_read_inventory(inventory, {"list_users"})
    account = _requested_read_account(plan_input, inventory)
    operation = (
        next(iter(candidates))
        if len(candidates) == 1
        else await anyio.to_thread.run_sync(
            engine.select_account_read, plan_input.prompt, candidates
        )
    )
    if operation not in candidates:
        return (
            inventory,
            RoutinePlan(
                question=(
                    "What should I check on this account?"
                    if plan_input.language == "en"
                    else "Co sprawdzić na tym koncie?"
                )
            ),
            True,
        )
    command = RoutineCommand.model_validate({"operation": operation, "target": account})
    return inventory, RoutinePlan(steps=[command]), True


async def _interpret_plan(
    engine,
    plan_input: _PlanningInput,
    state: Conversation,
    direct: RoutineCommand | RoutinePlan | None,
) -> tuple[Inventory, RoutinePlan, bool]:
    prompt, language = plan_input.prompt, plan_input.language
    requester = plan_input.owner[0]
    direct_steps = (
        direct.steps if isinstance(direct, RoutinePlan) else [direct] if direct else []
    )
    read_only = (
        all(step.operation in READ_OPERATIONS for step in direct_steps)
        if direct_steps
        else read_only_request(prompt)
    )
    if direct is None:
        if account_plan := await _short_account_plan(engine, plan_input, read_only):
            return account_plan
    if direct is None and read_only:
        from .assistant_prompt import (
            DNS_UPSTREAM_TRANSPORT_READ,
            short_router_read_candidates,
        )

        if candidates := short_router_read_candidates(prompt):
            import anyio

            selected = await anyio.to_thread.run_sync(
                engine.select_appliance_read, prompt, candidates
            )
            if selected in candidates:
                if selected == DNS_UPSTREAM_TRANSPORT_READ:
                    command = RoutineCommand(
                        operation="get_dns_protection", target="transport"
                    )
                    return Inventory(), RoutinePlan(steps=[command]), True
                if (
                    selected in STATUS_OPERATIONS
                    or selected in _READS_WITHOUT_INVENTORY
                ):
                    command = RoutineCommand.model_validate({"operation": selected})
                    return Inventory(), RoutinePlan(steps=[command]), True
    started = time.monotonic()
    if direct is None:
        inventory = await load_inventory(planning=True)
    elif direct_steps and all(
        step.operation in STATUS_OPERATIONS
        or step.operation in OWN_PASSKEY_OPERATIONS
        or step.operation in _READS_WITHOUT_INVENTORY
        for step in direct_steps
    ):
        inventory = Inventory()
    elif direct_steps and all(
        step.operation in STATUS_OPERATIONS or _request_address_read(step)
        for step in direct_steps
    ):
        inventory = (
            await optional_read(
                load_inventory(read_only=True),
                timeout=_REQUEST_ADDRESS_METADATA_TIMEOUT,
            )
            or Inventory()
        )
    elif direct_steps and all(
        step.operation in STATUS_OPERATIONS
        or step.operation in _READS_WITHOUT_INVENTORY
        or step.operation
        in {
            "get_zone_access",
            "get_zone_history",
            "get_zone_tls_fingerprint_policy",
            "get_scoped_ai_access",
            "get_scoped_internet_pause",
        }
        or (
            step.operation == "get_scoped_dns_list_assignments"
            and step.scope != "device"
        )
        or (step.operation in NAMED_ACCOUNT_OPERATIONS and not step.peer)
        for step in direct_steps
    ):
        needs_zone = any(
            step.operation
            in {
                "get_zone_access",
                "get_zone_history",
                "get_zone_tls_fingerprint_policy",
            }
            or step.scope == "zone"
            for step in direct_steps
        )
        inventory = await load_zone_inventory() if needs_zone else Inventory()
        inventory.loaded_reads = frozenset()
    else:
        inventory = await load_inventory(read_only=read_only)
    device_read = (
        direct is None and read_only and inventory.has_device_reference(prompt)
    )
    named_account_read = any(
        (step.operation in NAMED_ACCOUNT_OPERATIONS and step.target != REQUEST_ACCOUNT)
        or (
            step.operation
            in {
                "get_scoped_ai_access",
                "get_scoped_internet_pause",
                "get_scoped_dns_list_assignments",
            }
            and step.scope == "user"
        )
        for step in direct_steps
    )
    device_owner_lookup = not isinstance(
        direct, (_RouteSourcePlan, _DeviceDiagnosticPlan)
    ) and any(
        step.operation
        in {
            "get_device",
            "get_device_access",
            "get_device_pair_traffic",
            "get_threat_connection_history",
            "get_mdns_device_path",
            "get_camera_recorder_path",
            "get_direct_print_path",
        }
        and step.target not in {REQUEST_DEVICE, LAST_DEVICE}
        for step in direct_steps
    )
    device_owner_lookup |= any(
        step.operation == "get_scoped_dns_list_assignments" and step.scope == "device"
        for step in direct_steps
    )
    if named_account_read or device_owner_lookup:
        inventory.cache_user_directory = read_only
        await complete_read_inventory(inventory, {"list_users"})
        if read_only and named_account_read and not inventory.users:
            raise Clarification(
                "Katalog kont jest chwilowo niedostępny. Spróbuj ponownie."
                if language == "pl"
                else "The account directory is temporarily unavailable. Try again."
            )
    logger.info(
        "Assistant data loaded: read_only=%s elapsed_seconds=%.3f",
        read_only,
        time.monotonic() - started,
    )
    started = time.monotonic()
    if isinstance(direct, RoutinePlan):
        interpreted = direct
    elif direct is not None:
        interpreted = RoutinePlan(steps=[direct])
    else:
        import anyio

        from .maintenance import status as maintenance_status

        router_state = maintenance_status()
        proposed_context = _pending_model_context(plan_input.owner)
        interpreted = await anyio.to_thread.run_sync(
            lambda: engine.interpret_routine(
                prompt,
                {
                    **inventory.model_context(
                        prompt, state.references, requester=requester
                    ),
                    "ui_language": language,
                    "requester": requester,
                    "read_only": read_only,
                    "_device_lookup": (
                        (
                            lambda description: inventory.resolve_read_device(
                                description, prompt, requester
                            )
                        )
                        if device_read
                        else None
                    ),
                    "router_state": router_state,
                    **proposed_context,
                },
                list(state.turns),
            )
        )
    logger.info(
        "Assistant request interpreted: elapsed_seconds=%.3f",
        time.monotonic() - started,
    )
    return inventory, interpreted, read_only


async def _prepare_plan_steps(
    plan_input: _PlanningInput,
    inventory: Inventory,
    commands: list[RoutineCommand],
    references: dict,
    direct: RoutineCommand | RoutinePlan | None,
) -> list[actions.PreparedStep]:
    prompt, request, user, language = (
        plan_input.prompt,
        plan_input.request,
        plan_input.user,
        plan_input.language,
    )
    prepared = []
    dns_targets: set[tuple[str, str]] = set()
    internet_targets: set[tuple[str, str]] = set()
    reads = {command.operation for command in commands} - {
        "list_users",
        "list_household_members",
    }
    ground_reference = (
        isinstance(direct, RoutineCommand)
        and direct.operation == "get_device"
        and direct.device_view is None
        and direct.target == LAST_DEVICE
        and _MODEL_DEVICE_FOLLOWUP.search(normalized(prompt)) is not None
    )
    if direct is None:
        _check_model_dns_scope(plan_input, inventory, commands)
    if direct is None or ground_reference:
        commands = _ground_model_device_reads(plan_input, inventory, commands)
    if direct is None:
        commands = _ground_model_zone_reads(plan_input, inventory, commands)
        if any(_is_account_read(command) for command in commands):
            await complete_read_inventory(inventory, {"list_users"})
            commands = _ground_model_account_reads(plan_input, inventory, commands)
    if any(_is_role_read(command) for command in commands):
        reads.add("list_roles")
    await complete_read_inventory(inventory, reads)
    if direct is None:
        commands = _ground_model_role_reads(plan_input, inventory, commands)
    for command in commands:
        diagnostic_requester_ip = None
        summary_request_ip = None
        request_ipv6_peer = None
        if direct is None and command.operation in {
            "get_egress_ipv4",
            "get_egress_ipv6",
        }:
            version = 6 if command.operation == "get_egress_ipv6" else 4
            raise Clarification(
                f"Aby wykonać pomiar HTTPS, zapytaj wprost «Jaki mam publiczny IPv{version}?»."
                if language == "pl"
                else f"To run the HTTPS check, ask directly: 'What is my public IPv{version}?'"
            )
        if direct is None and command.operation == "get_live_update_offer":
            raise Clarification(
                "Aby pobrać katalog, zapytaj wprost «Sprawdź ofertę aktualizacji online»."
                if language == "pl"
                else "To fetch the catalogue, ask directly: 'Check the update catalog online'."
            )
        if direct is None and command.device_view in {
            "destination_history",
            "route_preview",
        }:
            from .device_traffic_history import destination_was_requested

            if command.device_view == "route_preview" and (
                command.route_selectors is not None or route_selectors_requested(prompt)
            ):
                raise Clarification(
                    "Podaj trasę w formie: Trasa z Laptop do 203.0.113.27 z oznaczeniem 0x20 TCP 443."
                    if language == "pl"
                    else "Use this format: Route from Laptop to 203.0.113.27 with mark 0x20 TCP 443."
                )
            if not destination_was_requested(prompt, command.name):
                raise Clarification(
                    "Podaj adres IP celu w pytaniu."
                    if language == "pl"
                    else "Include the destination IP address in the request."
                )
            if (
                command.device_view == "route_preview"
                and command.source_ip
                and not destination_was_requested(prompt, command.source_ip)
            ):
                raise Clarification(
                    "Podaj adres źródłowy w pytaniu."
                    if language == "pl"
                    else "Include the source IP address in the request."
                )
        if isinstance(direct, (_RouteSourcePlan, _DeviceDiagnosticPlan)):
            context = direct.context
            matching = [
                row for row in inventory.devices if row["id"] == context.device_id
            ]
            if len(matching) != 1 or matching[0].get("mac") != context.mac:
                message = (
                    _route_source_expired(language)
                    if isinstance(direct, _RouteSourcePlan)
                    else _device_diagnostic_expired(language)
                )
                raise Clarification(message)
            if isinstance(direct, _DeviceDiagnosticPlan) and context.requester_ip:
                from .device_network_state import dns_lease_evidence

                diagnostic_requester_ip = _diagnostic_requester_ip(request, language)
                if diagnostic_requester_ip != context.requester_ip:
                    raise Clarification(_device_diagnostic_expired(language))
                lease = await optional_read(dns_lease_evidence(context.mac))
                if lease is None or lease.ip != diagnostic_requester_ip:
                    raise Clarification(_device_diagnostic_expired(language))
        elif (
            direct is not None
            and not ground_reference
            and command.operation == "get_device"
            and command.target
            and command.target != LAST_DEVICE
        ):
            if command.target == REQUEST_DEVICE:
                if command.device_view in {
                    "browser_simulation",
                    "browser_diagnostics",
                    "internet_diagnostics",
                    "dhcp_gateway",
                }:
                    diagnostic_requester_ip = _diagnostic_requester_ip(
                        request, language
                    )
                client_ip = diagnostic_requester_ip or get_client_ip(request)
                if client_ip == "unknown":
                    raise Clarification(
                        "Nie udało się ustalić adresu IP."
                        if language == "pl"
                        else "Could not determine your IP address."
                    )
                if _request_address_read(command):
                    if command.device_view == "ipv6_addresses":
                        request_ipv6_peer = client_ip
                    elif command.device_view is None:
                        summary_request_ip = client_ip
                matches = [
                    row for row in inventory.devices if row.get("ip") == client_ip
                ]
                if len(matches) != 1:
                    if diagnostic_requester_ip is not None:
                        raise Clarification(_device_diagnostic_expired(language))
                    ipv6_lookup = command.device_view == "ipv6_addresses"
                    label = (
                        ("Twój IPv6" if language == "pl" else "Your IPv6")
                        if ipv6_lookup
                        else (
                            "Twój adres IP" if language == "pl" else "Your IP address"
                        )
                    )
                    params = {"name": label, "data": {"ip": client_ip}}
                    if summary_request_ip is not None:
                        params["summary_request_ip"] = summary_request_ip
                    if ipv6_lookup:
                        params.update(
                            device_view=command.device_view, request_ip=client_ip
                        )
                    prepared.append(
                        actions.PreparedStep(
                            operation="get_device",
                            label=label,
                            params=params,
                        )
                    )
                    continue
                row = matches[0]
            else:
                row = inventory.resolve_read_device(
                    command.target,
                    command.target if isinstance(direct, RoutinePlan) else prompt,
                    user.username,
                )
            command = command.model_copy(update={"target": row["id"]})
        step = await actions.prepare(
            command, inventory, references, request, user, language=language
        )
        if diagnostic_requester_ip is not None:
            step.params["diagnostic_requester_ip"] = diagnostic_requester_ip
        if summary_request_ip is not None:
            step.params["summary_request_ip"] = summary_request_ip
        if request_ipv6_peer is not None:
            step.params["request_ip"] = request_ipv6_peer
        if isinstance(direct, _DeviceDiagnosticPlan) and (
            step.params.get("target") != direct.context.device_id
            or step.params.get("mac") != direct.context.mac
        ):
            raise Clarification(_device_diagnostic_expired(language))
        if step.dns_revision is not None:
            target = step.params["scope"], step.params["target"]
            if target in dns_targets:
                raise Clarification(
                    "Potwierdź jedną zmianę DNS dla tego celu naraz."
                    if language == "pl"
                    else "Confirm one DNS policy change for this target at a time."
                )
            dns_targets.add(target)
        if "expected_profiles" in step.params:
            target = step.params["scope"], step.params["rule_target"]
            if target in internet_targets:
                raise Clarification(
                    "Potwierdź jedną zmianę dostępu do internetu dla tego celu naraz."
                    if language == "pl"
                    else "Confirm one internet access change for this target at a time."
                )
            internet_targets.add(target)
        prepared.append(step)
        references.update(step.references)
        if command.operation == "create_user":
            inventory.users.append(
                {
                    "id": step.params["username"],
                    "name": step.params.get("display_name") or step.params["username"],
                    "roles": ["user"],
                    "pending": True,
                }
            )
    return prepared


def _is_account_read(command: RoutineCommand) -> bool:
    return command.operation in NAMED_ACCOUNT_OPERATIONS or (
        command.operation in _MODEL_SCOPED_ACCOUNT_READS and command.scope == "user"
    )


def _requested_read_account(plan_input: _PlanningInput, inventory: Inventory) -> str:
    en = plan_input.language == "en"
    if not inventory.users:
        raise Clarification(
            "The account directory is temporarily unavailable. Try again."
            if en
            else "Katalog kont jest chwilowo niedostępny. Spróbuj ponownie."
        )
    mentioned = inventory.mentioned_read_accounts(plan_input.prompt)
    own_account = _MODEL_OWN_ACCOUNT.search(normalized(plan_input.prompt)) is not None
    if mentioned is not None and own_account:
        mentioned.add(plan_input.user.username)
    if mentioned is None or len(mentioned) != 1:
        raise Clarification(_specify_account(plan_input.language))
    return REQUEST_ACCOUNT if own_account else next(iter(mentioned))


def _specify_account(language: str) -> str:
    return "Specify the account name." if language == "en" else "Podaj nazwę konta."


def _ground_model_account_reads(
    plan_input: _PlanningInput, inventory: Inventory, commands: list[RoutineCommand]
) -> list[RoutineCommand]:
    requested = _requested_read_account(plan_input, inventory)
    requester = plan_input.user.username
    account = requester if requested == REQUEST_ACCOUNT else requested
    message = _specify_account(plan_input.language)
    grounded = []
    for command in commands:
        if _is_account_read(command):
            proposed = command.target
            if proposed == REQUEST_ACCOUNT:
                if requested != REQUEST_ACCOUNT:
                    raise Clarification(message)
                proposed = requester
            elif proposed:
                try:
                    proposed = inventory.resolve(
                        "user", proposed, {}, allow_account_inflection=True
                    )["id"]
                except Clarification:
                    raise Clarification(message) from None
            if proposed is not None and proposed != account:
                raise Clarification(message)
            target = (
                REQUEST_ACCOUNT
                if requested == REQUEST_ACCOUNT
                and command.operation in NAMED_ACCOUNT_OPERATIONS
                else account
            )
            command = command.model_copy(update={"target": target})
        grounded.append(command)
    return grounded


def _check_model_dns_scope(
    plan_input: _PlanningInput, inventory: Inventory, commands: list[RoutineCommand]
) -> None:
    relevant = [
        command
        for command in commands
        if command.operation == "get_scoped_dns_list_assignments"
        or command.operation in _UNSCOPED_DNS_ASSIGNMENT_READS
    ]
    if not relevant:
        return
    scopes = dns_assignment_scopes(plan_input.prompt)
    en = plan_input.language == "en"
    if (
        not scopes
        and dns_assignment_topic(plan_input.prompt)
        and inventory.dns_subject_name_overlaps(plan_input.prompt)
    ):
        raise Clarification(
            "Several types match that name. Specify the type and name."
            if en
            else "Ta nazwa pasuje do kilku typów. Podaj typ i nazwę obiektu."
        )
    for command in relevant:
        if command.operation == "get_scoped_dns_list_assignments":
            if _MODEL_EFFECTIVE_DNS_SCOPE.search(normalized(plan_input.prompt)):
                raise Clarification(
                    "Do you mean direct list assignments or a DNS filtering decision for a specific domain and device?"
                    if en
                    else "Chodzi o bezpośrednio przypisane listy czy decyzję filtrowania DNS dla konkretnej domeny i urządzenia?"
                )
            if scopes and scopes != {command.scope}:
                raise Clarification(
                    "Which subject should I check: a zone, device, account or role?"
                    if en
                    else "Dla czego mam sprawdzić przypisania: strefy, urządzenia, konta czy roli?"
                )
        elif scopes and command.operation in _UNSCOPED_DNS_ASSIGNMENT_READS:
            raise Clarification(
                "Should I check assignments for that subject or give a router-wide overview?"
                if en
                else "Sprawdzić przypisania dla wskazanego obiektu czy podać podsumowanie całego routera?"
            )


def _is_role_read(command: RoutineCommand) -> bool:
    return command.scope == "role" and command.operation in _MODEL_ROLE_READS


def _ground_model_role_reads(
    plan_input: _PlanningInput, inventory: Inventory, commands: list[RoutineCommand]
) -> list[RoutineCommand]:
    if not any(_is_role_read(command) for command in commands):
        return commands
    mentioned = inventory.mentioned_read_roles(plan_input.prompt)
    message = (
        "Specify the role name." if plan_input.language == "en" else "Podaj nazwę roli."
    )
    if mentioned is None or len(mentioned) != 1:
        raise Clarification(message)
    role = next(iter(mentioned))
    grounded = []
    for command in commands:
        if _is_role_read(command):
            if command.target:
                try:
                    proposed = inventory.resolve(
                        "role", command.target, {}, allow_role_inflection=True
                    )["id"]
                except Clarification:
                    raise Clarification(message) from None
                if proposed != role:
                    raise Clarification(message)
            command = command.model_copy(update={"target": role})
        grounded.append(command)
    return grounded


def _ground_model_zone_reads(
    plan_input: _PlanningInput, inventory: Inventory, commands: list[RoutineCommand]
) -> list[RoutineCommand]:
    text = normalized(plan_input.prompt)
    named_scope = NAMED_ZONE_SCOPE.search(text) is not None
    mentioned: set[str] | None = None
    grounded = []
    en = plan_input.language == "en"
    for command in commands:
        operation = command.operation
        if operation == "get_zone_access":
            path = _MODEL_ZONE_DIRECTION.search(text)
            sources = inventory.mentioned_read_zones(path["source"]) if path else None
            destinations = (
                inventory.mentioned_read_zones(path["destination"]) if path else None
            )
            if not (
                sources
                and destinations
                and len(sources) == len(destinations) == 1
                and sources != destinations
            ):
                raise Clarification(
                    "Which direction should I check? Give the source and destination zones."
                    if en
                    else "W którym kierunku? Podaj strefę źródłową i docelową."
                )
            if not (
                _matches_model_zone(inventory, command.target, sources)
                and _matches_model_zone(inventory, command.peer, destinations)
            ):
                raise Clarification(
                    "Confirm the source and destination zones."
                    if en
                    else "Doprecyzuj strefę źródłową i docelową."
                )
            grounded.append(
                command.model_copy(
                    update={
                        "target": next(iter(sources)),
                        "peer": next(iter(destinations)),
                    }
                )
            )
            continue
        if operation in _MODEL_GLOBAL_ZONE_READS and named_scope:
            raise Clarification(
                "Should I check this zone or all zones?"
                if en
                else "Sprawdzić tę strefę czy wszystkie strefy?"
            )
        if (
            operation in _MODEL_NAMED_ZONE_READS
            or (
                operation in _MODEL_OPTIONAL_ZONE_READS
                and (command.target or named_scope)
            )
            or (operation in _MODEL_SCOPED_ZONE_READS and command.scope == "zone")
        ):
            if mentioned is None:
                mentioned = inventory.mentioned_read_zones(plan_input.prompt)
            if (
                not mentioned
                or len(mentioned) != 1
                or not _matches_model_zone(inventory, command.target, mentioned)
            ):
                raise Clarification(
                    "Specify the zone to check."
                    if en
                    else "Podaj nazwę strefy do sprawdzenia."
                )
            command = command.model_copy(update={"target": next(iter(mentioned))})
        grounded.append(command)
    return grounded


def _matches_model_zone(
    inventory: Inventory, target: str | None, allowed: set[str]
) -> bool:
    if target is None:
        return True
    try:
        return inventory.resolve("zone", target, {})["id"] in allowed
    except Clarification:
        return False


def _ground_model_device_reads(
    plan_input: _PlanningInput, inventory: Inventory, commands: list[RoutineCommand]
) -> list[RoutineCommand]:
    grounded = []
    mentioned: set[str] | None = None
    text = normalized(plan_input.prompt)
    remainder = _MODEL_DEVICE_FOLLOWUP.sub(" ", text)
    followup = remainder != text
    for command in commands:
        operation = command.operation
        is_pair = operation in _MODEL_DEVICE_PAIR_READS
        if not (
            is_pair
            or operation in {"get_device", "get_threat_connection_history"}
            or (
                operation == "get_scoped_dns_list_assignments"
                and command.scope == "device"
            )
        ):
            grounded.append(command)
            continue
        if mentioned is None:
            mentioned = inventory.mentioned_read_devices(
                remainder if followup else plan_input.prompt,
                plan_input.owner[0],
                explicit_only=followup,
            )
        allowed = mentioned
        references: dict[str, str] = {}
        previous = plan_input.last_device_read
        if (
            not is_pair
            and not mentioned
            and previous is not None
            and time.monotonic() - previous[2] < _DEVICE_DIAGNOSTIC_TTL_SECONDS
            and followup
            and any(
                row["id"] == previous[0] and row.get("mac") == previous[1]
                for row in inventory.devices
            )
        ):
            allowed = {previous[0]}
            references["device"] = previous[0]

        def verify(target: str | None) -> str:
            if target is None and not is_pair and len(allowed) == 1:
                return next(iter(allowed))
            if allowed and target:
                try:
                    row = inventory.resolve("device", target, references)
                except Clarification:
                    pass
                else:
                    if row["id"] in allowed:
                        return row["id"]
            raise Clarification(
                ("Podaj nazwy obu urządzeń." if is_pair else "Podaj nazwę urządzenia.")
                if plan_input.language == "pl"
                else (
                    "Specify both device names."
                    if is_pair
                    else "Specify the device name."
                )
            )

        updates = {"target": verify(command.target)}
        if is_pair:
            updates["peer"] = verify(command.peer)
        grounded.append(command.model_copy(update=updates))
    return grounded


def _read_address_context(
    step: actions.PreparedStep,
    result: dict,
    observed_at: float,
    previous: _AddressContext | None,
) -> _AddressContext | None:
    if not result.get("success", True):
        return None
    if step.operation != "get_device":
        return _address_observation(step.operation, observed_at, previous)
    if step.params.get("presence_only"):
        return None
    view = step.params.get("device_view")
    if view == "ipv6_addresses":
        return _AddressContext("device", 6, observed_at)
    data = result.get("data")
    if (
        view is not None
        or not isinstance(data, dict)
        or not isinstance(data.get("ip"), str)
    ):
        return None
    try:
        version = ip_address(data["ip"]).version
    except ValueError:
        return None
    return _AddressContext("device", version, observed_at)


def _read_speech(results: list[dict], language: str) -> str:
    parts = [
        text
        for result in results
        if (
            text := str(
                result.get("_speech_text") or result.get("message") or ""
            ).strip()
        )
    ]
    speech = " ".join(parts)
    if len(results) < 2 or len(speech) <= MAX_TTS_LENGTH:
        return speech

    notice = (
        "Pełne wyniki są w panelu."
        if language == "pl"
        else "The full results are shown in the panel."
    )
    complete = []
    remaining = MAX_TTS_LENGTH - len(notice)
    for part in parts:
        remaining -= len(part) + 1
        if remaining < 0:
            break
        complete.append(part)
    return " ".join([*complete, notice])


def _read_reply_details(results: list[dict]) -> dict:
    details: dict = {
        "results": [
            {key: value for key, value in result.items() if key != "_speech_text"}
            for result in results
        ]
    }
    sources = []
    for result in results:
        data = result.get("data")
        if isinstance(data, dict) and isinstance(links := data.get("news_links"), list):
            sources.extend(links)
    if sources:
        details["sources"] = sources[:12]
    return details


async def _finish_plan(
    plan_input: _PlanningInput,
    state: Conversation,
    inventory: Inventory,
    prepared: list[actions.PreparedStep],
    references: dict,
    generation: int,
    diagnostic_context: _DeviceDiagnosticRequest | None,
) -> dict:
    prompt, request, user, language, owner = (
        plan_input.prompt,
        plan_input.request,
        plan_input.user,
        plan_input.language,
        plan_input.owner,
    )
    if all(step.operation in READ_OPERATIONS for step in prepared):
        results = await actions.execute_reads(
            prepared, inventory, request, user, language
        )
        message = "; ".join(str(r.get("message", "")) for r in results)
        route = _route_source_context(prepared, results)
        if state.read_generation == generation:
            state.references.update(references)
            if diagnostic_context and (domain := prepared[0].params.get("domain")):
                diagnostic_context = replace(diagnostic_context, dns_domain=domain)
            if (
                diagnostic_context
                and diagnostic_context.wifi
                and prepared[0].params.get("device_view") not in _DEVICE_WIFI_VIEWS
            ):
                diagnostic_context = replace(diagnostic_context, wifi=False)
            if (
                diagnostic_context
                and diagnostic_context.endpoint
                and (
                    prepared[0].params.get("device_view") != "internet_destination"
                    or not results[0].get("success")
                )
            ):
                diagnostic_context = replace(diagnostic_context, endpoint=None)
            observed_at = time.monotonic()
            address_context = None
            for step, result in zip(prepared, results, strict=True):
                address_context = _read_address_context(
                    step, result, observed_at, address_context
                )
            last_operations = {step.operation for step in prepared[-2:]}
            if last_operations == {
                "get_wan_address",
                "get_wan_ipv6_address",
            }:
                address_context = _AddressContext("wan", None, observed_at)
            elif last_operations == {"get_wan_ipv4_gateway", "get_wan_ipv6_gateway"}:
                address_context = _AddressContext(
                    "wan", None, observed_at, gateway=True
                )
            last_step, last_result = prepared[-1], results[-1]
            last_data = last_result.get("data")
            last_device_read = None
            if (
                len(prepared) == 1
                and last_step.operation == "get_device"
                and last_result.get("success")
                and isinstance(device_id := last_step.params.get("target"), str)
                and isinstance(mac := last_step.params.get("mac"), str)
            ):
                last_device_read = (device_id, mac, observed_at)
            update_storage_checks = (
                len(prepared) == 2 and last_operations == _UPDATE_STORAGE_CHECKS
            )
            panel_pages = panel_guide.destinations_for_statuses(
                (("get_update_status", None),)
                if update_storage_checks
                else ((step.operation, step.params.get("target")) for step in prepared)
            )
            _remember(
                state,
                prompt,
                message,
                route_source_request=route,
                device_diagnostic_request=(
                    diagnostic_context or _device_diagnostic_context(prepared, results)
                ),
                last_device_read=last_device_read,
                address_context=address_context,
                memory_status_seen_at=(
                    observed_at
                    if len(prepared) == 1
                    and last_step.operation in _MEMORY_STATUS_OPERATIONS
                    and last_result.get("success")
                    else None
                ),
                panel_topic=(panel_pages, observed_at) if panel_pages else None,
                service_health_seen_at=(
                    observed_at
                    if last_step.operation in _SERVICE_HEALTH_OPERATIONS
                    else None
                ),
                backup_question=(
                    ("update_storage_checks", observed_at)
                    if update_storage_checks
                    else None
                ),
                zone_count_question=_zone_count_observation(
                    last_step.operation,
                    time.monotonic(),
                    bool(last_result.get("success")),
                    requested_zone=last_step.params.get("target"),
                    resolved_zone=(
                        last_data.get("zone_id")
                        if isinstance(last_data, dict)
                        else None
                    ),
                ),
                anomaly_alert_question=(
                    _anomaly_alert_observation(prepared[0].operation, time.monotonic())
                    if len(prepared) == 1
                    else None
                ),
                admin_wan_seen_at=(
                    time.monotonic()
                    if len(prepared) == 1
                    and prepared[0].operation in _ADMIN_WAN_OPERATIONS
                    else None
                ),
                ips_history_seen_at=(
                    time.monotonic()
                    if len(prepared) == 1
                    and prepared[0].operation == "get_ips_drop_history"
                    else None
                ),
                threat_ip_target=(
                    _threat_ip_observation(
                        prepared[0].operation,
                        prepared[0].params.get("destination"),
                        time.monotonic(),
                    )
                    if len(prepared) == 1
                    else None
                ),
                package_target=(
                    _package_observation(
                        prepared[0].operation, results[0].get("data"), time.monotonic()
                    )
                    if len(prepared) == 1
                    else None
                ),
            )
        await _audit._safe_log_audit(
            "assistant_read",
            user.username,
            {"operations": [s.operation for s in prepared]},
        )
        return {
            "success": any(result.get("success", True) for result in results),
            "message": message,
            "speech_text": _read_speech(results, language),
            **(
                {"needs_clarification": True}
                if route is not None
                or any(result.get("needs_clarification") for result in results)
                else {}
            ),
            "details": _read_reply_details(results),
        }
    if _conversations.get(owner) is not state:
        return {
            "success": False,
            "message": (
                "Kontekst rozmowy został usunięty. Powtórz polecenie."
                if language == "pl"
                else "The conversation context was cleared. Repeat the request."
            ),
            "needs_clarification": True,
        }
    for key in list(_pending):
        if not _pending[key].running and (
            _confirmation_expired(_pending[key])
            or (_pending[key].owner == owner and _pending[key].result is None)
        ):
            del _pending[key]
    while len(_pending) >= 128:
        old = next((key for key, item in _pending.items() if not item.running), None)
        if old is None:
            raise HTTPException(429, "Assistant is busy")
        del _pending[old]
    token = secrets.token_urlsafe(24)
    _pending[token] = Pending(owner, prepared, prompt)
    message = (
        "Potwierdź proponowane zmiany."
        if language == "pl"
        else "Confirm the proposed changes."
    )
    if state.read_generation == generation:
        _remember(state, prompt, message, status="proposed")
    return {
        "success": True,
        "message": message,
        "requires_confirmation": True,
        "confirmation_token": token,
        "steps": [s.label for s in prepared],
    }


def _route_source_context(
    prepared: list[actions.PreparedStep], results: list[dict]
) -> _RouteSourceRequest | None:
    if len(prepared) != 1:
        return None
    params = prepared[0].params
    data = results[0].get("data") or {}
    if params.get("device_view") != "route_preview" or not data.get("source_choices"):
        return None
    return _RouteSourceRequest(
        params["target"],
        params["mac"],
        params["destination"],
        time.monotonic(),
        params.get("route_selectors"),
    )


def _device_diagnostic_context(
    prepared: list[actions.PreparedStep], results: list[dict]
) -> _DeviceDiagnosticRequest | None:
    if len(prepared) != 1:
        return None
    step = prepared[0]
    params = step.params
    if step.operation != "get_device" or not params.get("mac"):
        return None
    view = params.get("device_view")
    if view in _DEVICE_WIFI_VIEWS and results[0].get("success"):
        return _DeviceDiagnosticRequest(
            params["target"], params["mac"], time.monotonic(), wifi=True
        )
    if view == "internet_destination" and results[0].get("success"):
        data = results[0].get("data", {})
        if (
            isinstance(data, dict)
            and isinstance(address := data.get("destination"), str)
            and isinstance(port := data.get("port"), int)
        ):
            return _DeviceDiagnosticRequest(
                params["target"],
                params["mac"],
                time.monotonic(),
                endpoint=(address, port),
            )
    if view == "internet_diagnostics" and results[0].get("success"):
        return _DeviceDiagnosticRequest(
            params["target"],
            params["mac"],
            time.monotonic(),
            requester_ip=params.get("diagnostic_requester_ip"),
        )
    if view in {
        "dns_observation",
        "dns_conditional_observation",
        "dns_preview",
        "browser_simulation",
        "browser_diagnostics",
    }:
        requester_ip = params.get("diagnostic_requester_ip")
        if requester_ip is not None and not results[0].get("success"):
            return None
        data = results[0].get("data")
        if isinstance(data, dict) and isinstance(domain := data.get("domain"), str):
            return _DeviceDiagnosticRequest(
                params["target"],
                params["mac"],
                time.monotonic(),
                dns_domain=domain,
                requester_ip=requester_ip,
            )
    return None


async def _semantic_knowledge_reply(
    engine, prompt: str, language: str, matches: tuple[knowledge.TopicMatch, ...]
) -> dict:
    from anyio import to_thread

    choices = tuple(
        " / ".join(
            dict.fromkeys(
                name
                for name in (
                    phrase,
                    article.polish_topic or article.aliases[0],
                    article.english_topic,
                )
                if name
            )
        )
        for article, phrase in matches
    )
    selected = await to_thread.run_sync(engine.select_knowledge_topic, prompt, choices)
    if type(selected) is int and 0 <= selected < len(matches):
        return knowledge.render_articles((matches[selected].article,), language)
    message = (
        "Które pojęcie sieciowe mam wyjaśnić?"
        if language == "pl"
        else "Which networking concept would you like explained?"
    )
    return {"success": False, "message": message, "needs_clarification": True}


async def plan(
    engine,
    prompt,
    identifier,
    request,
    user,
    language,
    *,
    direct: RoutineCommand | RoutinePlan | None = None,
):
    owner = (user.username, str(identifier))
    state = conversation(user.username, identifier)
    plan_input = _PlanningInput(prompt, owner, request, user, language)
    direct, early_reply = await _check_direct_plan(plan_input, state, direct)
    if early_reply is not None:
        return early_reply
    plan_input = replace(plan_input, last_device_read=state.last_device_read)
    state.diagnostic_domain_request = None
    state.panel_topic = None
    state.route_source_request = None
    state.device_diagnostic_request = None
    state.last_device_read = None
    state.port_forwarding_at = None
    state.address_context = None
    state.memory_status_seen_at = None
    state.zone_address_question_at = None
    state.dns_assignment_question = None
    state.threat_ip_target = None
    state.package_target = None
    state.ai_usage_question = None
    state.dns_filter_seen_at = None
    state.wifi_seen_at = None
    state.service_health_seen_at = None
    state.backup_question = None
    state.zone_count_question = None
    state.anomaly_alert_question = None
    state.admin_wan_seen_at = None
    state.ips_history_seen_at = None
    state.read_generation += 1
    generation = state.read_generation
    try:
        if direct is None and (matches := knowledge.educational_candidates(prompt)):
            reply = await _semantic_knowledge_reply(engine, prompt, language, matches)
            if state.read_generation == generation:
                _remember(state, prompt, reply["message"])
            return reply
        inventory, interpreted, read_only = await _interpret_plan(
            engine, plan_input, state, direct
        )
        if interpreted.question or not interpreted.steps:
            message = interpreted.question or (
                "Jakie ustawienie mam zmienić?"
                if language == "pl"
                else "What should I check or change?"
            )
            if state.read_generation == generation:
                _remember(state, prompt, message)
            return {"success": False, "message": message, "needs_clarification": True}
        references = dict(state.references)
        has_changes = any(
            command.operation not in READ_OPERATIONS for command in interpreted.steps
        )
        if direct is None and any(
            command.operation == "get_security_news" for command in interpreted.steps
        ):
            raise Clarification(
                "Aby pobrać nagłówki, poproś o aktualności bezpieczeństwa."
                if language == "pl"
                else "Ask for security news to fetch headlines."
            )
        if read_only and has_changes:
            raise Clarification(
                "Model zaproponował zmianę zamiast odczytu danych. Powtórz pytanie. / "
                "The model proposed a change instead of reading data. Please repeat the question."
            )
        if direct is None and has_changes:
            current = await load_inventory()
            if not planning_catalog_is_current(inventory, current):
                raise Clarification(
                    "Konfiguracja routera się zmieniła. Powtórz polecenie."
                    if language == "pl"
                    else "The router configuration changed. Please repeat your request."
                )
            inventory = current
        prepared = await _prepare_plan_steps(
            plan_input, inventory, interpreted.steps, references, direct
        )
    except Clarification as exc:
        message = str(exc)
        if state.read_generation == generation:
            _remember(state, prompt, message)
        return {"success": False, "message": message, "needs_clarification": True}
    if isinstance(direct, _DeviceDiagnosticPlan) and (
        state.read_generation != generation
        or time.monotonic() - direct.context.asked_at >= _DEVICE_DIAGNOSTIC_TTL_SECONDS
    ):
        return {
            "success": False,
            "message": _device_diagnostic_expired(language),
            "needs_clarification": True,
        }
    return await _finish_plan(
        plan_input,
        state,
        inventory,
        prepared,
        references,
        generation,
        direct.context if isinstance(direct, _DeviceDiagnosticPlan) else None,
    )


def _address_observation(
    operation: str, observed_at: float, previous: _AddressContext | None
) -> _AddressContext | None:
    if operation == "get_router_lan_ipv4":
        return _AddressContext("lan", 4, observed_at)
    if operation == "get_router_lan_ipv6":
        return _AddressContext("lan", 6, observed_at)
    if (version := _WAN_ADDRESS_OPERATIONS.get(operation)) is not None:
        return _AddressContext(
            "wan",
            version,
            observed_at,
            gateway=operation in {"get_wan_ipv4_gateway", "get_wan_ipv6_gateway"},
        )
    if operation in _WAN_LINK_OPERATIONS:
        if previous is not None and previous.scope == "wan":
            return previous
        return _AddressContext("wan", 4, observed_at, link_only=True)
    return None


async def plan_status(
    prompt,
    identifier,
    user,
    language,
    *,
    operation: str,
    request=None,
    target: str | None = None,
    traffic_hours: int | None = None,
    traffic_class: TrafficClass | None = None,
    calendar_period: str | None = None,
) -> dict:
    state = conversation(user.username, identifier)
    previous_address = _active_address_context(state)
    state.incident_observation = None
    state.dns_request = None
    state.diagnostic_domain_request = None
    state.panel_topic = None
    state.dns_filter_seen_at = None
    state.wifi_seen_at = None
    state.service_health_seen_at = None
    state.backup_question = None
    state.zone_count_question = None
    state.anomaly_alert_question = None
    state.admin_wan_seen_at = None
    state.ips_history_seen_at = None
    state.port_forwarding_at = None
    state.route_source_request = None
    state.device_diagnostic_request = None
    state.last_device_read = None
    state.address_context = None
    state.memory_status_seen_at = None
    state.zone_address_question_at = None
    state.dns_assignment_question = None
    state.threat_ip_target = None
    state.package_target = None
    state.ai_usage_question = None
    state.read_generation += 1
    generation = state.read_generation
    result = await read_status(
        operation,
        language,
        request=request,
        target=target,
        traffic_hours=traffic_hours,
        traffic_class=traffic_class,
        **({"calendar_period": calendar_period} if calendar_period is not None else {}),
    )
    if state.read_generation == generation:
        observed_at = time.monotonic()
        domain = result.details.get("domain")
        pages = panel_guide.destinations_for_statuses(((operation, target),))
        _remember(
            state,
            prompt,
            result.message,
            panel_topic=(pages, observed_at) if pages else None,
            incident_observation=incident_context.observation(result, observed_at),
            dns_filter_seen_at=(
                observed_at if operation in _DNS_FILTER_STATUS_OPERATIONS else None
            ),
            wifi_seen_at=observed_at if operation in _WIFI_TOPIC_OPERATIONS else None,
            service_health_seen_at=(
                observed_at if operation in _SERVICE_HEALTH_OPERATIONS else None
            ),
            backup_question=(
                (operation, observed_at)
                if operation in _BACKUP_TOPIC_OPERATIONS
                or operation in _STORAGE_TOPIC_OPERATIONS
                or operation == "get_update_download_space"
                or (
                    operation == "get_update_outcome"
                    and result.details.get("outcome") in _UPDATE_STORAGE_OUTCOMES
                )
                else None
            ),
            zone_count_question=_zone_count_observation(
                operation,
                observed_at,
                result.success,
                requested_zone=target,
                resolved_zone=result.details.get("zone_id"),
            ),
            anomaly_alert_question=_anomaly_alert_observation(operation, observed_at),
            admin_wan_seen_at=(
                observed_at if operation in _ADMIN_WAN_OPERATIONS else None
            ),
            ips_history_seen_at=(
                observed_at if operation == "get_ips_drop_history" else None
            ),
            dns_request=(
                _DnsQuestion(
                    domain, observed_at, preview=operation == "get_client_dns_preview"
                )
                if operation
                in {
                    "get_client_dns_decision",
                    "get_client_dns_conditional_decision",
                    "get_client_dns_preview",
                }
                and isinstance(domain, str)
                else None
            ),
            port_forwarding_at=(
                observed_at if operation == "get_port_forwarding_status" else None
            ),
            address_context=(
                _address_observation(operation, observed_at, previous_address)
                if result.success
                else None
            ),
            memory_status_seen_at=(
                observed_at
                if operation in _MEMORY_STATUS_OPERATIONS and result.success
                else None
            ),
            threat_ip_target=_threat_ip_observation(
                operation, result.target, observed_at
            ),
            package_target=_package_observation(operation, result.details, observed_at),
            ai_usage_question=(
                _AIUsageQuestion(result.target, observed_at)
                if operation == "get_ai_usage" and result.success
                else None
            ),
        )
    await _audit._safe_log_audit(
        "assistant_read", user.username, {"operations": [result.action]}
    )
    return {
        "success": result.success,
        "message": result.message,
        "speech_text": result.speech_text,
        "details": _read_reply_details(
            [{"message": result.message, "data": result.details}]
        ),
    }


def _confirmation_conflict() -> HTTPException:
    return HTTPException(
        409,
        {
            "message": "Plan wygasł. Powtórz polecenie. / Plan expired. Repeat the request."
        },
    )


async def confirm(token, identifier, request, user, language):
    pending = _pending.get(token)
    if (
        pending is None
        or pending.owner != (user.username, str(identifier))
        or _confirmation_expired(pending)
    ):
        raise _confirmation_conflict()
    if pending.result is not None:
        return pending.result
    if pending.running:
        raise HTTPException(
            409, {"message": "Zmiana jest wykonywana. / The change is already running."}
        )
    pending.running = True
    try:
        state = conversation(user.username, identifier)
        state.route_source_request = None
        state.device_diagnostic_request = None
        state.last_device_read = None
        state.diagnostic_domain_request = None
        state.panel_topic = None
        state.port_forwarding_at = None
        state.threat_ip_target = None
        state.package_target = None
        state.ai_usage_question = None
        state.dns_filter_seen_at = None
        state.service_health_seen_at = None
        state.backup_question = None
        state.zone_count_question = None
        state.anomaly_alert_question = None
        state.admin_wan_seen_at = None
        state.ips_history_seen_at = None
        state.read_generation += 1
        inventory = await load_inventory()
        if _confirmation_expired(pending):
            del _pending[token]
            raise _confirmation_conflict()
        try:
            _validate_confirmation_inventory(pending, inventory)
            await _validate_confirmation_references(pending)
        except HTTPException:
            del _pending[token]
            await _audit._safe_log_audit(
                "assistant_refused",
                user.username,
                {"reason": "confirmation_target_changed"},
            )
            raise
        if _confirmation_expired(pending):
            del _pending[token]
            raise _confirmation_conflict()
        progress = _ConfirmationProgress()
        try:
            return await _execute_confirmed_plan(
                pending, inventory, state, request, user, language, progress
            )
        except (asyncio.CancelledError, Exception):
            if progress.change_dispatched and pending.result is None:
                _record_confirmed_result(
                    pending,
                    state,
                    progress.results,
                    language,
                    interrupted=len(progress.results) < len(pending.steps),
                )
            raise
    finally:
        pending.running = False


async def _validate_confirmation_references(pending: Pending) -> None:
    from ...core.database import db
    from ...core.database_keys import DatabaseKeys

    checks = {}
    for step in pending.steps:
        for before in step.preconditions:
            if not before.get("primary"):
                continue
            kind, identifier = before["kind"], before["id"]
            if kind == "zone":
                key = DatabaseKeys.network_zone_key(identifier)
                fields = ("zone_id", "zone_name")
            else:
                key = DatabaseKeys.dns_policy_key(identifier)
                fields = ("policy_id", "name")
            check = (
                fields,
                identifier,
                before["row"]["name"],
                before.get("definition_digest"),
            )
            if key in checks and checks[key] != check:
                raise _confirmation_conflict()
            checks[key] = check
    if not checks:
        return
    rows = await optional_read(db.mget_primary(list(checks)), timeout=1.5)
    if rows is None or len(rows) != len(checks):
        raise HTTPException(
            409,
            {
                "message": "Nie można potwierdzić konfiguracji. Powtórz polecenie. / Configuration could not be verified. Repeat the request."
            },
        )
    for row, (fields, identifier, label, digest) in zip(
        rows, checks.values(), strict=True
    ):
        if (
            not isinstance(row, dict)
            or row.get(fields[0]) != identifier
            or row.get(fields[1]) != label
            or (
                digest is not None
                and actions.dns_policy_definition_digest(row) != digest
            )
        ):
            raise HTTPException(
                409,
                {
                    "message": "Dane zmieniły się. Powtórz polecenie. / Data changed. Repeat the request."
                },
            )


def _validate_confirmation_inventory(pending: Pending, inventory: Inventory) -> None:
    for step in pending.steps:
        for before in step.preconditions:
            try:
                current = inventory.resolve(before["kind"], before["id"], {})
            except Clarification as exc:
                raise HTTPException(
                    409, {"message": "Data changed. Repeat the request."}
                ) from exc
            if current != before["row"]:
                raise HTTPException(
                    409,
                    {
                        "message": "Dane zmieniły się. Powtórz polecenie. / Data changed. Repeat the request."
                    },
                )


async def _execute_confirmed_plan(
    pending: Pending,
    inventory: Inventory,
    state: Conversation,
    request,
    user,
    language: str,
    progress: _ConfirmationProgress,
):
    inventory_changed = False
    for step in pending.steps:
        try:
            if step.operation in READ_OPERATIONS:
                if inventory_changed:
                    inventory = await load_inventory()
                    inventory_changed = False
                if step.operation == "get_device" and step.params.get("target"):
                    if step.params.get("device_view") == "dhcp_gateway" and (
                        peer := step.params.get("diagnostic_requester_ip")
                    ):
                        if peer != _diagnostic_requester_ip(request, language):
                            raise Clarification(_device_diagnostic_expired(language))
                    row = inventory.resolve("device", step.params["target"], {})
                    step = step.model_copy(
                        update={
                            "params": {
                                **step.params,
                                "data": row,
                                "name": row.get("name") or row["id"],
                            }
                        }
                    )
            else:
                progress.change_dispatched = True
            result = await actions.execute(
                step, inventory, request, user, language=language
            )
        except Exception as exc:
            detail = (
                str(exc)
                if isinstance(exc, Clarification)
                else getattr(exc, "detail", None)
            )
            message = (
                detail.get("message")
                if isinstance(detail, dict)
                else detail if isinstance(detail, str) else None
            )
            result = {
                "success": False,
                "message": message
                or (
                    "Nie udało się wykonać operacji."
                    if language == "pl"
                    else "The operation failed."
                ),
            }
        if "_internet_rule" in result:
            applied_rule = result.pop("_internet_rule")
            restore_rule = result.pop("_internet_restore")
            if step.operation == "restore_internet":
                state.references.pop("previous_internet", None)
            else:
                state.references["previous_internet"] = {
                    "scope": step.params["scope"],
                    "target": step.params["rule_target"],
                    "rule": restore_rule,
                    "applied": applied_rule,
                }
        if result.get("applied") is False:
            result["success"] = False
            result["message"] = (
                "Zapisano regułę, ale zastosowanie nie powiodło się. / Rule saved, but enforcement failed."
            )
        progress.results.append(
            {"operation": step.operation, "label": step.label, **result}
        )
        if result.get("success") is not False:
            _remember_confirmed_references(state, step)
        await _audit._safe_log_audit(
            "assistant_action",
            user.username,
            {
                "operation": step.operation,
                "scope": step.params.get("scope"),
                "target": step.params.get("target") or step.params.get("username"),
                "success": result.get("success", True),
            },
        )
        if result.get("success") is False:
            break
        if step.operation not in READ_OPERATIONS:
            inventory_changed = True
    return _record_confirmed_result(pending, state, progress.results, language)


def _record_confirmed_result(
    pending: Pending,
    state: Conversation,
    results: list[dict],
    language: str,
    *,
    interrupted: bool = False,
) -> dict:
    success = len(results) == len(pending.steps) and all(
        r.get("success", True) for r in results
    )
    prefix = (
        ("Zlecono" if language == "pl" else "Requested")
        if success
        else (
            "Wynik częściowy / błąd" if language == "pl" else "Partial result / error"
        )
    )
    summary = "; ".join(str(r.get("message") or r["label"]) for r in results)
    message = f"{prefix}: {summary}"
    details = _read_reply_details(results)
    if interrupted:
        message = (
            "Wykonanie zostało przerwane. Sprawdź stan w panelu przed ponownym zleceniem zmiany."
            if language == "pl"
            else "Execution was interrupted. Check the current state in the panel before requesting the change again."
        )
        if summary:
            message += (
                f" Wyniki ukończonych kroków — {summary}"
                if language == "pl"
                else f" Completed step results — {summary}"
            )
        details["execution_interrupted"] = True
    pending.result = {
        "success": success,
        "message": message,
        "details": details,
    }
    _remember(
        state, pending.prompt, message, status="executed" if success else "failed"
    )
    return pending.result


def _remember_confirmed_references(
    state: Conversation, step: actions.PreparedStep
) -> None:
    state.references.update(step.references)
    if step.params.get("previous_zone"):
        state.references["previous_zone"] = step.params["previous_zone"]
    if "previous_policy" in step.params:
        state.references["previous_policy"] = {
            "scope": step.params["scope"],
            "target": step.params["target"],
            "policy": step.params["previous_policy"],
            "options": step.dns_previous_options,
        }


async def cancel(token, identifier, user):
    pending = _pending.get(token)
    if (
        pending
        and pending.owner == (user.username, str(identifier))
        and not pending.running
        and pending.result is None
    ):
        del _pending[token]
        _remember(
            conversation(user.username, identifier),
            pending.prompt,
            "The proposed changes were cancelled without execution.",
            status="cancelled",
        )
        await _audit._safe_log_audit("assistant_cancelled", user.username, {})
    return {"success": True}
