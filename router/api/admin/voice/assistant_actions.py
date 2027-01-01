from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, ValidationError

from ...network.dns_filter.models import dns_policy_definition_digest
from .assistant_context import (
    Clarification,
    Inventory,
    normalized,
    read_primary_user_rows,
)
from .assistant_models import (
    LAST_DEVICE,
    NAMED_ACCOUNT_OPERATIONS,
    OWN_PASSKEY_OPERATIONS,
    READ_OPERATIONS,
    REQUEST_ACCOUNT,
    STATUS_OPERATIONS,
    TRAFFIC_SUMMARY_OPERATIONS,
    RoutineCommand,
)
from .dispatcher import ExecutionResult
from .status_reads import read_status
from .status_sources import optional_read

_STEP_LABELS = {
    "get_status": ("Sprawdź stan sieci", "Check network status"),
    "get_doq_status": ("Sprawdź DoQ na routerze", "Check the router’s DoQ listener"),
    "get_doh_status": ("Sprawdź DoH na routerze", "Check the router’s DoH listener"),
    "get_voice_feedback_status": (
        "Sprawdź odczytywanie odpowiedzi",
        "Check spoken voice feedback",
    ),
    "list_piper_voices": ("Pokaż głosy Pipera", "Show Piper voices"),
    "get_speech_recognition_status": (
        "Sprawdź rozpoznawanie mowy",
        "Check speech recognition",
    ),
    "get_internet_diagnostics": (
        "Sprawdź pomiary internetu i łącze WAN",
        "Check internet probes and WAN link",
    ),
    "get_wan_address": ("Sprawdź adres WAN", "Check the WAN address"),
    "get_router_lan_ipv4": (
        "Sprawdź adres IPv4 routera w LAN",
        "Check the router IPv4 address on LAN",
    ),
    "get_router_lan_ipv6": (
        "Sprawdź adres IPv6 routera w LAN",
        "Check the router IPv6 address on LAN",
    ),
    "get_wan_ipv4_subnet": ("Sprawdź maskę IPv4 na WAN", "Check the WAN IPv4 mask"),
    "get_wan_dhcp_lease": ("Sprawdź dzierżawę DHCP WAN", "Check the WAN DHCP lease"),
    "get_wan_interface_mtu": ("Sprawdź MTU WAN", "Check the WAN MTU"),
    "get_wan_packet_status": (
        "Sprawdź liczniki błędów WAN",
        "Check WAN error counters",
    ),
    "get_wan_live_traffic": (
        "Sprawdź bieżący ruch na WAN",
        "Check current WAN traffic",
    ),
    "get_wan_uplink_addresses": (
        "Sprawdź adresy łączy WAN",
        "Check WAN uplink addresses",
    ),
    "get_wan_ipv4_gateway": ("Sprawdź bramę IPv4 na WAN", "Check the WAN IPv4 gateway"),
    "get_wan_ipv6_gateway": ("Sprawdź bramę IPv6 na WAN", "Check the WAN IPv6 gateway"),
    "get_wan_change_status": ("Sprawdź stan zmiany WAN", "Check WAN change status"),
    "get_policy_routing_status": ("Sprawdź reguły routingu", "Check routing rules"),
    "get_policy_rule": (
        "Sprawdź regułę routingu według priorytetu",
        "Check a routing rule by priority",
    ),
    "get_vpn_kill_switch": (
        "Sprawdź blokadę awaryjną VPN",
        "Check the VPN kill switch",
    ),
    "get_destination_route": (
        "Sprawdź trasę do adresu",
        "Check the route to an address",
    ),
    "get_wan_sqm_status": ("Sprawdź kolejkę SQM na WAN", "Check WAN SQM"),
    "get_frr_status": ("Sprawdź stan FRR", "Check FRR status"),
    "get_frr_blackhole": (
        "Sprawdź trasę blackhole FRR",
        "Check an FRR blackhole route",
    ),
    "get_frr_peers": ("Sprawdź sesje FRR", "Check FRR peer state"),
    "get_bgp_peer_status": ("Sprawdź sąsiada BGP", "Check the BGP peer"),
    "get_ospf_peer_status": ("Sprawdź sąsiada OSPF", "Check the OSPF neighbor"),
    "get_bfd_peer_status": ("Sprawdź sesję BFD", "Check the BFD session"),
    "get_wan_connection_status": (
        "Sprawdź tryb i stan łącza WAN",
        "Check the WAN mode and link",
    ),
    "get_wan_ipv6_address": ("Sprawdź IPv6 na WAN", "Check IPv6 on WAN"),
    "get_ipv6_delegation_status": (
        "Sprawdź delegację i trasę IPv6",
        "Check IPv6 delegation and route",
    ),
    "get_public_ipv4": ("Sprawdź publiczny IPv4 na WAN", "Check public IPv4 on WAN"),
    "get_zone_labels": ("Pokaż etykiety stref", "Show zone labels"),
    "get_zone_statistics": ("Sprawdź statystyki stref", "Check zone statistics"),
    "get_online_device_count": ("Policz urządzenia online", "Count online devices"),
    "get_online_device_list": ("Pokaż urządzenia online", "Show online devices"),
    "get_zone_online_devices": (
        "Policz urządzenia online w strefach",
        "Count online devices by zone",
    ),
    "get_zone_configuration": (
        "Sprawdź zapisaną konfigurację strefy",
        "Check stored zone configuration",
    ),
    "get_zone_ipv6_warnings": (
        "Sprawdź ostrzeżenia IPv6 dla stref",
        "Check zone IPv6 warnings",
    ),
    "get_egress_ipv4": ("Sprawdź IPv4 widziany w internecie", "Check external IPv4"),
    "get_egress_ipv6": ("Sprawdź IPv6 widziany w internecie", "Check external IPv6"),
    "get_wifi_status": ("Sprawdź stan Wi-Fi", "Check Wi-Fi status"),
    "get_requester_wifi_link": (
        "Sprawdź połączenie tego urządzenia z Wi-Fi routera",
        "Check this device's link to the router's Wi-Fi",
    ),
    "get_wifi_setup_prompt_status": (
        "Sprawdź komunikat konfiguracji Wi-Fi",
        "Check the Wi-Fi setup prompt",
    ),
    "get_config_value": ("Odczytaj zapisaną konfigurację", "Read a saved setting"),
    "get_wifi_clients": ("Sprawdź klientów Wi-Fi", "Check connected Wi-Fi clients"),
    "get_wifi_security": (
        "Sprawdź uwierzytelnianie Wi-Fi",
        "Check Wi-Fi authentication",
    ),
    "get_wifi_radio": ("Sprawdź kanał radia Wi-Fi", "Check the Wi-Fi radio channel"),
    "get_wifi_client_limits": (
        "Sprawdź limity klientów Wi-Fi",
        "Check Wi-Fi client limits",
    ),
    "get_wifi_ssid_visibility": (
        "Sprawdź widoczność nazwy Wi-Fi",
        "Check Wi-Fi name visibility",
    ),
    "get_wifi_transmit_power": (
        "Sprawdź moc nadawania Wi-Fi",
        "Check Wi-Fi transmit power",
    ),
    "get_wifi_regulatory": (
        "Sprawdź domenę regulacyjną Wi-Fi",
        "Check the Wi-Fi regulatory domain",
    ),
    "get_wifi_channel_countries": (
        "Sprawdź kraje w katalogu kanałów Wi-Fi",
        "Check countries in the Wi-Fi channel catalog",
    ),
    "get_wifi_country_channels": (
        "Sprawdź opcje kanałów Wi-Fi dla kraju",
        "Check Wi-Fi channel options for a country",
    ),
    "get_wifi_security_modes": (
        "Sprawdź opcje zabezpieczeń Wi-Fi",
        "Check Wi-Fi security options",
    ),
    "get_wifi_health": (
        "Sprawdź działanie punktu dostępowego",
        "Check access point health",
    ),
    "get_wifi_client_isolation": (
        "Sprawdź izolację klientów Wi-Fi",
        "Check Wi-Fi client isolation",
    ),
    "get_guest_wifi_policy": (
        "Sprawdź izolację gości Wi-Fi",
        "Check guest Wi-Fi isolation",
    ),
    "get_wifi_pmf": (
        "Sprawdź politykę PMF i aktywne połączenia Wi-Fi",
        "Check Wi-Fi PMF policy and active connections",
    ),
    "get_ports_status": ("Sprawdź porty przewodowe", "Check wired ports"),
    "get_wired_port_status": ("Sprawdź wskazany port", "Check the named wired port"),
    "get_wired_port_diagnostics": (
        "Sprawdź diagnostykę portów",
        "Check wired port diagnostics",
    ),
    "get_managed_switch_status": (
        "Sprawdź stan przełączników",
        "Check managed switch status",
    ),
    "get_device_tag_catalog": (
        "Pokaż dostępne etykiety urządzeń",
        "List device tag options",
    ),
    "get_device_merge_proposals": (
        "Pokaż propozycje scalenia urządzeń",
        "Show device merge proposals",
    ),
    "get_device_stream_status": (
        "Pokaż stan strumienia urządzeń",
        "Show device update stream status",
    ),
    "get_pending_devices": (
        "Sprawdź kolejkę zatwierdzeń",
        "Check device approval queue",
    ),
    "get_isolation_status": (
        "Sprawdź politykę izolacji urządzeń",
        "Check device isolation policy",
    ),
    "get_port_vlan": ("Sprawdź VLAN portu", "Check port VLAN settings"),
    "get_managed_switch_port": (
        "Sprawdź port przełącznika",
        "Check managed switch port",
    ),
    "get_client_dns_decision": (
        "Sprawdź decyzję DNS dla tego adresu",
        "Check the DNS decision for this address",
    ),
    "get_client_dns_conditional_decision": (
        "Sprawdź decyzję reguły warunkowej DNS",
        "Check observed conditional DNS decision",
    ),
    "get_client_dns_preview": (
        "Sprawdź konfigurację DNS domeny",
        "Preview DNS filtering for the domain",
    ),
    "get_client_safe_search": (
        "Sprawdź SafeSearch dla tego klienta",
        "Check SafeSearch for this client",
    ),
    "get_dns_conditional_status": (
        "Sprawdź reguły warunkowe DNS",
        "Check conditional DNS rules",
    ),
    "get_dns_conditional_presets": (
        "Pokaż szablony reguł DNS",
        "Show DNS rule presets",
    ),
    "get_dns_conditional_activations": (
        "Pokaż aktywacje reguł DNS",
        "Show DNS rule activations",
    ),
    "get_failover_status": ("Sprawdź przełączanie WAN", "Check WAN failover"),
    "get_wan_failover_event": (
        "Sprawdź ostatnie przełączenie WAN",
        "Check last WAN switch",
    ),
    "get_dns_protection": (
        "Sprawdź ustawienia ochrony DNS",
        "Check DNS protection settings",
    ),
    "get_anomaly_status": ("Sprawdź detekcję anomalii", "Check anomaly detection"),
    "get_ips_config": ("Sprawdź ustawienia IPS", "Check IPS settings"),
    "get_ips_blocked_inventory": (
        "Policz zapisane blokady IPS",
        "Count saved IPS blocks",
    ),
    "get_ips_drop_history": (
        "Sprawdź zapisane blokady IPS",
        "Check recorded IPS device blocks",
    ),
    "get_anomaly_trend": (
        "Porównaj liczbę alertów anomalii",
        "Compare anomaly alert counts",
    ),
    "get_dns_runtime": ("Sprawdź stan usług DNS", "Check DNS service health"),
    "get_dns_query_counts": ("Pokaż statystyki zapytań DNS", "Show DNS query counts"),
    "get_dns_upstream_resolvers": (
        "Pokaż nadrzędne serwery DNS",
        "Show upstream DNS resolvers",
    ),
    "get_dns_resolver_presets": (
        "Pokaż gotowe zestawy serwerów DNS",
        "Show DNS resolver presets",
    ),
    "get_dnssec_exceptions": ("Pokaż wyjątki DNSSEC", "Show DNSSEC exceptions"),
    "get_dns_protocol_audit": (
        "Pokaż zdarzenia konfiguracji DNS",
        "Show DNS protocol audit events",
    ),
    "get_dns_filter_apply": (
        "Sprawdź ostatni wynik zastosowania filtra DNS",
        "Check the last DNS filter apply result",
    ),
    "get_dns_refresh_jobs": (
        "Pokaż harmonogram odświeżania DNS",
        "Show DNS refresh schedule",
    ),
    "get_dns_ech_observations": ("Pokaż obserwacje ECH", "Show ECH observations"),
    "get_dns_c2_suspects": ("Pokaż sygnały C2 w DNS", "Show DNS C2 signals"),
    "get_dns_policy_path": ("Sprawdź przekierowanie DNS", "Check client DNS redirects"),
    "get_dns_watchdog_incident": (
        "Sprawdź ostatnie ominięcie filtra DNS",
        "Check the last DNS filter bypass",
    ),
    "get_dns_watchdog_status": (
        "Odczytaj wynik watchdoga DNS",
        "Read the DNS watchdog report",
    ),
    "get_dot_upstream_health": (
        "Sprawdź połączenie DoT",
        "Test the upstream DoT connection",
    ),
    "get_dnssec_runtime": ("Przetestuj walidację DNSSEC", "Test DNSSEC validation"),
    "get_dnssec_path": (
        "Porównaj DNSSEC filtra i resolvera",
        "Compare DNSSEC on the policy front and resolver",
    ),
    "get_dnssec_rejection": (
        "Przetestuj odrzucanie niepoprawnego DNSSEC",
        "Test DNSSEC rejection",
    ),
    "get_dhcp_runtime": ("Sprawdź stan serwera DHCP", "Check DHCP service health"),
    "get_dhcp_pool_status": ("Sprawdź pule DHCP", "Check DHCP pools"),
    "get_admin_static_pool": (
        "Sprawdź statyczną pulę administratora",
        "Check the administrator static pool",
    ),
    "get_dhcp_lease_limit": ("Sprawdź limit dzierżaw DHCP", "Check DHCP lease limit"),
    "get_dhcp_gateway_options": (
        "Pokaż bramy w konfiguracji DHCP",
        "Show saved DHCP gateway options",
    ),
    "get_dhcp_lease_duration": (
        "Sprawdź okres dzierżawy DHCP",
        "Check DHCP lease duration",
    ),
    "get_router_health": ("Sprawdź kontrole routera", "Check router health"),
    "get_health_check_settings": (
        "Pokaż ustawienia kontroli stanu",
        "Show health check settings",
    ),
    "get_startup_status": ("Sprawdź rozruch GADNET", "Check GADNET startup"),
    "get_power_action_status": (
        "Sprawdź zapis przed wyłączeniem",
        "Check the shutdown save",
    ),
    "get_admin_readiness": ("Sprawdź gotowość panelu", "Check admin panel readiness"),
    "get_hardware_status": ("Sprawdź sprzęt routera", "Check router hardware"),
    "get_port_forwarding_status": (
        "Sprawdź przekierowania portów",
        "Check port forwarding",
    ),
    "get_router_memory_status": ("Sprawdź RAM routera", "Check router RAM"),
    "get_router_load_status": ("Sprawdź obciążenie routera", "Check router load"),
    "get_metric_history": (
        "Pokaż historię pomiarów routera",
        "Show router metric history",
    ),
    "get_gadnet_process_memory": (
        "Sprawdź RAM procesów GADNET",
        "Check GADNET process RAM",
    ),
    "get_boot_media_watchdog_status": (
        "Odczytaj tryb i kontrolę nośnika rozruchowego",
        "Read boot media mode and watchdog result",
    ),
    "get_router_storage_status": (
        "Sprawdź wolne miejsce na routerze",
        "Check router storage",
    ),
    "get_watchdog_status": ("Sprawdź sprzętowy watchdog", "Check hardware watchdog"),
    "get_clock_sync_status": (
        "Sprawdź synchronizację czasu",
        "Check clock synchronization",
    ),
    "get_clock_sources": ("Sprawdź źródła czasu", "Check time sources"),
    "get_boot_clock_reference": (
        "Odczytaj zapisany czas zegara rozruchowego",
        "Read the saved boot clock reference",
    ),
    "get_clock_nts_status": ("Sprawdź NTS na routerze", "Check NTS on the router"),
    "get_service_guard_status": ("Sprawdź monitor usług", "Check the service guard"),
    "get_service_diagnostics": ("Sprawdź usługę routera", "Check a router service"),
    "get_firewall_health": ("Sprawdź stan zapory", "Check firewall health"),
    "get_zone_enforcement_check": (
        "Odczytaj okresową kontrolę zapory stref",
        "Read the recorded zone firewall check",
    ),
    "get_firewall_backend": ("Sprawdź silnik zapory", "Check firewall engine"),
    "get_geoblock_status": ("Sprawdź geoblokadę", "Check country blocking"),
    "get_p2p_block_status": ("Sprawdź blokadę portów P2P", "Check P2P port blocking"),
    "get_dns_category_statistics": ("Policz kategorie DNS", "Count DNS categories"),
    "get_dns_categories": ("Pokaż kategorie DNS", "Show DNS categories"),
    "get_dns_category_sources": (
        "Pokaż źródła kategorii DNS",
        "Show DNS category sources",
    ),
    "get_dns_category_detail": (
        "Pokaż szczegóły kategorii DNS",
        "Show DNS category details",
    ),
    "get_dns_category_source_detail": (
        "Pokaż szczegóły źródła kategorii DNS",
        "Show DNS category source details",
    ),
    "get_dns_subscribed_sources": ("Pokaż subskrypcje DNS", "Show DNS subscriptions"),
    "get_dns_subscribed_source_detail": (
        "Sprawdź stan subskrypcji DNS",
        "Check DNS subscription status",
    ),
    "get_dns_named_lists": ("Pokaż nazwane listy DNS", "Show named DNS lists"),
    "get_browser_filter_catalog": (
        "Pokaż listy filtrów GADNET Browser",
        "Show GADNET Browser filter lists",
    ),
    "get_dns_custom_domains": (
        "Pokaż własne wpisy domenowe DNS",
        "Show custom DNS domains",
    ),
    "get_dns_device_overrides": (
        "Pokaż wyjątki DNS urządzeń",
        "Show device DNS overrides",
    ),
    "get_dns_named_list_detail": ("Pokaż szczegóły listy DNS", "Show DNS list details"),
    "get_dns_list_assignments": (
        "Policz przypisania list DNS",
        "Count DNS list assignments",
    ),
    "get_scoped_dns_list_assignments": (
        "Pokaż przypisane listy DNS",
        "Show assigned DNS lists",
    ),
    "get_dns_policy_statistics": ("Policz polityki DNS", "Count DNS policies"),
    "get_dns_policy_detail": (
        "Pokaż szczegóły polityki DNS",
        "Show DNS policy details",
    ),
    "get_dns_policy_assignments": (
        "Pokaż przypisania polityk DNS",
        "Show DNS policy assignments",
    ),
    "get_dns_policy_scope_assignments": (
        "Pokaż przypisania polityk DNS w wybranym zakresie",
        "Show DNS policy assignments by scope",
    ),
    "get_threat_ip_status": (
        "Sprawdź blokowanie złośliwych adresów",
        "Check malicious-address blocking",
    ),
    "get_threat_ip_sources": (
        "Sprawdź źródła wpisu na listach zagrożeń",
        "Check which threat feeds list an address",
    ),
    "get_threat_ip_history": (
        "Sprawdź odnotowane odrzucenia ruchu do adresu IP",
        "Check recorded blocks for an IP address",
    ),
    "get_threat_connection_history": (
        "Sprawdź odnotowane odrzucenia połączenia urządzenia",
        "Check recorded blocks for a device connection",
    ),
    "get_bridge_health": ("Sprawdź stan mostów", "Check bridge health"),
    "get_loop_guard_status": ("Sprawdź ochronę przed pętlami", "Check loop guard"),
    "get_loop_guard_history": (
        "Sprawdź historię ochrony przed pętlami",
        "Check loop guard history",
    ),
    "get_redis_health": ("Sprawdź stan Redis", "Check Redis health"),
    "get_redis_memory_status": (
        "Sprawdź użycie pamięci Redis",
        "Check Redis memory usage",
    ),
    "get_log_sync_status": (
        "Sprawdź synchronizację logów",
        "Check log sync",
    ),
    "get_maintenance_launch": (
        "Sprawdź uruchomienia zadań cron",
        "Check cron job launches",
    ),
    "get_maintenance_schedule": (
        "Pokaż harmonogram konserwacji",
        "Show the maintenance schedule",
    ),
    "get_logrotate_status": ("Sprawdź rotację logów", "Check log rotation"),
    "get_configuration_save_status": (
        "Sprawdź datę archiwum konfiguracji",
        "Check the configuration archive date",
    ),
    "get_configuration_persistence": (
        "Porównaj bieżące ustawienia z archiwum rozruchowym",
        "Compare current settings with the boot archive",
    ),
    "get_boot_archive_staging": (
        "Sprawdź miejsce na przygotowanie archiwum rozruchowego",
        "Check boot archive staging space",
    ),
    "get_lbu_drift_status": (
        "Sprawdź wynik kontroli rozbieżności LBU",
        "Check the last LBU drift result",
    ),
    "get_router_configuration": (
        "Podsumuj konfigurację routera",
        "Summarize the router configuration",
    ),
    "get_anomaly_alerts": ("Podsumuj alerty anomalii", "Summarize anomaly alerts"),
    "get_security_anomaly_alerts": (
        "Sprawdź otwarte alerty bezpieczeństwa",
        "Check open security anomaly alerts",
    ),
    "get_latest_anomaly_alert": (
        "Pokaż ostatni otwarty alert",
        "Show the latest open alert",
    ),
    "get_anomaly_model_status": ("Sprawdź model detekcji", "Check detection model"),
    "get_sni_status": ("Sprawdź konfigurację SNI", "Check SNI settings"),
    "get_sni_observations": ("Podsumuj obserwacje SNI", "Summarize SNI observations"),
    "get_tls_fingerprint_status": ("Sprawdź odciski TLS", "Check TLS fingerprints"),
    "get_tls_fingerprint_statistics": (
        "Sprawdź statystyki odcisków TLS",
        "Check TLS fingerprint statistics",
    ),
    "get_tls_fingerprint_entry": (
        "Odczytaj wpis odcisku TLS",
        "Read TLS fingerprint entry",
    ),
    "get_tls_fingerprint_entries": (
        "Pokaż wpisy odcisków TLS",
        "Show TLS fingerprint entries",
    ),
    "get_tls_fingerprint_feeds": (
        "Pokaż źródła odcisków TLS",
        "Show TLS fingerprint feeds",
    ),
    "get_tls_fingerprint_observed": (
        "Pokaż zaobserwowane odciski TLS",
        "Show observed TLS fingerprints",
    ),
    "get_tls_fingerprint_firewall": (
        "Sprawdź blokady TLS w zaporze",
        "Check TLS fingerprint firewall rules",
    ),
    "get_zone_tls_fingerprint_policy": (
        "Sprawdź politykę odcisków TLS w strefie",
        "Check a zone's TLS fingerprint policy",
    ),
    "get_ddns_status": ("Sprawdź status DDNS", "Check DDNS status"),
    "get_smart_home_status": ("Sprawdź wykrywanie mDNS", "Check mDNS discovery"),
    "get_smart_home_zone_assignments": (
        "Pokaż przypisania Smart Home według stref",
        "Show Smart Home assignments by zone",
    ),
    "get_smart_home_devices": (
        "Pokaż urządzenia Smart Home",
        "Show Smart Home devices",
    ),
    "get_mdns_operator_settings": (
        "Pokaż ustawienia logów mDNS",
        "Show mDNS logging settings",
    ),
    "get_mdns_firewall_status": (
        "Sprawdź reguły zapory mDNS",
        "Check mDNS firewall rules",
    ),
    "get_cameras_status": ("Sprawdź stan obsługi kamer", "Check camera feature status"),
    "get_camera_grid_status": (
        "Sprawdź stan podglądu kamer",
        "Check camera preview grid status",
    ),
    "get_printing_status": ("Sprawdź drukowanie", "Check printing status"),
    "get_printing_devices": ("Pokaż przypisane drukarki", "Show assigned printers"),
    "get_printing_config": ("Sprawdź ustawienia drukowania", "Check printing settings"),
    "get_printing_jobs": (
        "Sprawdź historię zadań drukowania",
        "Check print job history",
    ),
    "get_internet_access_status": (
        "Sprawdź zasady dostępu do internetu",
        "Check Internet access policy",
    ),
    "get_ai_access_status": ("Sprawdź zasady dostępu do AI", "Check AI access policy"),
    "get_ai_usage": ("Sprawdź statystyki usług AI", "Check AI service usage"),
    "get_scoped_ai_access": ("Sprawdź dostęp do AI", "Check AI access"),
    "get_scoped_internet_pause": (
        "Sprawdź termin pauzy internetu",
        "Check the internet pause deadline",
    ),
    "get_account_status": ("Sprawdź stan konta", "Check account status"),
    "get_account_history": ("Sprawdź historię konta", "Check account history"),
    "get_account_enrolment": ("Sprawdź rejestrację konta", "Check account enrolment"),
    "get_account_browser_defaults": (
        "Sprawdź domyślne ustawienia GADNET Browser",
        "Check GADNET Browser defaults",
    ),
    "get_account_browser_devtools": (
        "Sprawdź narzędzia deweloperskie przeglądarki",
        "Check browser developer tools",
    ),
    "get_account_browser_pairing": (
        "Sprawdź sparowane przeglądarki konta",
        "Check paired browsers for an account",
    ),
    "get_account_browser_posture": (
        "Sprawdź raporty ochrony GADNET Browser",
        "Check GADNET Browser security reports",
    ),
    "get_account_call_protection": (
        "Sprawdź zgłoszenia ochrony rozmów",
        "Check call protection reports",
    ),
    "get_account_browser_blocks": (
        "Sprawdź zgłoszenia blokad GADNET Browser",
        "Check GADNET Browser block reports",
    ),
    "get_account_guardian_status": (
        "Sprawdź prośby i wyjątki opiekuna",
        "Check guardian requests and exceptions",
    ),
    "get_account_guardian_domain": (
        "Sprawdź wyjątek opiekuna dla domeny",
        "Check guardian exception for a domain",
    ),
    "get_account_roles": ("Sprawdź role konta", "Check account roles"),
    "get_account_sessions": (
        "Sprawdź aktywne sesje konta",
        "Check active account sessions",
    ),
    "get_account_session_policy": (
        "Sprawdź politykę sesji konta",
        "Check account session policy",
    ),
    "get_zone_internet_access": (
        "Sprawdź dostęp strefy do internetu",
        "Check the zone's Internet access",
    ),
    "get_zone_access": ("Sprawdź reguły między strefami", "Check inter-zone policy"),
    "get_zone_matrix": (
        "Pokaż macierz dostępu między strefami",
        "Show the inter-zone access matrix",
    ),
    "get_zone_history": ("Sprawdź historię strefy", "Check zone history"),
    "get_roles_status": ("Pokaż role polityk domowych", "Show household policy roles"),
    "get_sessions_status": ("Sprawdź aktywne sesje", "Check active sessions"),
    "get_session_check_status": (
        "Sprawdź wynik kontroli sesji portalu",
        "Check the portal session check result",
    ),
    "get_my_passkeys": ("Sprawdź moje klucze dostępu", "Check my passkeys"),
    "get_current_admin_auth": (
        "Sprawdź uwierzytelnienie bieżącego żądania",
        "Check authentication for this request",
    ),
    "get_current_admin_identity": (
        "Sprawdź bieżące konto",
        "Check the current account",
    ),
    "get_my_voice_history_summary": (
        "Podsumuj moją historię asystenta",
        "Summarize my assistant history",
    ),
    "get_my_last_passkey_use": (
        "Sprawdź ostatnie użycie mojego klucza dostępu",
        "Check my last recorded passkey use",
    ),
    "get_update_status": ("Sprawdź stan aktualizacji", "Check update status"),
    "get_update_outcome": (
        "Sprawdź wynik instalacji GADNET",
        "Check the GADNET installation outcome",
    ),
    "get_update_rollback_status": (
        "Sprawdź możliwość cofnięcia aktualizacji",
        "Check update rollback availability",
    ),
    "get_update_reboot_status": (
        "Sprawdź restart po aktualizacji",
        "Check update reboot requirement",
    ),
    "get_update_availability": (
        "Sprawdź dostępność aktualizacji",
        "Check update availability",
    ),
    "get_update_server_registration": (
        "Sprawdź rejestrację na serwerze aktualizacji",
        "Check update server registration",
    ),
    "get_update_keys": (
        "Sprawdź klucze podpisu aktualizacji",
        "Check update signing keys",
    ),
    "get_offline_update_package": (
        "Sprawdź pakiet offline",
        "Check the offline update package",
    ),
    "get_update_comparison": ("Porównaj zapisane wersje", "Compare recorded releases"),
    "get_vulnerability_status": (
        "Sprawdź raport podatności routera",
        "Check the router vulnerability report",
    ),
    "get_security_news_sources": (
        "Pokaż źródła aktualności bezpieczeństwa",
        "Show security news sources",
    ),
    "get_security_news": ("Pokaż aktualności bezpieczeństwa", "Show security news"),
    "get_installed_software": (
        "Sprawdź zainstalowane oprogramowanie",
        "Check installed software",
    ),
    "get_update_download_space": (
        "Sprawdź miejsce na pobranie aktualizacji",
        "Check space to download the update",
    ),
    "get_update_bundle_status": (
        "Sprawdź, czy paczka aktualizacji jest na routerze",
        "Check whether the update bundle is on the router",
    ),
    "get_update_schedule": (
        "Sprawdź termin aktualizacji GADNET",
        "Check the GADNET update schedule",
    ),
    "get_package_update_status": (
        "Sprawdź aktualizacje pakietów Alpine",
        "Check Alpine package updates",
    ),
    "get_system_update_status": (
        "Sprawdź aktualizacje systemu",
        "Check system updates",
    ),
    "get_push_protection_rules": (
        "Sprawdź reguły powiadomień",
        "Check notification rules",
    ),
    "get_notification_recipients": (
        "Podsumuj odbiorców powiadomień",
        "Summarize notification recipients",
    ),
    "get_native_notification_devices": (
        "Policz sparowane odbiorniki powiadomień",
        "Count paired notification receivers",
    ),
    "get_web_push_subscriptions": (
        "Policz subskrypcje Web Push",
        "Count Web Push subscriptions",
    ),
    "get_push_coverage": (
        "Sprawdź odbiorniki alertów o zagrożeniach",
        "Check threat notification coverage",
    ),
    "get_notification_status": (
        "Sprawdź odbiorniki powiadomień",
        "Check notification registrations",
    ),
    "get_admin_alert_settings": (
        "Sprawdź ustawienia alertów administratora",
        "Check admin alert settings",
    ),
    "get_notification_delivery": (
        "Sprawdź dostarczanie powiadomień",
        "Check notification delivery",
    ),
    "get_push_test_delivery": (
        "Sprawdź wynik swojego testu powiadomień",
        "Check the result of your notification test",
    ),
    "get_notification_channels": (
        "Sprawdź konfigurację kanałów powiadomień",
        "Check notification channel configuration",
    ),
    "get_ssh_access_status": ("Sprawdź dostęp SSH", "Check SSH access"),
    "get_ssh_sessions": ("Sprawdź aktywne sesje SSH", "Check active SSH sessions"),
    "get_ssh_sign_in_audit": ("Podsumuj logowania SSH", "Summarize SSH sign-ins"),
    "get_audit_summary": ("Podsumuj dziennik audytu", "Summarize the audit log"),
    "get_audit_viewer_settings": (
        "Sprawdź widok audytu",
        "Check audit viewer settings",
    ),
    "get_audit_event_types": ("Pokaż typy zdarzeń audytu", "Show audit event types"),
    "get_audit_integrity": (
        "Sprawdź ciągłość dziennika audytu",
        "Check audit log integrity",
    ),
    "get_settings_change": (
        "Sprawdź ostatni zapis ustawień",
        "Check the latest settings save",
    ),
    "get_sign_in_audit": ("Podsumuj logowania z audytu", "Summarize audited sign-ins"),
    "get_certificate_pin_audit": (
        "Podsumuj audyt PIN-u certyfikatu",
        "Summarize certificate PIN checks",
    ),
    "get_retention_status": ("Sprawdź okresy przechowywania", "Check data retention"),
    "get_retention_cleanup": (
        "Sprawdź przebiegi czyszczenia danych",
        "Check data cleanup runs",
    ),
    "get_retention_evidence": (
        "Sprawdź wygaśnięcie rekordów w Redis",
        "Check Redis record expiry",
    ),
    "get_pqc_status": (
        "Sprawdź stan kryptografii postkwantowej",
        "Check post-quantum status",
    ),
    "get_recovery_status": (
        "Sprawdź potwierdzenie pakietu odzyskiwania",
        "Check recovery bundle confirmation",
    ),
    "get_recovery_generation_status": (
        "Sprawdź narzędzia do tworzenia pakietu odzyskiwania",
        "Check tools for recovery bundle generation",
    ),
    "get_traffic_summary": ("Podsumuj ruch internetowy", "Summarize internet traffic"),
    "get_router_traffic": (
        "Podsumuj ruch samego routera",
        "Summarize the router's own traffic",
    ),
    "get_api_listener_status": ("Sprawdź nasłuchy API", "Check API listener bindings"),
    "get_admin_wan_listener_status": (
        "Sprawdź nasłuch panelu na WAN",
        "Check the admin panel listener on WAN",
    ),
    "get_admin_wan_input_status": (
        "Sprawdź reguły zapory dla panelu na WAN",
        "Check WAN firewall rules for the admin panel",
    ),
    "get_admin_wan_access_status": (
        "Sprawdź dostęp do panelu od strony WAN",
        "Check access to the admin panel from WAN",
    ),
    "get_api_network_status": (
        "Sprawdź dostęp sieciowy do API",
        "Check API network access",
    ),
    "get_api_address_policy": (
        "Sprawdź politykę API dla adresu",
        "Check API policy for an address",
    ),
    "get_wireguard_status": ("Sprawdź WireGuard", "Check WireGuard status"),
    "get_wireguard_maintenance_status": (
        "Sprawdź kontrolę cofania zmian serwera WireGuard",
        "Check WireGuard server rollback maintenance",
    ),
    "get_vpn_client_access": ("Sprawdź dostęp klientów VPN", "Check VPN client access"),
    "get_vpn_handshake_status": ("Sprawdź uzgodnienia VPN", "Check VPN handshakes"),
    "get_browser_relay_status": (
        "Sprawdź przekaźnik GADNET Browser",
        "Check the Browser relay",
    ),
    "get_browser_posture_requirements": (
        "Sprawdź wymagania bezpieczeństwa GADNET Browser",
        "Check GADNET Browser security requirements",
    ),
    "get_call_protection_settings": (
        "Sprawdź ustawienia ochrony rozmów",
        "Check call protection settings",
    ),
    "get_browser_only_status": (
        "Sprawdź tryb „Tylko GADNET Browser”",
        "Check GADNET Browser-only mode",
    ),
    "get_backup_status": ("Sprawdź stan kopii zapasowej", "Check backup status"),
    "get_local_backup_storage": (
        "Sprawdź miejsce zajęte przez lokalne kopie",
        "Check disk space used by local backups",
    ),
    "get_backup_destinations": ("Sprawdź miejsca kopii", "Check backup destinations"),
    "get_backup_warning_status": (
        "Sprawdź wynik kontroli konfiguracji kopii",
        "Check the last backup configuration check",
    ),
    "get_offsite_backup_status": (
        "Sprawdź kopie poza routerem",
        "Check off-device backups",
    ),
    "get_recovery_objectives": (
        "Sprawdź dane o RPO i RTO",
        "Check RPO and RTO evidence",
    ),
    "get_verified_recovery_point": (
        "Sprawdź ostatnią zweryfikowaną migawkę Redis",
        "Check the last verified Redis snapshot",
    ),
    "get_issued_certificate_detail": (
        "Odczytaj stan certyfikatu",
        "Read certificate status",
    ),
    "get_issued_certificate_inventory": (
        "Pokaż rejestr certyfikatów CA",
        "Show the CA certificate ledger",
    ),
    "get_local_certificate_inventory": (
        "Pokaż certyfikaty domen lokalnych",
        "Show local domain certificates",
    ),
    "get_device_service_certificate_inventory": (
        "Pokaż certyfikaty usług urządzeń",
        "Show device service certificates",
    ),
    "get_ca_backup_inventory": ("Pokaż kopie zapasowe CA", "Show CA backups"),
    "get_certificate_expiry": (
        "Sprawdź ważność certyfikatów HTTPS",
        "Check HTTPS certificate expiry",
    ),
    "get_ca_certificate_expiry": (
        "Sprawdź daty wygaśnięcia certyfikatów CA",
        "Check CA certificate expiry",
    ),
    "get_pq_certificate_expiry": (
        "Sprawdź daty wygaśnięcia certyfikatów postkwantowych",
        "Check post-quantum certificate expiry",
    ),
    "get_admin_certificate_chain": (
        "Sprawdź zapisany łańcuch certyfikatu panelu administratora",
        "Check the stored admin panel certificate chain",
    ),
    "get_distributed_ca_status": (
        "Porównaj główny CA portalu konfiguracji z głównym CA routera",
        "Compare the setup portal Root CA with the router's signing root",
    ),
    "get_admin_tls_status": (
        "Sprawdź aktywny nasłuch TLS panelu administratora",
        "Check the live admin panel TLS listener",
    ),
    "get_household_tls_status": (
        "Sprawdź aktywny nasłuch TLS portalu domowników",
        "Check the live household portal TLS listener",
    ),
    "get_pq_tls_status": (
        "Sprawdź aktywny certyfikat TLS hosta postkwantowego",
        "Check the live TLS certificate for the post-quantum hostname",
    ),
    "get_client_tls_status": (
        "Sprawdź grupę TLS bieżącego połączenia",
        "Check the TLS key exchange group for this connection",
    ),
    "get_client_tls_version": (
        "Sprawdź wersję TLS bieżącego połączenia",
        "Check the TLS version of this connection",
    ),
    "get_admin_mtls_status": (
        "Sprawdź tryb mTLS panelu administratora",
        "Check the admin panel mTLS mode",
    ),
    "list_devices": ("Pokaż urządzenia", "List devices"),
    "list_users": ("Pokaż użytkowników", "List users"),
    "list_household_members": ("Pokaż domowników", "List household members"),
    "list_zones": ("Pokaż strefy", "List zones"),
    "list_zone_devices": ("Pokaż urządzenia według stref", "List devices by zone"),
    "list_policies": ("Pokaż polityki DNS", "List DNS policies"),
    "list_internet_rules": ("Pokaż reguły internetu", "List internet access rules"),
    "get_device": ("Pokaż szczegóły urządzenia", "Show device details"),
    "get_device_access": ("Sprawdź reguły między urządzeniami", "Check device access"),
    "get_device_pair_traffic": (
        "Sprawdź ruch między urządzeniami",
        "Observe traffic between devices",
    ),
    "get_mdns_device_path": (
        "Sprawdź wykrywanie między urządzeniami",
        "Check discovery between devices",
    ),
    "get_camera_recorder_path": (
        "Sprawdź wyjątek zapory dla rejestratora i kamery",
        "Check the recorder-to-camera firewall rule",
    ),
    "get_direct_print_path": (
        "Sprawdź regułę druku bezpośredniego",
        "Check the direct print rule",
    ),
    "get_household_status": ("Sprawdź portal domowników", "Check the household portal"),
    "get_topology_status": ("Sprawdź tryb sieci", "Check the network topology"),
    "get_network_map_overview": ("Podsumuj mapę sieci", "Summarize the network map"),
    "get_saved_connection_rules": (
        "Podsumuj zapisane reguły połączeń",
        "Summarize saved connection rules",
    ),
    "get_connection_rule_audit": (
        "Pokaż historię reguły połączeń",
        "Show connection rule history",
    ),
    "create_user": ("Utwórz użytkownika", "Create user"),
    "disable_user": ("Wyłącz konto", "Disable account"),
    "enable_user": ("Włącz konto", "Enable account"),
    "move_device": ("Przenieś urządzenie", "Move device"),
    "authorize_device": ("Autoryzuj urządzenie", "Authorize device"),
    "rename_device": ("Zmień nazwę urządzenia", "Rename device"),
    "block_device": ("Zablokuj urządzenie", "Block device"),
    "assign_owner": ("Przypisz właściciela", "Assign owner"),
    "clear_owner": ("Usuń przypisanie właściciela", "Clear owner"),
    "assign_policy": ("Przypisz politykę DNS", "Assign DNS policy"),
    "remove_policy": ("Usuń przypisanie polityki DNS", "Remove DNS policy assignment"),
    "restore_policy": ("Przywróć politykę DNS", "Restore DNS policy"),
    "pause_internet": ("Wstrzymaj internet", "Pause internet"),
    "resume_internet": ("Włącz internet", "Allow internet"),
    "restore_internet": ("Przywróć poprzedni dostęp", "Restore previous access"),
    "apply_internet_profile": ("Zezwól tylko na profil", "Allow only profile"),
    "create_one_way_connection": ("Zezwól jednostronnie", "Allow one-way traffic"),
}


class PreparedStep(BaseModel):
    operation: str
    label: str
    params: dict[str, Any] = Field(default_factory=dict)
    references: dict[str, str] = Field(default_factory=dict)
    preconditions: list[dict] = Field(default_factory=list)
    dns_revision: str | None = None
    dns_previous_options: dict | None = None
    dns_restore_options: dict | None = None


def _protected_user(row):
    if row["id"] == "admin" or "admin" in row.get("roles", []):
        raise Clarification(
            "Konta administratorów zmieniaj w panelu. / Change administrator accounts in the panel."
        )


async def _check_one_way_connection(source_mac: str, peer_mac: str) -> None:
    from ...network.reachability import build_reachability_context, evaluate_path

    context = await build_reachability_context()
    source = context.peers.get(source_mac.upper().replace("-", ":"))
    peer = context.peers.get(peer_mac.upper().replace("-", ":"))
    if (
        not context.enforced
        or not source
        or not peer
        or not source.ip
        or not peer.ip
        or not source.enforced_zone
        or not peer.enforced_zone
        or context.notes
        & {
            "connection_rules_unknown",
            "printer_pinholes_unknown",
            "camera_pinholes_unknown",
        }
    ):
        raise Clarification(
            "Nie udało się potwierdzić blokady w kierunku odwrotnym. / Could not verify that the reverse direction is blocked."
        )
    if evaluate_path(peer, source, context).access != "none":
        raise Clarification(
            "Obecne reguły lub zasady stref już pozwalają na połączenia w drugą stronę. / Existing rules or zone policy already allow reverse connections."
        )


async def _prepare_one_way_connection(
    step: PreparedStep, command: RoutineCommand, inventory: Inventory, user, locale: int
) -> None:
    verb = step.label
    from ...network.ui.network_map import (
        ConnectionRule,
        ConnectionRuleRequest,
        ConnectionType,
        Protocol,
        TrafficDirection,
        network_map_service,
    )

    if command.needs_connection_service or not command.target or not command.peer:
        raise Clarification(
            "Podaj dwa urządzenia oraz zakres ruchu. / Specify two devices and the traffic scope."
        )
    source = inventory.resolve_connection_device(command.target, user.username)
    peer = inventory.resolve_connection_device(command.peer, user.username)
    if source["mac"].casefold() == peer["mac"].casefold():
        raise Clarification(
            "Wybierz dwa różne urządzenia. / Choose two different devices."
        )
    await _check_one_way_connection(source["mac"], peer["mac"])
    body = ConnectionRuleRequest(
        from_device=source["mac"],
        to_device=peer["mac"],
        rule_type=ConnectionType.ALLOW_COMMUNICATION,
        direction=TrafficDirection.FROM_TO,
        protocols=[Protocol(command.protocol)],
        ports=[command.port] if command.port is not None else [],
        all_traffic=command.all_traffic,
    )
    step.params = body.model_dump(mode="json")
    validation = await network_map_service.security_validator.validate_connection_rule(
        ConnectionRule(
            rule_id="pending-assistant", created_by=user.username, **step.params
        )
    )
    if not validation.is_valid:
        raise Clarification(" ".join(validation.errors)[:300])
    step.preconditions.extend(
        {"kind": "device", "id": row["id"], "row": row} for row in (source, peer)
    )
    scope = (
        ("Cały ruch", "All traffic")[locale]
        if command.all_traffic
        else (
            "Ping (ICMP)"
            if command.protocol == "icmp"
            else f"{command.protocol.upper()} {command.port}"
        )
    )
    step.label = f"{verb}: {source['name']} → {peer['name']} ({scope})"


async def _prepare_create_user(
    step: PreparedStep, command: RoutineCommand, inventory: Inventory, locale: int
) -> None:
    verb = step.label
    from ..models.requests import UserCreateRequest

    policy_roles = []
    if command.child_profile:
        from ...auth.roles.seed import CHILD_SLUG
        from ...auth.roles.store import role_store

        if await role_store.get_role(CHILD_SLUG) is None:
            raise Clarification(
                "Brak roli Dziecko. Dodaj ją w ustawieniach ról i ponów polecenie. / "
                "The Child role is missing. Add it in role settings and try again."
            )
        policy_roles.append(CHILD_SLUG)
    username = command.user or normalized(command.name or command.target or "").replace(
        " ", "_"
    )
    if not command.user:
        if not any(char.isalpha() for char in username):
            raise Clarification(
                "Podaj także login zapisany alfabetem łacińskim. / Include a Latin-letter username."
            )
        if len(username) < 3:
            username = f"user_{username}"
    body = UserCreateRequest(
        username=username,
        display_name=command.name or command.target,
        roles=["user"],
        policy_roles=policy_roles,
    )
    if any(row["id"] == body.username for row in inventory.users):
        raise Clarification("Ta osoba już istnieje. / That user already exists.")
    step.params = body.model_dump()
    step.references["user"] = body.username
    action = (
        ("Utwórz profil dziecka", "Create child profile")[locale]
        if command.child_profile
        else verb
    )
    step.label = f"{action}: {body.display_name or body.username} ({body.username})"


async def _prepare_dns_policy(
    step: PreparedStep, command: RoutineCommand, inventory: Inventory, references: dict
) -> None:
    op = step.operation
    verb = step.label
    kind = step.params["scope"]
    target_id = step.params["target"]
    label = step.params["name"] or target_id
    from ...network.dns_filter.category_manager import category_manager
    from ...network.dns_filter.models import PolicyAssignmentScope

    if kind not in {"device", "user", "zone", "role"}:
        raise Clarification("Nieprawidłowy zakres polityki. / Invalid policy scope.")
    current_assignments = await category_manager.read_target_assignments(
        PolicyAssignmentScope(kind), target_id
    )
    if len(current_assignments) > 1:
        raise Clarification(
            "Cel ma kilka przypisań DNS. Sprawdź je w panelu. / "
            "The target has multiple DNS assignments. Review them in the panel."
        )
    current = current_assignments[0] if current_assignments else None
    step.dns_revision = current.model_dump_json() if current is not None else ""
    if current is not None:
        step.dns_previous_options = current.model_dump(
            mode="json",
            include={
                "enabled",
                "excluded_device_uuids",
                "excluded_usernames",
                "allow_device_override",
                "allow_user_override",
                "override_direction",
            },
        )
    step.params["previous_policy"] = current.policy_id if current is not None else None
    step.params["assignment_ids"] = [a.assignment_id for a in current_assignments]
    if op == "restore_policy":
        previous = references.get("previous_policy")
        if (
            not isinstance(previous, dict)
            or previous.get("scope") != kind
            or previous.get("target") != target_id
        ):
            raise Clarification(
                "Brak poprzedniej polityki w tej rozmowie. / No previous policy in this conversation."
            )
        if previous.get("policy"):
            command = command.model_copy(update={"policy": previous["policy"]})
            step.operation = op = "assign_policy"
            step.dns_restore_options = previous.get("options")
        else:
            step.operation = op = "remove_policy"
    if op == "assign_policy":
        from ...core.database import db
        from ...core.database_keys import DatabaseKeys

        policy = inventory.resolve("policy", command.policy, references)
        key = DatabaseKeys.dns_policy_key(policy["id"])
        rows = await optional_read(db.mget_primary([key]), timeout=1.5)
        record = rows[0] if rows and len(rows) == 1 else None
        if (
            not isinstance(record, dict)
            or record.get("policy_id") != policy["id"]
            or record.get("name") != policy["name"]
            or record.get("is_template") is True
        ):
            raise Clarification(
                "Nie można potwierdzić aktualnej polityki DNS. Sprawdź ją w panelu i powtórz polecenie. / "
                "The current DNS policy could not be verified. Check it in the panel and repeat the request."
            )
        step.params["policy"] = policy["id"]
        step.references["policy"] = policy["id"]
        step.preconditions.append(
            {
                "kind": "policy",
                "id": policy["id"],
                "row": policy.copy(),
                "primary": True,
                "definition_digest": dns_policy_definition_digest(record),
            }
        )
        step.label = f"{verb}: {label} → {policy['name']}"
    else:
        step.label = f"{verb}: {label}"


async def _prepare_internet_rule(
    step: PreparedStep, command: RoutineCommand, inventory: Inventory, references: dict
) -> None:
    from ...core.exceptions import HTTPConflictError
    from ...network.internet_access import service, temporary

    op = step.operation
    verb = step.label
    kind = step.params["scope"]
    target_id = step.params["target"]
    label = step.params["name"] or target_id
    if kind not in {"device", "user", "zone", "role"}:
        raise Clarification(
            "Wskaż odbiorcę reguły internetu. / Specify the internet rule target."
        )
    rule_target = (
        service._norm_mac(step.params["mac"]) if kind == "device" else target_id
    )
    try:
        policy = await service.load_policy(raise_on_invalid=True, verify_storage=True)
    except HTTPConflictError as exc:
        raise Clarification(exc.detail["message"]) from exc
    except ValidationError as exc:
        raise Clarification(
            "Zapisana polityka dostępu do internetu jest nieprawidłowa. / "
            "The saved internet access policy is invalid."
        ) from exc
    current_rule = policy.rule_for(kind, rule_target)
    current = current_rule.model_dump(mode="json") if current_rule else None
    step.params.update(
        rule_target=rule_target, previous_rule=current, minutes=command.minutes
    )
    profile_ids = []
    if op == "restore_internet":
        previous = references.get("previous_internet")
        if (
            not isinstance(previous, dict)
            or previous.get("scope") != kind
            or previous.get("target") != rule_target
            or "applied" not in previous
        ):
            raise Clarification(
                "Brak wcześniejszej reguły w tej rozmowie. / No previous rule in this conversation."
            )
        if previous["applied"] != current:
            raise Clarification(
                "Reguła dostępu zmieniła się od ostatniej operacji w tej rozmowie. / "
                "The internet access rule changed since the last action in this conversation."
            )
        old = previous["rule"]
        step.params["restore_rule"] = old
        if old:
            profile_ids = old["profiles"]
    if op == "apply_internet_profile":
        selection = inventory.resolve("profile", command.policy, references)
        step.params["profile"] = selection["id"]
        profile_ids = [selection["id"]]
    if op != "restore_internet" and not command.minutes:
        step.params["undo_rule"] = await temporary.restore_baseline(current)
    profiles = {}
    for profile_id in profile_ids:
        profile = policy.profile(profile_id)
        if profile is None:
            raise Clarification(
                "Profil dostępu do internetu już nie istnieje. / "
                "The internet access profile no longer exists."
            )
        profiles[profile_id] = profile.model_dump(mode="json")
    step.params["expected_profiles"] = profiles
    step.label = f"{verb}: {label}"
    if op == "apply_internet_profile":
        step.label += f" → {profiles[step.params['profile']]['name']}"
    if command.minutes:
        step.label += f" ({command.minutes} min)"


def _prepare_device_owner(
    step: PreparedStep, command: RoutineCommand, inventory: Inventory, references: dict
) -> None:
    owner = (
        inventory.resolve("user", command.user, references)
        if step.operation == "assign_owner"
        else None
    )
    step.params["owner"] = owner["id"] if owner else None
    if owner:
        step.references["user"] = owner["id"]
        if not owner.get("pending"):
            step.preconditions.append({"kind": "user", "id": owner["id"], "row": owner})
    label = step.params["name"] or step.params["target"]
    step.label = f"{step.label}: {label}"
    if owner:
        step.label += f" → {owner['name']}"


def _prepare_target(
    step: PreparedStep,
    command: RoutineCommand,
    inventory: Inventory,
    references: dict,
    *,
    language: str,
) -> tuple[str, dict]:
    op = step.operation
    device_ops = {
        "get_device",
        "move_device",
        "rename_device",
        "block_device",
        "authorize_device",
        "assign_owner",
        "clear_owner",
    }
    kind = (
        "device"
        if op in device_ops
        else (
            "user"
            if op in {"disable_user", "enable_user"}
            else command.scope or references.get("scope")
        )
    )
    if kind is None:
        raise Clarification(
            "Dla kogo zmienić ustawienie: urządzenia, osoby czy strefy? / Choose a device, person or zone."
        )
    if op == "get_device" and command.target == LAST_DEVICE:
        last_device = references.get("device")
        matches = [row for row in inventory.devices if row["id"] == last_device]
        if command.device_view in {"internet_pause", "browser_posture"}:
            last_mac = references.get("_device_mac")
            matches = [
                row for row in matches if last_mac and row.get("mac") == last_mac
            ]
        if len(matches) != 1:
            raise Clarification(
                "Podaj nazwę urządzenia."
                if language == "pl"
                else "Specify the device name."
            )
        target = matches[0]
    else:
        target = inventory.resolve(kind, command.target, references)
    step.params.update(
        scope=kind, target=target["id"], name=target.get("name", target["id"])
    )
    step.references.update({kind: target["id"], "scope": kind})
    if not target.get("pending"):
        step.preconditions.append({"kind": kind, "id": target["id"], "row": target})
    if kind == "device":
        step.params["mac"] = target["mac"]
        step.references["_device_mac"] = target["mac"]
    return kind, target


async def prepare(
    command: RoutineCommand,
    inventory: Inventory,
    references: dict,
    request,
    user,
    *,
    language: str = "en",
) -> PreparedStep:
    op = command.operation
    locale = 0 if language == "pl" else 1
    verb = _STEP_LABELS[op][locale]
    step = PreparedStep(operation=op, label=verb)
    if op in READ_OPERATIONS and op != "get_device":
        if op in {"get_account_history", "get_zone_history"}:
            is_account = op == "get_account_history"
            kind = "user" if is_account else "zone"
            if not command.target:
                raise Clarification(
                    "Podaj nazwę konta lub strefy."
                    if locale == 0
                    else "Specify the account or zone name."
                )
            subject = inventory.resolve(
                kind, command.target, references, allow_account_inflection=is_account
            )
            step.params.update(
                kind=kind,
                target=subject["id"],
                name=subject.get("name") or subject["id"],
                category=command.name,
            )
            return step
        if op == "get_port_vlan":
            step.params.update(target=command.target, vlan_id=command.vlan_id)
        if op == "get_managed_switch_port":
            step.params.update(target=command.target, port=command.port)
        if op == "get_threat_connection_history":
            from .threat_ip_status import _target_address

            destination = _target_address(command.peer)
            source = _target_address(command.source_ip)
            if (
                not command.target
                or destination is None
                or command.port is None
                or command.protocol == "icmp"
                or (command.source_ip is None) != (command.source_port is None)
                or (command.source_ip is not None and source is None)
                or (source is not None and source.version != destination.version)
            ):
                raise Clarification(
                    "Podaj urządzenie, adres docelowy, TCP albo UDP oraz port."
                    if locale == 0
                    else "Specify the device, destination address, TCP or UDP, and port."
                )
            device = inventory.resolve_read_device(
                command.target, command.target, user.username
            )
            step.params.update(
                name=device.get("name") or device["id"],
                mac=device["mac"],
                destination=str(destination),
                protocol=command.protocol,
                port=command.port,
                source=(source, command.source_port) if source is not None else None,
            )
        if op in {
            "get_dns_custom_domains",
            "get_dns_protection",
            "list_zones",
            "get_dns_policy_detail",
            "get_dns_policy_assignments",
            "get_dns_policy_scope_assignments",
            "get_dns_category_sources",
            "get_dns_category_detail",
            "get_dns_category_source_detail",
            "get_dns_subscribed_source_detail",
            "get_dns_named_list_detail",
            "get_client_dns_decision",
            "get_wireguard_status",
            "get_client_dns_conditional_decision",
            "get_client_dns_preview",
            "get_port_forwarding_status",
            "get_dns_conditional_status",
            "get_dhcp_pool_status",
            "get_dhcp_lease_duration",
            "get_dhcp_gateway_options",
            "get_zone_configuration",
            "get_zone_online_devices",
            "get_online_device_list",
            "get_anomaly_alerts",
            "get_security_anomaly_alerts",
            "get_ips_drop_history",
            "get_api_address_policy",
            "get_destination_route",
            "get_threat_ip_status",
            "get_threat_ip_sources",
            "get_threat_ip_history",
            "get_bridge_health",
            "get_wired_port_status",
            "get_installed_software",
            "get_vulnerability_status",
            "get_loop_guard_status",
            "get_loop_guard_history",
            "get_service_diagnostics",
            "get_gadnet_process_memory",
            "get_notification_channels",
            "get_admin_alert_settings",
            "get_roles_status",
            "get_vpn_client_access",
            "get_vpn_handshake_status",
            "get_frr_peers",
            "get_frr_blackhole",
            "get_policy_rule",
            "get_connection_rule_audit",
            "get_issued_certificate_detail",
            "get_tls_fingerprint_entry",
            "get_config_value",
            "get_wifi_country_channels",
            "get_bgp_peer_status",
            "get_ospf_peer_status",
            "get_bfd_peer_status",
        }:
            step.params["target"] = command.target
        if op in TRAFFIC_SUMMARY_OPERATIONS:
            step.params.update(
                traffic_hours=command.traffic_hours, traffic_class=command.traffic_class
            )
        if op in {"get_dns_query_counts", "get_metric_history"}:
            step.params.update(
                target=command.target, traffic_hours=command.traffic_hours
            )
        if op in NAMED_ACCOUNT_OPERATIONS:
            if not command.target:
                raise Clarification(
                    "Podaj nazwę konta." if locale == 0 else "Specify the account name."
                )
            if command.target == REQUEST_ACCOUNT:
                step.params["username"] = user.username
            else:
                step.params["username"] = inventory.resolve(
                    "user", command.target, references, allow_account_inflection=True
                )["id"]
        if op == "get_account_session_policy" and command.peer:
            device = inventory.resolve_read_device(
                command.peer, command.peer, user.username
            )
            step.params["device_mac"] = device["mac"]
        if op == "get_account_browser_blocks":
            step.params["days"] = 1 if command.name == "today" else 7
        if op == "get_ai_usage":
            step.params.update(target=command.target, calendar_period=command.name)
        if op == "get_account_guardian_domain":
            step.params["domain"] = command.name
        if op == "get_scoped_dns_list_assignments":
            scope = command.scope
            if not scope or not command.target:
                raise Clarification(
                    "Podaj nazwę urządzenia, strefy, konta lub roli."
                    if locale == 0
                    else "Specify a device, zone, account or role name."
                )
            if scope == "device":
                subject = inventory.resolve_read_device(
                    command.target, command.target, user.username
                )
            else:
                subject = inventory.resolve(
                    scope,
                    command.target,
                    references,
                    allow_account_inflection=True,
                    allow_role_inflection=True,
                )
            step.params.update(
                scope=scope,
                target=subject["id"],
                name=subject.get("name") or subject["id"],
                mac=subject.get("mac") if scope == "device" else None,
            )
        if op in {"get_scoped_internet_pause", "get_scoped_ai_access"}:
            scopes = {"zone", "user"}
            messages = (
                "Podaj nazwę strefy lub konta.",
                "Specify a zone or account name.",
            )
            if op == "get_scoped_internet_pause":
                scopes.add("role")
                messages = (
                    "Podaj nazwę strefy, konta lub roli.",
                    "Specify a zone, account or role name.",
                )
            if (
                command.scope is None
                or command.scope not in scopes
                or not command.target
            ):
                raise Clarification(messages[locale])
            subject = inventory.resolve(
                command.scope, command.target, references, allow_account_inflection=True
            )
            step.params.update(
                scope=command.scope,
                target=subject["id"],
                name=subject.get("name") or subject["id"],
                service_name=command.name,
            )
        if op in {
            "get_device_access",
            "get_device_pair_traffic",
            "get_mdns_device_path",
            "get_camera_recorder_path",
            "get_direct_print_path",
        }:
            if not command.target or not command.peer:
                raise Clarification(
                    "Podaj oba urządzenia." if locale == 0 else "Specify both devices."
                )
            source = inventory.resolve_read_device(
                command.target, command.target, user.username
            )
            destination = inventory.resolve_read_device(
                command.peer, command.peer, user.username
            )
            if source["id"] == destination["id"]:
                raise Clarification(
                    "Podaj dwa różne urządzenia."
                    if locale == 0
                    else "Specify two different devices."
                )
            for key, row in (("source", source), ("destination", destination)):
                step.params[key] = {
                    "name": row.get("name") or row["id"],
                    "mac": row["mac"],
                }
            if op in {"get_camera_recorder_path", "get_direct_print_path"}:
                step.params["ipv6"] = command.name == "ipv6"
            if op == "get_device_pair_traffic" and command.name in {"ipv4", "ipv6"}:
                step.params["family"] = command.name
        if op == "get_zone_access":
            if not command.target or not command.peer:
                raise Clarification(
                    "Podaj obie strefy." if locale == 0 else "Specify both zones."
                )
            if not inventory.zones:
                raise Clarification(
                    "Brak aktualnej listy stref."
                    if locale == 0
                    else "The current zone list is unavailable."
                )
            step.params["source"] = inventory.resolve(
                "zone", command.target, references
            )["id"]
            step.params["destination"] = inventory.resolve(
                "zone", command.peer, references
            )["id"]
        if op in {"get_zone_internet_access", "get_zone_tls_fingerprint_policy"}:
            if not command.target:
                raise Clarification(
                    "Podaj nazwę strefy." if locale == 0 else "Specify the zone name."
                )
            zone = inventory.resolve("zone", command.target, references)
            step.params["zone"] = zone["id"]
            if op == "get_zone_tls_fingerprint_policy":
                step.params["name"] = zone.get("name") or zone["id"]
            step.references["zone"] = zone["id"]
        if op == "list_devices" and command.scope == "user":
            if not command.target:
                raise Clarification("Specify the device owner.")
            step.params["owner"] = command.target
        return step
    if op == "create_one_way_connection":
        await _prepare_one_way_connection(step, command, inventory, user, locale)
        return step
    if op == "create_user":
        await _prepare_create_user(step, command, inventory, locale)
        return step
    kind, target = _prepare_target(
        step, command, inventory, references, language=language
    )
    label = target.get("name") or target["id"]
    if op == "get_device":
        step.params["data"] = target
        if command.presence_only:
            step.params["presence_only"] = True
        if command.device_view:
            step.params["device_view"] = command.device_view
            if command.device_view == "ai" and command.name:
                step.params["ai_service"] = command.name
            if command.device_view in {
                "dns_observation",
                "dns_conditional_observation",
                "dns_preview",
                "browser_simulation",
                "browser_diagnostics",
            }:
                step.params["domain"] = command.name
            if command.device_view == "route_preview":
                step.params["destination"] = command.name
                step.params["source_ip"] = command.source_ip
                if command.route_selectors is not None:
                    step.params["route_selectors"] = command.route_selectors
            if command.device_view == "internet_destination":
                step.params.update(
                    destination=command.name,
                    port=command.port,
                    destination_protocol=command.destination_protocol,
                )
            if command.device_view == "history":
                step.params["category"] = command.name
            if command.device_view == "traffic":
                step.params.update(
                    hours=command.traffic_hours or 1,
                    traffic_class=command.traffic_class,
                )
            if command.device_view == "destination_history":
                step.params.update(
                    destination=command.name, hours=command.traffic_hours or 1
                )
        return step
    if op in {"disable_user", "enable_user"}:
        if kind != "user":
            raise Clarification("Wskaż osobę. / Specify a user.")
        _protected_user(target)
        step.label = f"{verb}: {label}"
    elif op in {"move_device", "authorize_device"}:
        zone = inventory.resolve(
            "zone",
            command.zone or references.get("previous_zone") or "trusted",
            references,
        )
        step.params["zone"] = zone["id"]
        step.references["zone"] = zone["id"]
        from ..routes.devices import (
            _refuse_own_admin_device,
            _refuse_port_fixed_zone,
            _require_admin_zone_device,
        )

        await _refuse_own_admin_device(request, target["id"], zone["id"], user.username)
        await _require_admin_zone_device(target["mac"], zone["id"], user.username)
        await _refuse_port_fixed_zone(target["mac"], zone["id"])
        step.preconditions.append(
            {"kind": "zone", "id": zone["id"], "row": zone.copy(), "primary": True}
        )
        step.params["previous_zone"] = target.get("zone")
        step.label = f"{verb}: {label} → {zone['name']}"
    elif op == "block_device":
        from ..routes.devices import _refuse_own_admin_device

        await _refuse_own_admin_device(request, target["id"], "blocked", user.username)
        durations = {None: "permanent", 60: "1h", 1440: "24h"}
        if command.minutes not in durations:
            raise Clarification(
                "Blokada urządzenia: 60 lub 1440 minut; dla dowolnego czasu wybierz blokadę internetu. / Device block: 60 or 1440 minutes; use internet pause for other durations."
            )
        step.params.update(
            duration=durations[command.minutes], previous_zone=target.get("zone")
        )
        duration_label = (
            ("bezterminowo", "permanent")[locale]
            if command.minutes is None
            else f"{command.minutes} min"
        )
        step.label = f"{verb}: {label} ({duration_label})"
    elif op == "rename_device":
        from ...infrastructure.validation.validators.unified import validate_device_name

        name = validate_device_name(command.name or "", max_length=64)
        if not name:
            raise Clarification("Podaj nową nazwę. / Provide the new name.")
        step.params["new_name"] = name
        step.label = f"{verb}: {label} → {name}"
    elif op in {"assign_owner", "clear_owner"}:
        _prepare_device_owner(step, command, inventory, references)
    elif op in {"assign_policy", "remove_policy", "restore_policy"}:
        await _prepare_dns_policy(step, command, inventory, references)
    elif op in {
        "pause_internet",
        "resume_internet",
        "restore_internet",
        "apply_internet_profile",
    }:
        await _prepare_internet_rule(step, command, inventory, references)
    else:
        raise Clarification("Ta operacja jest niedostępna. / Operation unavailable.")
    return step


def _list_devices_by_zone(inventory: Inventory, language: str) -> dict:
    from ...network.zones.models import canonical_zone_id

    groups: dict[str, dict[str, Any]] = {
        canonical_zone_id(zone["id"]): {**zone, "devices": []}
        for zone in inventory.zones
    }
    other: dict[str, Any] = {
        "name": (
            "Poza znanymi strefami" if language == "pl" else "Outside known zones"
        ),
        "devices": [],
    }
    for device in inventory.devices:
        group = groups.get(canonical_zone_id(device.get("zone")), other)
        group["devices"].append(device)
    zone_rows = list(groups.values())
    if other["devices"]:
        zone_rows.append(other)
    message = "Urządzenia według stref." if language == "pl" else "Devices by zone."
    if not zone_rows:
        message = (
            "Brak stref i urządzeń."
            if language == "pl"
            else "No zones or devices found."
        )
    return {"success": True, "data": zone_rows, "message": message}


async def _list_stored_policies(operation: str, language: str) -> dict:
    en = language == "en"
    if operation == "list_policies":
        from ...network.dns_filter.category_manager import category_manager

        policies = await optional_read(
            category_manager.list_policies(primary_only=True)
        )
        rows = (
            [{"id": row.policy_id, "name": row.name} for row in policies]
            if policies is not None
            else None
        )
        label = "DNS policies" if en else "Polityki DNS"
    else:
        from ...network.internet_access import service

        policy = await optional_read(service.load_policy(primary_only=True))
        rows = (
            [row.model_dump(mode="json") for row in policy.rules]
            if policy is not None
            else None
        )
        label = (
            "Saved internet access rules"
            if en
            else "Zapisane reguły dostępu do internetu"
        )
    if rows is None:
        message = (
            f"Could not verify the current list of {label.lower()}."
            if en
            else f"{label} są teraz niedostępne."
        )
        return {"success": False, "message": message}
    return {"success": True, "data": rows, "message": f"{label}: {len(rows)}."}


async def _execute_read_action(
    step: PreparedStep, inventory: Inventory, request, user, language: str
) -> dict:
    op, p = step.operation, step.params
    if op in {"get_current_admin_identity", "get_my_voice_history_summary"}:
        from .account_status import (
            current_admin_identity_snapshot,
            own_assistant_history_snapshot,
        )

        result = (
            current_admin_identity_snapshot(request, user, language)
            if op == "get_current_admin_identity"
            else await own_assistant_history_snapshot(user, language)
        )
        return {
            "success": result.success,
            "message": result.message,
            "data": result.details,
        }
    if op in {"list_policies", "list_internet_rules"}:
        return await _list_stored_policies(op, language)
    if op in {"list_users", "list_household_members"}:
        household_only = op == "list_household_members"
        accounts = await optional_read(
            read_primary_user_rows(household_only=household_only)
        )
        label = (
            ("Domownicy" if household_only else "Użytkownicy")
            if language == "pl"
            else ("Household members" if household_only else "Users")
        )
        if accounts is None:
            message = (
                f"Nie udało się odczytać listy ({label.lower()})."
                if language == "pl"
                else f"Could not verify the current list of {label.lower()}."
            )
            return {"success": False, "message": message}
        return {
            "success": True,
            "data": accounts,
            "message": f"{label}: {len(accounts)}.",
        }
    if op == "get_managed_switch_port":
        from .switch_port_status import managed_switch_port_snapshot

        result = await managed_switch_port_snapshot(language, p["target"], p["port"])
        return {
            "success": result.success,
            "message": result.message,
            "data": result.details,
        }
    if op == "get_port_vlan":
        from .connectivity_status import port_vlan_snapshot

        result = await port_vlan_snapshot(language, p["target"], vlan_id=p["vlan_id"])
        return {
            "success": result.success,
            "message": result.message,
            "data": result.details,
        }
    if op == "get_zone_tls_fingerprint_policy":
        from .tls_fingerprint_status import zone_tls_fingerprint_snapshot

        return await zone_tls_fingerprint_snapshot(p["zone"], p["name"], language)
    if op in {"get_account_history", "get_zone_history"}:
        from .entity_history import entity_history_snapshot

        return await entity_history_snapshot(
            p["kind"],
            p["name"],
            p["target"],
            p["category"],
            language,
        )
    if op in NAMED_ACCOUNT_OPERATIONS:
        from .account_status import (
            account_browser_blocks_snapshot,
            account_browser_defaults_snapshot,
            account_browser_devtools_snapshot,
            account_browser_pairing_snapshot,
            account_enrolment_snapshot,
            account_guardian_domain_snapshot,
            account_guardian_snapshot,
            account_roles_snapshot,
            account_session_policy_snapshot,
            account_sessions_snapshot,
            named_account_snapshot,
        )
        from .browser_call_protection import account_call_protection_snapshot
        from .browser_posture_status import account_browser_posture_snapshot

        if op == "get_account_session_policy":
            snapshot = await account_session_policy_snapshot(
                p["username"], language, device_mac=p.get("device_mac")
            )
        elif op == "get_account_browser_blocks":
            snapshot = await account_browser_blocks_snapshot(
                p["username"], language, days=p["days"]
            )
        elif op == "get_account_guardian_domain":
            snapshot = await account_guardian_domain_snapshot(
                p["username"], language, target=p["domain"]
            )
        else:
            account_reader = {
                "get_account_browser_defaults": account_browser_defaults_snapshot,
                "get_account_browser_devtools": account_browser_devtools_snapshot,
                "get_account_browser_pairing": account_browser_pairing_snapshot,
                "get_account_browser_posture": account_browser_posture_snapshot,
                "get_account_call_protection": account_call_protection_snapshot,
                "get_account_status": named_account_snapshot,
                "get_account_enrolment": account_enrolment_snapshot,
                "get_account_guardian_status": account_guardian_snapshot,
                "get_account_roles": account_roles_snapshot,
                "get_account_sessions": account_sessions_snapshot,
            }[op]
            snapshot = await account_reader(p["username"], language)
        return {
            "success": snapshot.success,
            "message": snapshot.message,
            "data": snapshot.details,
        }
    if op == "get_scoped_dns_list_assignments":
        from .dns_list_status import scoped_dns_lists_snapshot

        snapshot = await scoped_dns_lists_snapshot(
            p["name"], p["scope"], p["target"], language, mac=p["mac"]
        )
        return {
            "success": snapshot.success,
            "message": snapshot.message,
            "data": snapshot.details,
        }
    if op == "get_scoped_ai_access":
        from .device_ai import scoped_ai_snapshot

        return await scoped_ai_snapshot(
            p["name"], p["scope"], p["target"], language, p["service_name"]
        )
    if op == "get_scoped_internet_pause":
        from .device_access import internet_pause_snapshot

        return await internet_pause_snapshot(
            p["name"], p["target"], language, scope=p["scope"]
        )
    if op == "get_device_access":
        from .device_access import device_access_snapshot

        return await device_access_snapshot(p["source"], p["destination"], language)
    if op == "get_device_pair_traffic":
        from .device_pair_traffic import device_pair_traffic_snapshot

        return await device_pair_traffic_snapshot(
            p["source"],
            p["destination"],
            language,
            requester=user.username,
            family=p.get("family"),
        )
    if op == "get_threat_connection_history":
        from .threat_ip_status import ThreatConnection, threat_ip_history_snapshot

        connection = ThreatConnection(
            p["name"], p["mac"], p["protocol"], p["port"], p.get("source")
        )
        result = await threat_ip_history_snapshot(
            language, p["destination"], connection=connection
        )
        return {
            "success": result.success,
            "message": result.message,
            "data": result.details,
        }
    if op in {"get_camera_recorder_path", "get_direct_print_path"}:
        from .peripheral_status import (
            camera_recorder_path_snapshot,
            direct_print_path_snapshot,
        )

        read = (
            camera_recorder_path_snapshot
            if op == "get_camera_recorder_path"
            else direct_print_path_snapshot
        )
        if p.get("ipv6"):
            return await read(p["source"], p["destination"], language, ipv6=True)
        return await read(p["source"], p["destination"], language)
    if op == "get_mdns_device_path":
        from .mdns_status import mdns_device_path_snapshot

        return await mdns_device_path_snapshot(p["source"], p["destination"], language)
    if op == "list_zone_devices":
        return _list_devices_by_zone(inventory, language)
    if op == "list_zones":
        from .zone_inventory_status import list_configured_zones

        if p.get("target") in {"subnets", "gateways", "assigned"}:
            return await list_configured_zones(language, addressing=p["target"])
        return await list_configured_zones(language)
    if op in OWN_PASSKEY_OPERATIONS:
        from .account_status import passkey_use_snapshot, passkeys_snapshot

        passkey_reader = (
            passkeys_snapshot if op == "get_my_passkeys" else passkey_use_snapshot
        )
        result = await passkey_reader(user.username, user.uuid, language)
        return {
            "success": result.success,
            "message": result.message,
            "data": result.details,
        }
    if op == "get_zone_internet_access":
        from .access_status import zone_internet_snapshot

        zone_result = await zone_internet_snapshot(p["zone"], language)
        return {
            "success": zone_result.success,
            "message": zone_result.message,
            "data": zone_result.details,
        }
    if op == "get_zone_access":
        from .access_status import zone_access_snapshot

        zone_result = zone_access_snapshot(
            p["source"], p["destination"], inventory.zone_records, language
        )
        return {
            "success": zone_result.success,
            "message": zone_result.message,
            "data": zone_result.details,
        }
    if op == "get_status":
        from .dispatcher import VoiceDispatcher
        from .grammar import ParsedVoiceCommand, VoiceAction

        result = await VoiceDispatcher().dispatch(
            ParsedVoiceCommand(action=VoiceAction.GET_STATUS),
            user.username,
            language=language,
        )
        return {
            "message": result.message,
            "_speech_text": result.speech_text,
            "data": result.details,
        }
    if op in STATUS_OPERATIONS:
        result = await read_status(
            op,
            language,
            request=request,
            target=p.get("target"),
            traffic_hours=p.get("traffic_hours"),
            traffic_class=p.get("traffic_class"),
            **(
                {"calendar_period": p.get("calendar_period")}
                if op == "get_ai_usage"
                else {}
            ),
        )
        return _status_result(result)
    if op == "get_device":
        rows = p["data"]
        message = str(p.get("name") or "")
        mac = rows.get("mac") or ""
        if p.get("presence_only"):
            from .device_observations import describe_presence

            return await describe_presence(message, mac, language)
        if view := p.get("device_view"):
            if view == "device_connection_rules":
                from .network_map_status import describe_device_connection_rules

                return await describe_device_connection_rules(
                    message, rows["id"], mac, language
                )
            if view == "device_tags":
                from .device_inventory_status import describe_device_tags

                return await describe_device_tags(message, mac, language)
            if view == "saved_diagnostics":
                from .device_inventory_status import describe_device_diagnostics

                return await describe_device_diagnostics(message, mac, language)
            if view == "browser_only":
                from .browser_only_status import device_browser_only_snapshot

                return await device_browser_only_snapshot(message, mac, language)
            if view == "browser_posture":
                from .browser_posture_status import device_browser_posture_snapshot

                return await device_browser_posture_snapshot(message, mac, language)
            if view == "internet_diagnostics":
                from .device_internet_diagnostics import (
                    device_internet_diagnostics_snapshot,
                )

                peer = p.get("diagnostic_requester_ip")
                if peer is not None:
                    return await device_internet_diagnostics_snapshot(
                        message,
                        mac,
                        language,
                        requester=user.username,
                        requester_ip=peer,
                    )
                return await device_internet_diagnostics_snapshot(
                    message, mac, language, requester=user.username
                )
            if view == "ipv6_addresses":
                from .device_ipv6 import describe_device_ipv6

                return await describe_device_ipv6(
                    message, mac, language, request_ip=p.get("request_ip")
                )
            if view == "destination_history":
                from .device_traffic_history import device_destination_volume

                return await device_destination_volume(
                    message,
                    mac,
                    user.username,
                    language,
                    destination=p.get("destination"),
                    hours=p["hours"],
                )
            if view == "route_preview":
                from .device_routing import device_route_preview

                return await device_route_preview(
                    message,
                    mac,
                    p.get("destination"),
                    language,
                    source_ip=p.get("source_ip"),
                    selectors=p.get("route_selectors"),
                )
            if view == "internet_destination":
                from .device_access import device_internet_destination_snapshot

                return await device_internet_destination_snapshot(
                    message,
                    mac,
                    p.get("destination"),
                    p.get("port"),
                    language,
                    protocol=p.get("destination_protocol"),
                )
            if view == "history":
                from .entity_history import entity_history_snapshot

                return await entity_history_snapshot(
                    "device", message, mac, p.get("category"), language
                )
            if view == "traffic":
                from .network_observations import device_traffic_snapshot

                return await device_traffic_snapshot(
                    message,
                    mac,
                    user.username,
                    language,
                    hours=p["hours"],
                    traffic_class=p.get("traffic_class"),
                )
            if view == "ai":
                from .device_ai import device_ai_snapshot

                return await device_ai_snapshot(
                    message, rows["id"], mac, language, p.get("ai_service")
                )
            if view == "dns":
                from .device_dns import device_dns_snapshot

                return await device_dns_snapshot(message, rows["id"], mac, language)
            if view == "dns_override":
                from .dns_override_status import device_dns_override_snapshot

                return await device_dns_override_snapshot(
                    message, rows["id"], mac, language
                )
            if view in {"dns_observation", "dns_conditional_observation"}:
                from .device_dns import named_device_dns_observation

                if view == "dns_conditional_observation":
                    return await named_device_dns_observation(
                        message, mac, p.get("domain"), language, conditional=True
                    )
                return await named_device_dns_observation(
                    message, mac, p.get("domain"), language
                )
            if view == "dns_path":
                from .dns_path_status import named_device_dns_path

                return await named_device_dns_path(message, mac, language)
            if view == "dns_preview":
                from .dns_preview import named_dns_preview

                return await named_dns_preview(
                    message, mac or rows["id"], p.get("domain"), language
                )
            if view == "browser_simulation":
                from .browser_simulation import browser_simulation_snapshot

                return await browser_simulation_snapshot(
                    message,
                    mac or "",
                    p.get("domain"),
                    language,
                    requester_ip=p.get("diagnostic_requester_ip"),
                )
            if view == "browser_diagnostics":
                from .browser_diagnostics import browser_diagnostics_snapshot

                return await browser_diagnostics_snapshot(
                    message,
                    mac or "",
                    p.get("domain"),
                    language,
                    requester_ip=p.get("diagnostic_requester_ip"),
                )
            if view == "safe_search":
                from .safe_search_status import named_safe_search_snapshot

                return await named_safe_search_snapshot(
                    message, mac or rows["id"], language
                )
            from .device_access import (
                device_firewall_snapshot,
                device_internet_refusals_snapshot,
                device_internet_runtime_snapshot,
                device_internet_snapshot,
                internet_pause_snapshot,
            )
            from .device_certificate import describe_device_certificate
            from .device_network_state import (
                describe_device_block,
                describe_device_dhcp_dns,
                describe_device_dhcp_gateway,
                describe_ips_isolation,
                describe_lease,
                describe_static_ip,
                describe_static_ip_options,
                describe_zone_change,
            )
            from .device_observations import (
                describe_device_isolation,
                describe_device_link,
                describe_device_wifi,
                describe_device_wifi_security,
            )
            from .device_session import describe_device_session
            from .peripheral_status import (
                describe_camera,
                describe_camera_credentials,
                describe_print_proxy,
                describe_print_quota,
                describe_printer,
            )
            from .vpn_kill_switch import device_vpn_protection_snapshot

            if view == "dhcp_gateway":
                return await describe_device_dhcp_gateway(
                    message,
                    mac,
                    language,
                    requester_ip=p.get("diagnostic_requester_ip"),
                )
            reader = {
                "dhcp_lease": describe_lease,
                "static_ip": describe_static_ip,
                "static_ip_options": describe_static_ip_options,
                "dhcp_dns": describe_device_dhcp_dns,
                "zone_change": describe_zone_change,
                "link": describe_device_link,
                "wifi_link": describe_device_wifi,
                "wifi_security": describe_device_wifi_security,
                "camera": describe_camera,
                "camera_credentials": describe_camera_credentials,
                "printer": describe_printer,
                "print_proxy": describe_print_proxy,
                "print_quota": describe_print_quota,
                "isolation": describe_device_isolation,
                "block_record": describe_device_block,
                "ips_isolation": describe_ips_isolation,
                "internet": device_internet_snapshot,
                "internet_runtime": device_internet_runtime_snapshot,
                "internet_pause": internet_pause_snapshot,
                "vpn_protection": device_vpn_protection_snapshot,
                "firewall": device_firewall_snapshot,
                "internet_refusals": device_internet_refusals_snapshot,
                "certificate": describe_device_certificate,
                "session": describe_device_session,
            }[view]
            return await reader(message, mac, language)
        from .device_observations import describe_device_summary_address

        message, rows = await describe_device_summary_address(
            message, rows, p.get("summary_request_ip"), language
        )
        zone = rows.get("zone")
        if zone:
            zone_name = next(
                (
                    row.get("name") or zone
                    for row in inventory.zones
                    if row["id"] == zone
                ),
                zone,
            )
            message += f". {'Strefa' if language == 'pl' else 'Zone'}: {zone_name}"
        return {"success": True, "data": rows, "message": message}
    if op == "list_devices":
        devices = inventory.devices
        if owner := p.get("owner"):
            devices = [row for row in devices if row.get("owner") == owner]
        label = "Urządzenia w sieci" if language == "pl" else "Devices on your network"
        return {
            "success": True,
            "data": devices,
            "message": f"{label}: {len(devices)}.",
        }
    raise ValueError(f"Unsupported assistant read operation: {op}")


async def _execute_one_way_connection(step: PreparedStep, user, language: str) -> dict:
    p = step.params
    from ...network.ui.network_map import (
        ConnectionRuleRequest,
        create_connection_rule,
    )

    await _check_one_way_connection(p["from_device"], p["to_device"])
    rule = await create_connection_rule(ConnectionRuleRequest(**p), current_user=user)
    applied = rule.enforced and not rule.unresolved_peers
    message = (
        f"Zapisano regułę połączenia. {step.label}"
        if language == "pl"
        else f"Connection rule saved. {step.label}"
    )
    return {
        "success": applied,
        "applied": applied,
        "message": message if applied else step.label,
        "data": {"rule_id": rule.rule_id},
    }


async def _execute_account_or_device_action(step: PreparedStep, request, user) -> Any:
    from ..models.requests import (
        DeviceAuthorizationRequest,
        DeviceBlockRequest,
        DeviceOwnerRequest,
        DeviceZoneAssignmentRequest,
        UserCreateRequest,
    )
    from ..routes import devices, users

    op, p = step.operation, step.params
    if op == "create_user":
        result = await users.create_user(UserCreateRequest(**p), current_user=user)
    elif op in {"disable_user", "enable_user"}:
        result = await (
            users.disable_user if op == "disable_user" else users.enable_user
        )(username=p["target"], current_user=user)
    elif op in {"assign_owner", "clear_owner"}:
        result = await devices.set_device_owner(
            device_id=p["target"],
            body=DeviceOwnerRequest(username=p["owner"]),
            current_user=user,
        )
    elif op == "rename_device":
        result = await devices.update_device_name(
            device_id=p["target"], name=p["new_name"], current_user=user
        )
    elif op == "move_device":
        result = await devices.assign_device_to_zone(
            p["target"],
            DeviceZoneAssignmentRequest(
                device_mac=p["mac"], device_name=p["name"][:64], zone_id=p["zone"]
            ),
            request,
            current_user=user,
        )
    elif op == "authorize_device":
        result = await devices.authorize_device(
            DeviceAuthorizationRequest(mac_address=p["mac"], zone=p["zone"]),
            request,
            current_user=user,
        )
    else:
        result = await devices.block_device(
            DeviceBlockRequest(
                mac_address=p["mac"],
                reason="policy",
                duration=p["duration"],
                notes="Confirmed local assistant action",
            ),
            request,
            current_user=user,
        )
    return result


async def _execute_dns_policy(step: PreparedStep, user) -> Any:
    from ...core.exceptions import HTTPConflictError
    from ...network.dns_filter.category_manager import category_manager
    from ...network.dns_filter.models import (
        PolicyAssignmentCreate,
        PolicyAssignmentScope,
    )
    from ..routes import dns_categories

    op, p = step.operation, step.params
    if op == "assign_policy":
        field = {
            "device": "device_uuid",
            "user": "username",
            "zone": "zone_id",
            "role": "role",
        }[p["scope"]]
        options = dict(step.dns_restore_options or {})
        restored_enabled = options.pop("enabled", None)
        body = PolicyAssignmentCreate(
            policy_id=p["policy"], scope=p["scope"], **{field: p["target"]}, **options
        )
        body._expected_revision = step.dns_revision
        digest = next(
            (
                before.get("definition_digest")
                for before in step.preconditions
                if before.get("kind") == "policy" and before.get("id") == p["policy"]
            ),
            None,
        )
        if not isinstance(digest, str):
            raise HTTPConflictError(
                detail="Powtórz polecenie przypisania polityki DNS. / Repeat the DNS policy assignment request."
            )
        body._expected_policy_digest = digest
        body._restored_enabled = restored_enabled
        result = await dns_categories.create_policy_assignment(body, current_user=user)
    else:
        if step.dns_revision == "" and await category_manager.read_target_assignments(
            PolicyAssignmentScope(p["scope"]), p["target"]
        ):
            raise HTTPConflictError(
                detail="Zmieniono przypisanie DNS. Powtórz polecenie. / DNS policy assignment changed. Repeat the request."
            )
        for identifier in p["assignment_ids"]:
            if step.dns_revision is None:
                await dns_categories.delete_policy_assignment(
                    identifier, current_user=user
                )
            else:
                await dns_categories._delete_policy_assignment(
                    identifier, current_user=user, expected_revision=step.dns_revision
                )
        result = {"success": True}
    return result


async def _execute_internet_rule(step: PreparedStep, user) -> Any:
    from ...network.internet_access.models import (
        InternetRule,
        InternetRuleInput,
        RulePrecondition,
    )
    from ..routes import internet_access

    op, p = step.operation, step.params
    expected = RulePrecondition(
        p["scope"], p["rule_target"], p["previous_rule"], p["expected_profiles"]
    )
    if op == "restore_internet":
        old = p["restore_rule"]
        if old:
            body = InternetRuleInput.model_validate(old)
            body._precondition = expected
            return await internet_access.put_internet_rule(body, current_user=user)
        return {
            **await internet_access._delete_internet_rule(
                p["previous_rule"]["rule_id"], user, precondition=expected
            ),
            "rule": None,
        }
    mode = (
        "block_all"
        if op == "pause_internet"
        else "allowlist" if op == "apply_internet_profile" else "allow_all"
    )
    body = InternetRuleInput(
        scope=p["scope"],
        target=p["rule_target"],
        mode=mode,
        profiles=[p["profile"]] if p.get("profile") else [],
    )
    if p["minutes"]:
        from ...network.internet_access.temporary import upsert_temporary

        return await upsert_temporary(
            InternetRule(**body.model_dump()),
            p["minutes"],
            user.username,
            precondition=expected,
        )
    body._precondition = expected
    return await internet_access.put_internet_rule(body, current_user=user)


def _status_result(result: ExecutionResult) -> dict:
    return {
        "success": result.success,
        "message": result.message,
        "_speech_text": result.speech_text,
        "data": result.details,
    }


async def execute_reads(
    steps: list[PreparedStep], inventory: Inventory, request, user, language: str
) -> list[dict]:
    if len(steps) == 2 and all(
        step.operation == "get_wireguard_status" for step in steps
    ):
        targets = [step.params.get("target") for step in steps]
        if set(targets) == {"inbound", "outbound"}:
            from .remote_status import wireguard_role_snapshots

            observations = await wireguard_role_snapshots(language)
            return [_status_result(observations[target]) for target in targets]
    return [
        await execute(step, inventory, request, user, language=language)
        for step in steps
    ]


async def execute(
    step: PreparedStep, inventory: Inventory, request, user, language="en"
) -> dict:
    op = step.operation
    if op in READ_OPERATIONS:
        return await _execute_read_action(step, inventory, request, user, language)
    if op == "create_one_way_connection":
        return await _execute_one_way_connection(step, user, language)
    if op in {
        "create_user",
        "disable_user",
        "enable_user",
        "assign_owner",
        "clear_owner",
        "rename_device",
        "move_device",
        "authorize_device",
        "block_device",
    }:
        result = await _execute_account_or_device_action(step, request, user)
    elif op in {"assign_policy", "remove_policy"}:
        result = await _execute_dns_policy(step, user)
    elif op in {
        "pause_internet",
        "resume_internet",
        "restore_internet",
        "apply_internet_profile",
    }:
        result = await _execute_internet_rule(step, user)
    else:
        raise ValueError("Unsupported prepared operation")
    if hasattr(result, "model_dump"):
        result = result.model_dump(mode="json")
    if not isinstance(result, dict):
        result = {"success": getattr(result, "status_code", 200) < 400}
    response = {
        "success": result.get("success", True) is True,
        "applied": result.get("applied"),
        "message": result.get("message") or step.label,
        "failed_steps": result.get("failed_steps", []),
    }
    if "expected_profiles" in step.params and "rule" in result:
        response["_internet_rule"] = result["rule"]
        response["_internet_restore"] = result.get(
            "restore_rule", step.params.get("undo_rule", step.params["previous_rule"])
        )
    return response
