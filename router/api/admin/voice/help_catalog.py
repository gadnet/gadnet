from .assistant_context import Clarification, Inventory
from .assistant_models import DeviceView, RoutineCommand
from .command_intent import quick_plan_request
from .inventory_index import normalized

_CAPABILITY_QUESTIONS = frozenset(
    {
        "co potrafisz",
        "co mozesz sprawdzic",
        "o co moge zapytac",
        "jak mozesz pomoc",
        "what can you do",
        "what can you check",
        "what can i ask you",
        "how can you help",
    }
)
_STARTER_OPERATIONS = (
    "get_wan_address",
    "get_wifi_status",
    "get_dns_runtime",
    "get_update_status",
)


def capabilities_answer(prompt: str, language: str) -> dict | None:
    if normalized(prompt) not in _CAPABILITY_QUESTIONS:
        return None
    en = language != "pl"
    introduction = (
        "I can check the router's current state, explain networking and security, and show where to find settings. Available changes require confirmation. Try one of these questions."
        if en
        else "Mogę sprawdzić bieżący stan routera, wyjaśnić zagadnienia sieci i bezpieczeństwa oraz wskazać ustawienia. Dostępne zmiany wymagają potwierdzenia. Wypróbuj jedno z tych pytań."
    )
    more = (
        "Ask me about any other setting in your own words."
        if en
        else "O inne ustawienia zapytaj własnymi słowami."
    )
    examples = [READ_EXAMPLES[operation][en] for operation in _STARTER_OPERATIONS]
    return {"success": True, "message": "\n".join((introduction, *examples, more))}


READ_EXAMPLES = {
    "get_status": ("status sieci", "Check network status"),
    "get_doq_status": (
        "Czy DoQ działa na routerze?",
        "Is the router's DoQ listener active?",
    ),
    "get_doh_status": (
        "Czy DoH działa na routerze?",
        "Is the router's DoH listener active?",
    ),
    "get_voice_feedback_status": (
        "Czy Piper działa?",
        "Is spoken voice feedback enabled?",
    ),
    "get_voice_synthesis_health": ("Przetestuj Pipera", "Test Piper"),
    "list_piper_voices": ("Jakie głosy ma Piper?", "Which Piper voices are installed?"),
    "get_speech_recognition_status": (
        "Czy działa rozpoznawanie mowy?",
        "Is speech recognition available?",
    ),
    "get_wan_address": ("Jaki jest adres WAN?", "What's our WAN IP?"),
    "get_router_lan_ipv4": (
        "Jaki adres ma router w LAN?",
        "What is the router's LAN IP?",
    ),
    "get_router_lan_ipv6": (
        "Jaki jest adres IPv6 routera w LAN?",
        "What is the router's LAN IPv6 address?",
    ),
    "get_wan_interface_mtu": ("Jakie jest MTU na WAN-ie?", "What is the WAN MTU?"),
    "get_wan_dhcp_lease": (
        "Kiedy wygasa dzierżawa DHCP na WAN?",
        "When does the WAN DHCP lease expire?",
    ),
    "get_wan_ipv4_subnet": (
        "Jaka jest maska na WAN-ie?",
        "What is my WAN subnet mask?",
    ),
    "get_wan_packet_status": ("Czy WAN gubi pakiety?", "Show WAN interface errors"),
    "get_wan_live_traffic": ("Pokaż bieżący ruch na WAN", "Show current WAN traffic"),
    "get_internet_diagnostics": (
        "Dlaczego internet nie działa?",
        "Why isn't the internet working?",
    ),
    "get_wan_uplink_addresses": (
        "Pokaż adresy obu łączy WAN",
        "What is the standby WAN IP?",
    ),
    "get_wan_ipv4_gateway": (
        "Jaka jest brama domyślna WAN?",
        "What is the WAN gateway?",
    ),
    "get_wan_ipv6_gateway": (
        "Jaka jest brama IPv6 na WAN?",
        "What is the WAN IPv6 gateway?",
    ),
    "get_wan_change_status": (
        "Czy zmiana WAN czeka na potwierdzenie?",
        "Is the WAN change pending confirmation?",
    ),
    "get_policy_routing_status": (
        "Ile mam reguł routingu?",
        "How many policy routing rules are there?",
    ),
    "get_policy_rule": (
        "Pokaż regułę routingu IPv4 o priorytecie 201",
        "Show IPv4 routing rules at priority 201",
    ),
    "get_vpn_kill_switch": (
        "Czy działa blokada awaryjna VPN?",
        "Is the VPN kill switch installed?",
    ),
    "get_destination_route": (
        "Którędy router wyśle ruch do 192.0.2.3?",
        "Show the route to 2001:db8::3",
    ),
    "get_wan_sqm_status": ("Sprawdź stan kolejki WAN", "Is SQM active on the WAN?"),
    "get_frr_status": ("Czy działa FRR?", "Is FRR installed?"),
    "get_frr_blackhole": (
        "Czy FRR ma trasę blackhole dla 203.0.113.0/24?",
        "Does FRR have a blackhole route for 203.0.113.0/24?",
    ),
    "get_frr_peers": ("Ile mam sesji BGP?", "Show OSPF neighbors"),
    "get_bgp_peer_status": (
        "Czy sesja BGP z 192.0.2.3 działa?",
        "Is the BGP peer 192.0.2.3 up?",
    ),
    "get_ospf_peer_status": (
        "Stan sąsiada OSPF 192.0.2.3",
        "Is the OSPF neighbor 192.0.2.3 full?",
    ),
    "get_bfd_peer_status": (
        "Czy sesja BFD z 192.0.2.3 działa?",
        "Check the BFD session with 2001:db8::3",
    ),
    "get_wan_connection_status": (
        "Jaki jest tryb WAN?",
        "Is my WAN using DHCP or PPPoE?",
    ),
    "get_wan_ipv6_address": ("Jaki mam adres IPv6 na WAN-ie?", "What's our WAN IPv6?"),
    "get_ipv6_delegation_status": (
        "Czy operator delegował prefiks IPv6?",
        "Did my ISP delegate an IPv6 prefix?",
    ),
    "get_public_ipv4": (
        "Jaki mam publiczny adres IP na WAN?",
        "What is the public IPv4 on WAN?",
    ),
    "get_egress_ipv4": ("Jaki mam publiczny adres IP?", "What is my public IP?"),
    "get_egress_ipv6": (
        "Jaki IPv6 widzi internet?",
        "What IPv6 address does the internet see?",
    ),
    "get_backup_status": (
        "Czy ostatnia kopia zapasowa się udała?",
        "When was the last backup?",
    ),
    "get_local_backup_storage": (
        "Ile miejsca zajmują lokalne kopie zapasowe?",
        "How much space do local backups use?",
    ),
    "get_backup_warning_status": (
        "Pokaż wynik kontroli konfiguracji kopii zapasowych",
        "Show the last backup configuration check",
    ),
    "get_backup_destinations": (
        "Czy mam skonfigurowaną kopię poza routerem?",
        "Are offsite backup destinations configured?",
    ),
    "get_offsite_backup_status": (
        "Kiedy ostatnio wykonano kopię poza routerem?",
        "When was the last successful offsite backup?",
    ),
    "get_recovery_objectives": ("Jakie mam RPO i RTO?", "What are my RPO and RTO?"),
    "get_verified_recovery_point": (
        "Z kiedy jest ostatnia sprawdzona kopia?",
        "When was the last verified Redis snapshot created?",
    ),
    "get_issued_certificate_detail": (
        "Pokaż certyfikat o numerze seryjnym 123",
        "Show certificate serial 123",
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
        "Kiedy wygasają certyfikaty HTTPS?",
        "When do the HTTPS certificates expire?",
    ),
    "get_ca_certificate_expiry": (
        "Kiedy wygasają certyfikaty CA?",
        "When does the root CA expire?",
    ),
    "get_pq_certificate_expiry": (
        "Kiedy wygasają certyfikaty postkwantowe?",
        "When does the post-quantum server certificate expire?",
    ),
    "get_admin_certificate_chain": (
        "Sprawdź łańcuch zaufania panelu administratora",
        "Check the admin panel certificate chain",
    ),
    "get_distributed_ca_status": (
        "Czy router udostępnia właściwy certyfikat CA?",
        "Does the setup portal serve the correct Root CA?",
    ),
    "get_admin_tls_status": (
        "Czy TLS panelu administratora działa?",
        "Check the live admin panel TLS listener",
    ),
    "get_household_tls_status": (
        "Czy TLS portalu domowników działa?",
        "Check the live household portal TLS listener",
    ),
    "get_pq_tls_status": (
        "Czy TLS postkwantowy działa?",
        "Check the live post-quantum TLS certificate",
    ),
    "get_client_tls_status": (
        "Czy moje połączenie TLS używa PQC?",
        "Does my TLS connection use hybrid key exchange?",
    ),
    "get_client_tls_version": (
        "Jakiej wersji TLS używa moje połączenie?",
        "What TLS version is my connection using?",
    ),
    "get_admin_mtls_status": (
        "Czy mTLS jest włączone?",
        "Is mTLS enabled?",
    ),
    "get_current_admin_auth": ("Jak się zalogowałem?", "How did I sign in?"),
    "get_current_admin_identity": (
        "Na jakie konto jestem zalogowany?",
        "Which account am I signed in as?",
    ),
    "get_my_voice_history_summary": (
        "Podsumuj moją historię asystenta",
        "Summarize my assistant history",
    ),
    "get_zone_labels": ("Jakie są etykiety stref?", "Show zone labels"),
    "get_zone_statistics": (
        "Ile urządzeń jest w każdej strefie?",
        "How many devices are in each zone?",
    ),
    "get_online_device_count": (
        "Ile urządzeń jest teraz online?",
        "How many devices are online?",
    ),
    "get_online_device_list": ("Kto jest online?", "Which devices are online?"),
    "get_zone_online_devices": (
        "Ile urządzeń jest teraz online w każdej strefie?",
        "How many devices are online in each zone?",
    ),
    "get_zone_configuration": (
        "Jaka jest konfiguracja strefy gościnnej?",
        "Show configuration for the guest zone",
    ),
    "get_zone_ipv6_warnings": (
        "Które strefy nie mają ochrony IPv6?",
        "Which zones lack IPv6 protection?",
    ),
    "get_wifi_status": ("Czy Wi-Fi działa?", "Is my Wi-Fi up?"),
    "get_requester_wifi_link": (
        "Czy jestem połączony z Wi-Fi routera?",
        "Am I connected to the router's Wi-Fi?",
    ),
    "get_wifi_setup_prompt_status": (
        "Dlaczego pojawia się komunikat o konfiguracji Wi-Fi?",
        "Why does the Wi-Fi setup prompt appear?",
    ),
    "get_config_value": (
        "Pokaż ustawienie system:default_timezone",
        "Show setting system:default_timezone",
    ),
    "get_wifi_clients": ("Kto jest połączony z Wi-Fi?", "Who is connected to Wi-Fi?"),
    "get_wifi_security": ("Czy moje Wi-Fi używa WPA3?", "Does my Wi-Fi use WPA3?"),
    "get_wifi_pmf": ("Czy moje Wi-Fi ma włączone PMF?", "Is PMF required on my Wi-Fi?"),
    "get_wifi_radio": ("Na jakim kanale działa Wi-Fi?", "What channel is Wi-Fi on?"),
    "get_wifi_client_limits": (
        "Ile urządzeń może połączyć się z Wi-Fi?",
        "How many devices can connect to Wi-Fi?",
    ),
    "get_wifi_ssid_visibility": (
        "Czy moja sieć Wi-Fi jest ukryta?",
        "Is my Wi-Fi network hidden?",
    ),
    "get_wifi_transmit_power": (
        "Jaka jest moc nadawania Wi-Fi?",
        "What is the Wi-Fi transmit power?",
    ),
    "get_wifi_regulatory": (
        "Jaki kraj jest ustawiony dla Wi-Fi?",
        "What regulatory domain is Wi-Fi using?",
    ),
    "get_wifi_channel_countries": (
        "Pokaż kraje w katalogu kanałów Wi-Fi",
        "List supported Wi-Fi countries",
    ),
    "get_wifi_country_channels": (
        "Jakie kanały Wi-Fi są dostępne w Polsce?",
        "Which Wi-Fi channels are available for Poland?",
    ),
    "get_wifi_security_modes": (
        "Jakie są dostępne tryby zabezpieczeń Wi-Fi?",
        "Which Wi-Fi security modes are available?",
    ),
    "get_wifi_health": ("Dlaczego Wi-Fi nie działa?", "Why isn't my Wi-Fi working?"),
    "get_wifi_client_isolation": (
        "Czy izolacja klientów Wi-Fi działa?",
        "Is Wi-Fi client isolation enabled?",
    ),
    "get_guest_wifi_policy": (
        "Czy goście w Wi-Fi widzą się nawzajem?",
        "Can guest Wi-Fi clients see each other?",
    ),
    "get_ports_status": ("Które porty mają kabel?", "Show Ethernet ports"),
    "get_wired_port_status": ("Pokaż stan portu eth1", "Check port eth1 link settings"),
    "get_wired_port_diagnostics": (
        "Czy są problemy z portami?",
        "Show Ethernet port warnings",
    ),
    "get_managed_switch_status": (
        "Ile mam przełączników?",
        "Does my router see any managed switches?",
    ),
    "get_managed_switch_port": (
        "Pokaż VLAN-y portu 3 na przełączniku Core",
        "Show port 3 on switch Core",
    ),
    "get_device_tag_catalog": (
        "Pokaż dostępne etykiety urządzeń",
        "List device tag options",
    ),
    "get_device_merge_proposals": (
        "Czy są propozycje scalenia urządzeń?",
        "Show device merge proposals",
    ),
    "get_device_stream_status": (
        "Pokaż stan strumienia urządzeń",
        "Show device update stream status",
    ),
    "get_pending_devices": (
        "Pokaż urządzenia do zatwierdzenia",
        "Show device approval queue",
    ),
    "get_isolation_status": (
        "Ile mam urządzeń w izolacji?",
        "How many devices are isolated?",
    ),
    "get_port_vlan": ("Pokaż VLAN-y portów", "Show VLANs on port eth1"),
    "get_failover_status": ("Czy działa łącze zapasowe?", "WAN failover status"),
    "get_wan_failover_event": (
        "Kiedy było ostatnie automatyczne przełączenie WAN?",
        "Why did WAN fail over?",
    ),
    "get_dns_protection": ("Czy DNS jest szyfrowany?", "Is DNSSEC enabled?"),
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
    "get_dns_runtime": ("Sprawdź stan usług DNS", "Check DNS service health"),
    "get_dns_query_counts": (
        "Ile zapytań DNS zablokowano w ostatnich 24 godzinach?",
        "How many DNS queries were blocked in the last 24 hours?",
    ),
    "get_dns_filter_apply": (
        "Czy udało się zastosować filtr DNS?",
        "Show the last DNS filter apply result",
    ),
    "get_dns_refresh_jobs": (
        "Kiedy odświeżą się listy DNS?",
        "Show DNS filter refresh jobs",
    ),
    "get_dns_ech_observations": ("Pokaż obserwacje ECH", "Show ECH observations"),
    "get_dns_c2_suspects": ("Pokaż sygnały C2 w DNS", "Show DNS C2 suspects"),
    "get_dns_watchdog_incident": (
        "Kiedy ostatnio ominięto filtr DNS?",
        "When was the DNS filter last bypassed?",
    ),
    "get_dns_watchdog_status": (
        "Pokaż wynik watchdoga DNS",
        "When did the DNS watchdog last run?",
    ),
    "get_dns_policy_path": (
        "Czy filtr DNS działa?",
        "Is the DNS filter being bypassed?",
    ),
    "get_dot_upstream_health": (
        "Sprawdź połączenie DoT",
        "Test the upstream DoT connection",
    ),
    "get_dnssec_runtime": ("Czy DNSSEC działa?", "Is DNSSEC validating?"),
    "get_dnssec_rejection": (
        "Czy DNSSEC odrzuca błędne podpisy?",
        "Does DNSSEC reject invalid signatures?",
    ),
    "get_dnssec_path": (
        "Porównaj DNSSEC filtra i resolvera",
        "Does DNSSEC work through the DNS filter?",
    ),
    "get_client_dns_decision": (
        "Czy router zablokował example.com na moim urządzeniu?",
        "Did the DNS filter block example.com on my device?",
    ),
    "get_client_dns_conditional_decision": (
        "Czy reguła warunkowa DNS zablokowała example.com?",
        "Did a conditional DNS rule block example.com?",
    ),
    "get_client_dns_preview": (
        "Czy domena example.com byłaby zablokowana?",
        "Would the DNS filter block example.com?",
    ),
    "get_client_safe_search": ("Czy mam SafeSearch?", "Is SafeSearch enabled for me?"),
    "get_dns_conditional_status": (
        "Czy zapora egzekwuje blokady warunkowe DNS?",
        "Show conditional DNS firewall counters",
    ),
    "get_dns_conditional_presets": (
        "Jakie są szablony reguł warunkowych DNS?",
        "What conditional DNS presets are available?",
    ),
    "get_dns_conditional_activations": (
        "Pokaż aktywne timery reguł warunkowych DNS",
        "Show active conditional DNS activations",
    ),
    "get_dhcp_runtime": ("Sprawdź stan serwera DHCP", "Check DHCP service health"),
    "get_dhcp_pool_status": ("Pokaż pule DHCP", "Show DHCP pools"),
    "get_admin_static_pool": (
        "Ile adresów zostało w statycznej puli administratora?",
        "How many addresses are left in the admin static IPv4 pool?",
    ),
    "get_dhcp_lease_limit": (
        "Jaki jest limit dzierżaw DHCP?",
        "What is the DHCP lease limit?",
    ),
    "get_dhcp_gateway_options": (
        "Jaką bramę podaje DHCP?",
        "What gateway does DHCP advertise?",
    ),
    "get_dhcp_lease_duration": (
        "Jaki jest czas dzierżawy DHCP?",
        "What is the DHCP lease duration?",
    ),
    "get_router_health": ("Pokaż kondycję routera", "Show router health checks"),
    "get_health_check_settings": (
        "Jakie mosty są monitorowane?",
        "Which bridges are monitored?",
    ),
    "get_startup_status": (
        "Czy GADNET zakończył rozruch?",
        "Did GADNET finish starting?",
    ),
    "get_admin_readiness": (
        "Czy panel administratora jest gotowy?",
        "Is the admin panel ready?",
    ),
    "get_hardware_status": (
        "Jaka jest temperatura routera?",
        "Is the router overheating?",
    ),
    "get_router_memory_status": (
        "Ile pamięci RAM ma router?",
        "How much free RAM does the router have?",
    ),
    "get_router_load_status": (
        "Czy router jest przeciążony?",
        "Is the router overloaded?",
    ),
    "get_metric_history": (
        "Jaka była temperatura CPU w ostatniej godzinie?",
        "What was the CPU temperature in the last hour?",
    ),
    "get_gadnet_process_memory": (
        "Pokaż użycie RAM procesów GADNET",
        "Show memory usage for GADNET processes",
    ),
    "get_boot_media_watchdog_status": (
        "Czy nośnik rozruchowy jest tylko do odczytu?",
        "When was the boot media last checked?",
    ),
    "get_router_storage_status": (
        "Ile wolnego miejsca jest na karcie SD?",
        "How much free space is on the SD card?",
    ),
    "get_watchdog_status": (
        "Czy sprzętowy watchdog działa?",
        "Is the hardware watchdog running?",
    ),
    "get_service_guard_status": (
        "Pokaż stan monitora usług",
        "When was the last automatic service restart?",
    ),
    "get_clock_sync_status": (
        "Czy czas routera jest zsynchronizowany?",
        "Is the router clock synchronized?",
    ),
    "get_clock_sources": (
        "Które serwery NTP odpowiadają?",
        "Which NTP servers are responding?",
    ),
    "get_boot_clock_reference": (
        "Kiedy odświeżono zegar rozruchowy?",
        "When was the boot clock reference last updated?",
    ),
    "get_clock_nts_status": ("Czy router używa NTS?", "Does the router use NTS?"),
    "get_service_diagnostics": (
        "Czy cron działa?",
        "Is the cron scheduler running?",
    ),
    "get_firewall_health": ("Sprawdź stan zapory", "Check firewall health"),
    "get_zone_enforcement_check": (
        "Pokaż wynik ostatniej kontroli zapory stref",
        "When was the last zone enforcement check?",
    ),
    "get_firewall_backend": ("Sprawdź silnik zapory", "Check firewall engine"),
    "get_geoblock_status": ("Czy działa geoblokada?", "Is country blocking active?"),
    "get_p2p_block_status": ("Czy działa blokada P2P?", "Is P2P port blocking active?"),
    "get_dns_category_statistics": (
        "Ile mam kategorii DNS?",
        "How many DNS categories are there?",
    ),
    "get_dns_categories": ("Jakie są kategorie DNS?", "List available DNS categories"),
    "get_dns_category_sources": (
        "Pokaż źródła kategorii DNS",
        "Show DNS category sources",
    ),
    "get_dns_category_detail": (
        "Co zawiera kategoria DNS Hazard?",
        "Show details for the DNS category Gambling",
    ),
    "get_dns_category_source_detail": (
        "Szczegóły źródła kategorii DNS «CERT»",
        "Show details for the DNS category source «CERT»",
    ),
    "get_dns_subscribed_sources": (
        "Jakie mam subskrypcje DNS?",
        "Show DNS subscriptions",
    ),
    "get_dns_subscribed_source_detail": (
        "Stan subskrypcji DNS «CERT»",
        "Status of the DNS subscription «CERT»",
    ),
    "get_browser_filter_catalog": (
        "Pokaż listy filtrów GADNET Browser",
        "Show GADNET Browser filter lists",
    ),
    "get_dns_named_lists": (
        "Jakie mam nazwane listy DNS?",
        "What named DNS lists do I have?",
    ),
    "get_dns_custom_domains": (
        "Pokaż własne wpisy domenowe DNS",
        "Show custom DNS domains",
    ),
    "get_dns_device_overrides": (
        "Pokaż wyjątki DNS urządzeń",
        "Show device DNS overrides",
    ),
    "get_dns_named_list_detail": (
        "Co jest na liście DNS «Szkoła»?",
        "What is on the DNS list «School»?",
    ),
    "get_dns_list_assignments": (
        "Ile mam przypisań list DNS?",
        "How many DNS list assignments do I have?",
    ),
    "get_scoped_dns_list_assignments": (
        "Jakie listy DNS ma strefa Goście?",
        "What DNS lists are assigned to the zone Guest?",
    ),
    "get_dns_policy_statistics": (
        "Ile mam polityk DNS?",
        "How many DNS policies are there?",
    ),
    "get_dns_policy_detail": (
        "Szczegóły polityki DNS «Rodzina»",
        "Show details for the DNS policy «Family»",
    ),
    "get_dns_policy_assignments": (
        "Pokaż przypisania polityk DNS",
        "Show DNS policy assignments",
    ),
    "get_dns_policy_scope_assignments": (
        "Pokaż przypisania polityk DNS do stref",
        "Show DNS policy assignments for zones",
    ),
    "get_threat_ip_status": (
        "Czy router blokuje złośliwe adresy IP?",
        "Does the router block malicious IP addresses?",
    ),
    "get_threat_ip_sources": (
        "Która lista zagrożeń zawiera IP 203.0.113.27?",
        "Which threat feed lists 203.0.113.27?",
    ),
    "get_threat_ip_history": (
        "Czy router blokował połączenia do 203.0.113.27?",
        "Did the router block connections to 203.0.113.27?",
    ),
    "get_threat_connection_history": (
        "Czy router blokował połączenia z Laptop do 203.0.113.27 TCP 443?",
        "Did the router block connections from Laptop to 203.0.113.27 TCP 443?",
    ),
    "get_port_forwarding_status": (
        "Pokaż przekierowania portów na WAN",
        "Show active port forwards",
    ),
    "get_bridge_health": (
        "Czy most br-lan działa?",
        "Show interfaces on bridge br-lan",
    ),
    "get_loop_guard_status": (
        "Czy ochrona przed pętlami działa?",
        "Show blocked ports on bridge br-lan",
    ),
    "get_loop_guard_history": (
        "Pokaż historię ochrony przed pętlami",
        "Show loop guard history on bridge br-lan",
    ),
    "get_redis_health": ("Sprawdź stan Redis", "Check Redis health"),
    "get_redis_memory_status": ("Ile pamięci używa Redis?", "Redis memory usage"),
    "get_log_sync_status": (
        "Kiedy skopiowano logi na nośnik?",
        "When were logs last copied to persistent storage?",
    ),
    "get_maintenance_launch": (
        "Pokaż ostatnie uruchomienia zadań cron",
        "Show recent cron launches",
    ),
    "get_maintenance_schedule": (
        "Pokaż harmonogram konserwacji",
        "Show the maintenance schedule",
    ),
    "get_logrotate_status": (
        "Czy logi bezpieczeństwa są kompresowane?",
        "Are security logs compressed?",
    ),
    "get_configuration_save_status": (
        "Kiedy router zapisał konfigurację na karcie?",
        "When was the boot configuration last saved?",
    ),
    "get_configuration_persistence": (
        "Czy bieżąca konfiguracja jest w archiwum rozruchowym?",
        "Does the boot archive contain the current configuration?",
    ),
    "get_boot_archive_staging": (
        "Czy jest miejsce na zapis konfiguracji?",
        "Is there enough space to save the boot archive?",
    ),
    "get_lbu_drift_status": (
        "Pokaż wynik kontroli LBU",
        "Show LBU drift status",
    ),
    "get_router_configuration": (
        "Jak skonfigurowany jest mój router?",
        "How is my router configured?",
    ),
    "get_anomaly_status": (
        "Czy detektor anomalii działa?",
        "Is the anomaly detector running?",
    ),
    "get_anomaly_alerts": ("Pokaż alerty anomalii", "Show anomaly alerts by severity"),
    "get_security_anomaly_alerts": (
        "Czy są teraz alerty o zagrożeniach sieciowych?",
        "Are there any open security anomaly alerts?",
    ),
    "get_ips_config": ("Pokaż ustawienia IPS", "Show IPS settings"),
    "get_ips_blocked_inventory": (
        "Ile zapisano aktywnych blokad IPS?",
        "How many active IPS blocks are saved?",
    ),
    "get_ips_drop_history": (
        "Czy IPS coś zablokował w ostatnich 24 godzinach?",
        "Did IPS block anything in the last 24 hours?",
    ),
    "get_anomaly_trend": ("Czy anomalii przybywa?", "Are anomalies increasing?"),
    "get_latest_anomaly_alert": (
        "Pokaż najnowszy otwarty alert anomalii",
        "Show the latest open anomaly alert",
    ),
    "get_anomaly_model_status": (
        "Sprawdź gotowość modelu detekcji anomalii",
        "Check anomaly detection model readiness",
    ),
    "get_sni_status": ("Czy SNI jest monitorowane?", "Is SNI monitoring enabled?"),
    "get_sni_observations": (
        "Podsumuj ostatnie obserwacje SNI",
        "Summarize recent SNI observations",
    ),
    "get_tls_fingerprint_status": ("Stan odcisków TLS", "Show TLS fingerprint status"),
    "get_tls_fingerprint_statistics": (
        "Pokaż statystyki odcisków TLS",
        "Show TLS fingerprint statistics",
    ),
    "get_tls_fingerprint_entry": (
        "Pokaż wpis odcisku TLS o ID entry-123",
        "Show TLS fingerprint entry ID entry-123",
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
        "Pokaż blokady odcisków TLS w zaporze",
        "Show loaded TLS fingerprint firewall rules",
    ),
    "get_ddns_status": ("Czy DDNS działa?", "DDNS status"),
    "get_wireguard_status": (
        "Czy serwer WireGuard działa?",
        "Is the WireGuard server up?",
    ),
    "get_wireguard_maintenance_status": (
        "Pokaż wynik kontroli cofania zmian serwera WireGuard",
        "Show WireGuard server rollback check",
    ),
    "get_vpn_client_access": ("Ilu mam klientów VPN?", "Check WireGuard client access"),
    "get_vpn_handshake_status": (
        "Ilu klientów VPN jest połączonych?",
        "Show recent WireGuard handshakes",
    ),
    "get_browser_relay_status": (
        "Czy przekaźnik GADNET Browser jest połączony?",
        "Is the Browser relay connected?",
    ),
    "get_browser_posture_requirements": (
        "Jakie są wymagania bezpieczeństwa GADNET Browser?",
        "What are the GADNET Browser security requirements?",
    ),
    "get_call_protection_settings": (
        "Czy ochrona rozmów jest włączona?",
        "Is call protection enabled?",
    ),
    "get_browser_only_status": (
        "Ile urządzeń ma tryb Tylko GADNET Browser?",
        "How many devices are in Browser-only mode?",
    ),
    "get_smart_home_status": ("Czy mDNS działa?", "Is Avahi running?"),
    "get_smart_home_zone_assignments": (
        "Ile jest odbiorników Smart Home w poszczególnych strefach?",
        "Show Smart Home assignments by zone",
    ),
    "get_smart_home_devices": (
        "Pokaż urządzenia Smart Home",
        "Show Smart Home devices",
    ),
    "get_mdns_operator_settings": (
        "Jaki jest limit logowania odrzuceń mDNS?",
        "What is the mDNS drop log rate limit?",
    ),
    "get_mdns_firewall_status": (
        "Pokaż reguły zapory mDNS",
        "Show installed mDNS firewall rules",
    ),
    "get_cameras_status": ("Ile mam kamer?", "Camera status"),
    "get_camera_grid_status": (
        "Sprawdź stan podglądu kamer",
        "Show camera preview grid status",
    ),
    "get_printing_status": ("Czy drukowanie działa?", "Printing status"),
    "get_printing_devices": (
        "Jakie drukarki mam przypisane?",
        "Show assigned printers",
    ),
    "get_printing_config": (
        "Jakie są ustawienia drukowania?",
        "Show printing settings",
    ),
    "get_printing_jobs": ("Pokaż historię zadań drukowania", "Show print job history"),
    "get_internet_access_status": (
        "Status dostępu do internetu",
        "Internet access status",
    ),
    "get_scoped_internet_pause": (
        "Do kiedy trwa pauza internetu dla strefy Goście?",
        "When does the internet pause for zone Guest end?",
    ),
    "get_ai_access_status": ("Zasady dostępu do usług AI", "AI access policy"),
    "get_ai_usage": ("Pokaż statystyki usług AI", "Show AI usage"),
    "get_scoped_ai_access": (
        "Sprawdź dostęp do AI dla strefy Goście",
        "Check AI access for account Ania",
    ),
    "get_account_status": ("Sprawdź stan konta Ania", "Check account status for Ania"),
    "get_account_history": (
        "Pokaż historię konta Ania",
        "Show history for account Ania",
    ),
    "get_account_enrolment": (
        "Sprawdź stan rejestracji konta Ani",
        "Does Ania have a valid enrollment link?",
    ),
    "get_account_browser_defaults": (
        "Domyślne ustawienia GADNET Browser dla Ani",
        "Browser defaults for Ania",
    ),
    "get_account_browser_devtools": (
        "Czy Ania ma włączone narzędzia deweloperskie?",
        "Are browser developer tools enabled for Ania?",
    ),
    "get_account_browser_pairing": (
        "Czy Ania ma sparowaną przeglądarkę GADNET?",
        "Paired browsers for Ania",
    ),
    "get_account_browser_posture": (
        "Pokaż raporty ochrony GADNET Browser dla Ani",
        "Show GADNET Browser security reports for Ania",
    ),
    "get_account_call_protection": (
        "Czy ochrona rozmów działa u Ani?",
        "Is call protection working for Ania?",
    ),
    "get_account_browser_blocks": (
        "Blokady GADNET Browser dla Ani z ostatnich 7 dni",
        "Browser block reports for Ania today",
    ),
    "get_account_guardian_status": (
        "Sprawdź prośby do opiekuna dla Ani",
        "Does Ania have any active guardian grants?",
    ),
    "get_account_guardian_domain": (
        "Do kiedy działa wyjątek opiekuna dla Ani na example.com?",
        "Does Ania have an active guardian exception for example.com?",
    ),
    "get_account_roles": ("Jaką rolę ma Ania?", "What roles does Ania have?"),
    "get_account_sessions": (
        "Ile aktywnych sesji ma konto Ani?",
        "Where is Ania signed in?",
    ),
    "get_account_session_policy": (
        "Jaka polityka sesji obowiązuje dla konta Ani?",
        "Check session policy for Ania",
    ),
    "get_zone_internet_access": (
        "Czy strefa Zaufana ma internet?",
        "Does the Guest zone have internet access?",
    ),
    "get_zone_tls_fingerprint_policy": (
        "Polityka odcisków TLS w strefie Zaufana",
        "Show TLS fingerprint policy for zone Guest",
    ),
    "get_zone_access": (
        "Czy goście mają dostęp do strefy zaufanej?",
        "Can the Guest zone access the Trusted zone?",
    ),
    "get_zone_matrix": (
        "Pokaż macierz dostępu między strefami",
        "Show the inter-zone access matrix",
    ),
    "get_zone_history": (
        "Co ostatnio zmieniło się w strefie Goście?",
        "Show recent events in the zone Guest",
    ),
    "get_device_access": (
        "Czy LAPTOP może połączyć się z DRUKARKA?",
        "Can device LAPTOP reach device PRINTER?",
    ),
    "get_device_pair_traffic": (
        "Czy widać ruch między LAPTOP a DRUKARKA?",
        "Is there traffic between LAPTOP and PRINTER?",
    ),
    "get_mdns_device_path": (
        "Czy LAPTOP wykryje DRUKARKA?",
        "Can LAPTOP discover PRINTER over mDNS?",
    ),
    "get_camera_recorder_path": (
        "Czy rejestrator NVR ma dostęp do kamery BRAMA?",
        "Can recorder NVR reach camera BRAMA?",
    ),
    "get_direct_print_path": (
        "Czy LAPTOP może drukować bezpośrednio na drukarce LASER?",
        "Can LAPTOP print directly to printer LASER?",
    ),
    "get_roles_status": ("Jakie są role?", "List household roles"),
    "get_sessions_status": ("Ile jest aktywnych sesji?", "Show active sessions"),
    "get_session_check_status": (
        "Pokaż wynik ostatniej kontroli sesji portalu",
        "When was the last portal session check?",
    ),
    "get_my_passkeys": ("Ile mam kluczy dostępu?", "How many passkeys do I have?"),
    "get_my_last_passkey_use": (
        "Kiedy ostatnio użyłem klucza dostępu?",
        "When was my passkey last used?",
    ),
    "get_update_status": ("Jaki jest stan aktualizacji?", "Show GADNET update status"),
    "get_update_outcome": (
        "Czy ostatnia aktualizacja się udała?",
        "Did the last GADNET update succeed?",
    ),
    "get_update_rollback_status": (
        "Czy mogę cofnąć aktualizację GADNET?",
        "Can I roll back the GADNET update?",
    ),
    "get_update_reboot_status": (
        "Czy po aktualizacji potrzebny jest restart?",
        "Does the router need a reboot after the update?",
    ),
    "get_live_update_offer": (
        "Sprawdź ofertę aktualizacji online",
        "Check the update catalog online",
    ),
    "get_update_availability": (
        "Czy jest aktualizacja GADNET?",
        "Is an update available?",
    ),
    "get_update_server_registration": (
        "Czy router jest zarejestrowany na serwerze aktualizacji?",
        "Is the router registered with the update server?",
    ),
    "get_update_keys": (
        "Czy klucz podpisu aktualizacji czeka na weryfikację?",
        "Is a release signing key offer pending?",
    ),
    "get_power_action_status": (
        "Czy zapisano dane przed wyłączeniem?",
        "Show shutdown save status",
    ),
    "get_offline_update_package": (
        "Czy pakiet aktualizacji offline jest gotowy?",
        "Is the offline update package ready?",
    ),
    "get_update_comparison": (
        "Co zmieni aktualizacja?",
        "What changes in the offered release?",
    ),
    "get_vulnerability_status": (
        "Czy router ma znane podatności?",
        "Does my router have known vulnerabilities?",
    ),
    "get_security_news_sources": (
        "Pokaż źródła aktualności bezpieczeństwa",
        "Show security news sources",
    ),
    "get_security_news": ("Pokaż aktualności bezpieczeństwa", "Show security news"),
    "get_installed_software": (
        "Ile pakietów jest zainstalowanych na routerze?",
        "Which version of openssl is installed?",
    ),
    "get_update_download_space": (
        "Czy wystarczy miejsca na pobranie aktualizacji?",
        "Is there enough space to download the update?",
    ),
    "get_update_bundle_status": (
        "Czy aktualizacja jest już pobrana?",
        "Has the update been downloaded?",
    ),
    "get_update_schedule": (
        "Kiedy router zainstaluje aktualizację?",
        "When will the update be installed?",
    ),
    "get_package_update_status": (
        "Czy pakiety Alpine są aktualne?",
        "Alpine package update status",
    ),
    "get_system_update_status": (
        "Czy system jest aktualny?",
        "Is the system up to date?",
    ),
    "get_push_protection_rules": (
        "Pokaż reguły powiadomień",
        "Show notification rules",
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
        "Ile jest subskrypcji Web Push?",
        "How many Web Push subscriptions are there?",
    ),
    "get_push_coverage": (
        "Czy ktoś odbiera alerty o zagrożeniach?",
        "Show threat notification coverage",
    ),
    "get_notification_status": (
        "Czy mam odbiorniki powiadomień?",
        "Admin notification status",
    ),
    "get_notification_delivery": (
        "Czy dochodzą powiadomienia?",
        "Check notification delivery",
    ),
    "get_push_test_delivery": (
        "Czy dotarło testowe powiadomienie?",
        "Did my test notification arrive?",
    ),
    "get_notification_channels": (
        "Jakie kanały powiadomień są włączone?",
        "Which notification channels are configured?",
    ),
    "get_ssh_access_status": (
        "Czy root ma dostęp przez SSH?",
        "Can I connect over SSH?",
    ),
    "get_ssh_sessions": (
        "Ile jest aktywnych sesji SSH?",
        "How many SSH connections are active?",
    ),
    "get_ssh_sign_in_audit": (
        "Ile było nieudanych logowań SSH?",
        "Were there any failed SSH sign-ins?",
    ),
    "get_admin_alert_settings": (
        "Pokaż ustawienia alertów administratora",
        "Check admin alert settings",
    ),
    "get_audit_summary": ("Podsumuj dziennik audytu", "Summarize recent audit events"),
    "get_audit_viewer_settings": (
        "Co jest domyślnie ukryte w audycie?",
        "Show audit viewer settings",
    ),
    "get_audit_event_types": (
        "Pokaż ostatnie typy zdarzeń audytu",
        "Show recent audit event types",
    ),
    "get_audit_integrity": (
        "Sprawdź integralność dziennika audytu",
        "Check audit log integrity",
    ),
    "get_settings_change": (
        "Kiedy ostatnio zmieniono ustawienia routera?",
        "When was the last router configuration change?",
    ),
    "get_sign_in_audit": (
        "Czy były nieudane logowania?",
        "When was the last failed login?",
    ),
    "get_certificate_pin_audit": (
        "Kiedy ostatnio odrzucono PIN certyfikatu?",
        "When was the last certificate PIN rejection?",
    ),
    "get_traffic_summary": (
        "Pokaż ruch internetowy z ostatniej godziny",
        "Show internet traffic over the last hour",
    ),
    "get_router_traffic": ("Podsumuj ruch samego routera", "Show router traffic"),
    "get_api_network_status": (
        "Jakie sieci mają dostęp do API?",
        "Which networks can access the API?",
    ),
    "get_api_listener_status": (
        "Na jakich adresach nasłuchuje API?",
        "What addresses is the API listening on?",
    ),
    "get_admin_wan_listener_status": (
        "Czy panel administratora nasłuchuje na WAN?",
        "Is the admin panel listening on WAN?",
    ),
    "get_admin_wan_input_status": (
        "Co pokazuje zapora dla panelu na WAN?",
        "What does the firewall show for the admin panel on WAN?",
    ),
    "get_admin_wan_access_status": (
        "Czy panel administratora jest dostępny z internetu?",
        "Can I reach the admin panel from the internet?",
    ),
    "get_api_address_policy": (
        "Czy 192.0.2.9 ma dostęp do API?",
        "Can 2001:db8::9 access the API?",
    ),
    "get_retention_status": (
        "Jak długo router przechowuje dane o ruchu?",
        "How long is security audit data retained?",
    ),
    "get_retention_cleanup": (
        "Kiedy ostatnio wykonano czyszczenie danych?",
        "When did data retention cleanup last run?",
    ),
    "get_retention_evidence": (
        "Sprawdź rzeczywistą retencję danych",
        "Check live Redis expiry",
    ),
    "get_pqc_status": ("Czy działa PQC?", "Post-quantum status"),
    "get_recovery_status": (
        "Status pakietu odzyskiwania",
        "Is the recovery bundle confirmed?",
    ),
    "get_recovery_generation_status": (
        "Czy mogę utworzyć pakiet odzyskiwania?",
        "Can I generate a recovery bundle?",
    ),
    "get_household_status": ("Status portalu domowników", "Household portal status"),
    "get_network_map_overview": ("Podsumuj mapę sieci", "Summarize the network map"),
    "get_saved_connection_rules": (
        "Podsumuj zapisane reguły połączeń",
        "Summarize saved connection rules",
    ),
    "get_connection_rule_audit": (
        "Historia reguły połączeń conn_1700000000_abcd1234_admin",
        "Connection rule history for conn_1700000000_abcd1234_admin",
    ),
    "get_topology_status": (
        "Czy router działa w trybie VLAN?",
        "Show network topology",
    ),
    "list_devices": ("admin jakie ma urządzenia?", "List devices"),
    "list_users": ("pokaż użytkowników", "List users"),
    "list_household_members": ("Pokaż domowników", "List household members"),
    "list_zones": ("pokaż strefy", "List zones"),
    "list_zone_devices": (
        "pokaż strefy i urządzenia w nich",
        "Show zones and the devices in them",
    ),
    "list_policies": ("pokaż polityki DNS", "List DNS policies"),
    "list_internet_rules": (
        "pokaż reguły dostępu do internetu",
        "Show internet access rules",
    ),
    "get_device": ("mój adres IP", "Show my IP address"),
}


DEVICE_READ_TEMPLATES: dict[DeviceView, tuple[str, str]] = {
    "dhcp_lease": ("Dzierżawa DHCP {device}", "DHCP lease for {device}"),
    "dhcp_gateway": (
        "Jaką bramę dostał {device} z DHCP?",
        "What gateway did {device} get from DHCP?",
    ),
    "static_ip": ("Rezerwacja DHCP dla {device}", "DHCP reservation for {device}"),
    "static_ip_options": (
        "Jaki stały adres IP mogę ustawić dla {device}",
        "What fixed IP can I assign to {device}",
    ),
    "dhcp_dns": (
        "Czy {device} odnowił dzierżawę DHCP po zmianie strefy?",
        "Did {device} renew its DHCP lease after the zone change?",
    ),
    "ipv6_addresses": (
        "Jaki adres IPv6 ma {device}?",
        "Show IPv6 addresses for {device}",
    ),
    "zone_change": (
        "Status zmiany strefy dla {device}",
        "Zone change status for {device}",
    ),
    "link": ("Jak jest podłączony {device}?", "How is {device} connected?"),
    "wifi_link": ("Sprawdź sygnał Wi-Fi {device}", "Is {device} connected to Wi-Fi?"),
    "wifi_security": ("Czy {device} używa WPA3?", "Does {device} use WPA3?"),
    "camera": ("Czy kamera {device} działa?", "Check camera status for {device}"),
    "camera_credentials": (
        "Sprawdź dane logowania ONVIF dla {device}",
        "Check ONVIF sign-in status for {device}",
    ),
    "printer": ("Czy drukarka {device} działa?", "Check last print job for {device}"),
    "print_proxy": (
        "Czy {device} może drukować przez proxy IPP?",
        "Can {device} print through the IPP proxy?",
    ),
    "print_quota": (
        "Sprawdź limit druku dla {device}",
        "Check printing quota for {device}",
    ),
    "isolation": ("Czy {device} jest w izolacji?", "Is {device} isolated?"),
    "block_record": ("Czy {device} jest zablokowany?", "Is {device} manually blocked?"),
    "ips_isolation": ("Czy IPS zablokował {device}?", "Is {device} blocked by IPS?"),
    "internet": ("Czy {device} ma internet?", "Does {device} have internet access?"),
    "internet_diagnostics": (
        "Dlaczego {device} nie ma internetu?",
        "Why can't {device} connect to the internet?",
    ),
    "internet_runtime": (
        "Czy zapora ma reguły dostępu do internetu dla {device}?",
        "Show installed Internet Access rules for {device}",
    ),
    "internet_pause": (
        "Do kiedy {device} ma wstrzymany internet?",
        "When does the internet pause for {device} end?",
    ),
    "vpn_protection": (
        "Sprawdź blokadę awaryjną VPN dla {device}",
        "Check the VPN kill switch for {device}",
    ),
    "firewall": (
        "Czy reguły zapory dla {device} są załadowane?",
        "Show installed firewall rules for {device}",
    ),
    "internet_destination": (
        "Czy {device} może połączyć się z 8.8.8.8 na porcie 443?",
        "Can {device} reach 8.8.8.8:443?",
    ),
    "internet_refusals": (
        "Ostatnie blokady internetu dla {device}",
        "Show recent internet access refusals for {device}",
    ),
    "dns": ("Polityka DNS dla {device}", "DNS policy for {device}"),
    "dns_override": ("Wyjątki DNS dla {device}", "DNS overrides for {device}"),
    "device_tags": ("Etykiety dla {device}", "Device tags for {device}"),
    "saved_diagnostics": (
        "Ostatni wynik diagnostyki dla {device}",
        "Last diagnostic result for {device}",
    ),
    "device_connection_rules": (
        "Reguły połączeń dla {device}",
        "Saved connection rules for {device}",
    ),
    "dns_path": (
        "Dokąd router przekierowuje DNS urządzenia {device}?",
        "Show DNS redirects for {device}",
    ),
    "dns_observation": (
        "Czy router zablokował example.com na {device}?",
        "Did the router block example.com on device {device}?",
    ),
    "dns_conditional_observation": (
        "Czy reguła warunkowa DNS zablokowała example.com na urządzeniu {device}?",
        "Did a conditional DNS rule block example.com on device {device}?",
    ),
    "dns_preview": (
        "Czy example.com byłaby zablokowana na {device}?",
        "Would example.com be blocked on device {device}?",
    ),
    "browser_simulation": (
        "Czy {device} otworzy example.com?",
        "Can {device} open example.com?",
    ),
    "browser_diagnostics": (
        "Dlaczego {device} nie otwiera example.com?",
        "Why can't {device} open example.com?",
    ),
    "browser_only": (
        "Czy {device} ma tryb Tylko GADNET Browser?",
        "Is {device} in Browser-only mode?",
    ),
    "browser_posture": (
        "Czy urządzenie {device} wymaga raportu ochrony GADNET Browser?",
        "Does device {device} require a GADNET Browser security report?",
    ),
    "safe_search": ("SafeSearch dla {device}", "Show SafeSearch for {device}"),
    "route_preview": (
        "Trasa z {device} do 203.0.113.1",
        "Show the route from {device} to 203.0.113.1",
    ),
    "history": (
        "Pokaż historię DHCP dla {device}",
        "Show DHCP history for {device}",
    ),
    "ai": (
        "Czy {device} ma dostęp do usługi AI ChatGPT?",
        "Can {device} use AI service ChatGPT?",
    ),
    "certificate": (
        "Kiedy wygasa certyfikat {device}?",
        "When does the client certificate for {device} expire?",
    ),
    "session": (
        "Czy {device} ma aktywną sesję portalu?",
        "Does {device} have an active portal session?",
    ),
    "traffic": (
        "Ile danych zużył {device} w ostatniej dobie?",
        "Data usage for {device} over the last 24 hours",
    ),
    "destination_history": (
        "Pokaż ruch {device} do 192.0.2.10 w ostatniej dobie",
        "Show traffic from {device} to 2001:db8::9 over the last 24 hours",
    ),
}


def _named_candidates(inventory: Inventory) -> list[tuple[str, str | None]]:
    from .assistant_session import is_critical_request

    candidates = []
    for row in inventory.devices[:5]:
        name = str(row.get("name") or row["id"])
        if (
            not name
            or name != name.strip()
            or not name.isprintable()
            or any(quote in name for quote in '«»“”"')
            or is_critical_request(name)
        ):
            continue
        try:
            resolved = inventory.resolve("device", name, {})
        except Clarification:
            continue
        if resolved["id"] == row["id"]:
            candidates.append((name, row.get("type")))
    return candidates


def _device_read_prompt(
    view: DeviceView, template: str, selected: str | None, placeholder: str
) -> str:
    if selected:
        prompt = template.format(device=f"«{selected}»")
        command = quick_plan_request(prompt, "admin")
        if (
            isinstance(command, RoutineCommand)
            and command.operation == "get_device"
            and command.device_view == view
            and command.target == selected
        ):
            return prompt
    return template.format(device=f"«{placeholder}»")


def device_read_examples(inventory: Inventory) -> dict[DeviceView, tuple[str, str]]:
    candidates = _named_candidates(inventory)
    preferred_kind = {
        "camera": "camera",
        "camera_credentials": "camera",
        "printer": "printer",
    }
    examples = {}
    for view, (pl, en) in DEVICE_READ_TEMPLATES.items():
        kind = preferred_kind.get(view)
        selected = next(
            (
                name
                for name, device_type in candidates
                if kind is None or device_type == kind
            ),
            None,
        )
        examples[view] = (
            _device_read_prompt(view, pl, selected, "nazwa urządzenia"),
            _device_read_prompt(view, en, selected, "device name"),
        )
    return examples
