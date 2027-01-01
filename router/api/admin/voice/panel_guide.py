import re
from collections.abc import Iterable
from dataclasses import dataclass

from .assistant_models import HelpExample
from .inventory_index import normalized
from .panel_actions import PanelAction, action_for_prompt


@dataclass(frozen=True)
class PanelPage:
    path: str
    pl: str
    en: str
    aliases: tuple[str, ...] = ()


_VOICE_FEEDBACK_TOPICS = (
    "piper",
    "odczytywanie odpowiedzi",
    "odczytywanie odpowiedzi na głos",
    "syntezę mowy",
    "syntezę mowy piper",
    "spoken voice feedback",
    "spoken replies",
    "speech synthesis",
    "piper speech synthesis",
)

PANEL_PAGES = (
    PanelPage("", "Pulpit", "Dashboard"),
    PanelPage("network-map", "Mapa sieci", "Network map", ("mapę sieci", "topologia")),
    PanelPage(
        "settings",
        "Ustawienia routera",
        "Router settings",
        ("ustawienia",),
    ),
    PanelPage(
        "plugins",
        "Pluginy i rozszerzenia",
        "Plugins and extensions",
        ("pluginy", "wtyczki", "plugins", "extensions"),
    ),
    PanelPage(
        "remote-network",
        "Dostęp zdalny i DDNS",
        "Remote access and DDNS",
        ("dostęp zdalny", "remote access", "vpn"),
    ),
    PanelPage(
        "devices",
        "Urządzenia",
        "Devices",
        (
            "lista urządzeń",
            "listę urządzeń",
            "device list",
            "stały adres IP",
            "rezerwację DHCP",
            "fixed IP address",
            "DHCP reservation",
        ),
    ),
    PanelPage(
        "zones",
        "Strefy bezpieczeństwa",
        "Security zones",
        (
            "strefy",
            "zones",
            "izolacja",
            "izolację",
            "pule DHCP",
            "czas dzierżawy DHCP",
            "DHCP pools",
            "DHCP lease duration",
            "macierz dostępu między strefami",
            "inter-zone access matrix",
        ),
    ),
    PanelPage(
        "ports",
        "Porty sieciowe",
        "Network ports",
        ("porty", "ports", "vlan", "wan failover", "awaryjne łącze"),
    ),
    PanelPage(
        "wifi",
        "Ustawienia Wi-Fi",
        "Wi-Fi settings",
        ("wi-fi", "wifi", "sieć bezprzewodowa", "hasło wi-fi", "wi-fi password"),
    ),
    PanelPage(
        "smart-home", "Inteligentny dom", "Smart home", ("mdns", "smart home discovery")
    ),
    PanelPage("cameras", "Kamery", "Cameras", ("kamery ip", "ip cameras")),
    PanelPage(
        "printing", "Drukowanie", "Printing", ("drukarki", "printers", "airprint")
    ),
    PanelPage(
        "connection-rules",
        "Reguły połączeń",
        "Connection rules",
        ("reguły zapory", "firewall rules", "firewall"),
    ),
    PanelPage(
        "dns-filter",
        "Filtrowanie domen (DNS)",
        "Domain filtering (DNS)",
        ("dns", "filtr dns", "dns filter", "dns filtering"),
    ),
    PanelPage(
        "ai-access",
        "Dostęp do usług AI",
        "AI access",
        ("zasady dostępu do ai", "ai access policy", "statystyki usług ai", "ai usage"),
    ),
    PanelPage("internet-access", "Dostęp do internetu", "Internet access"),
    PanelPage(
        "traffic-destinations",
        "Cele ruchu",
        "Traffic destinations",
        ("zużycie internetu", "ruch sieciowy", "traffic usage"),
    ),
    PanelPage(
        "anomaly",
        "Wykrywanie anomalii",
        "Anomaly detection",
        ("anomalie", "anomalies", "alerty ips"),
    ),
    PanelPage(
        "sni-mode", "Obserwacja SNI", "SNI monitoring", ("sni", "obserwację sni")
    ),
    PanelPage(
        "audit-logs",
        "Dziennik audytu",
        "Audit log",
        ("logi", "logi audytu", "audit logs"),
    ),
    PanelPage("users", "Użytkownicy", "Users", ("użytkowników", "konta", "accounts")),
    PanelPage("roles", "Role", "Roles", ("role użytkowników", "user roles")),
    PanelPage(
        "active-sessions", "Aktywne sesje", "Active sessions", ("sesje", "sessions")
    ),
    PanelPage("session-policies", "Polityki sesji", "Session policies"),
    PanelPage(
        "credentials",
        "Klucze bezpieczeństwa",
        "Security keys",
        ("passkeys", "passkey", "klucze dostępu", "webauthn"),
    ),
    PanelPage(
        "push-protection",
        "Powiadomienia i alerty",
        "Notifications and alerts",
        ("powiadomienia", "notifications", "alerty", "alerts"),
    ),
    PanelPage(
        "onboarding-page",
        "Strona domowników",
        "Household portal",
        ("stronę domowników", "portal domowników"),
    ),
    PanelPage(
        "network-access",
        "Dostęp sieciowy do API",
        "Network access to the API",
        ("dostęp do api", "api access"),
    ),
    PanelPage(
        "privacy",
        "Prywatność i RODO",
        "Data rights (GDPR)",
        ("prywatność", "privacy", "rodo", "gdpr"),
    ),
    PanelPage(
        "certificates",
        "Certyfikaty PKI",
        "PKI certificates",
        ("certyfikaty", "certificates", "pki"),
    ),
    PanelPage(
        "est",
        "Serwer zapisów certyfikatów EST",
        "EST certificate enrolment",
        ("est", "zapisy certyfikatów", "certificate enrolment", "rfc 7030"),
    ),
    PanelPage(
        "federation",
        "Tożsamość routera i floty",
        "Router identity and fleets",
        ("floty", "paszport routera", "zaufane routery", "router federation"),
    ),
    PanelPage(
        "wp-agents",
        "Agenci bezpieczeństwa WordPress",
        "WordPress security agents",
        ("wordpress", "wp-agent", "wp agent", "agenci wordpress"),
    ),
    PanelPage(
        "pqc-status",
        "Status kryptografii PQC",
        "Post-quantum cryptography status",
        ("pqc", "kryptografia postkwantowa", "post-quantum cryptography"),
    ),
    PanelPage(
        "recovery",
        "Odzyskiwanie i depozyt kluczy",
        "Recovery and key escrow",
        ("odzyskiwanie", "recovery"),
    ),
)

_SETTINGS_SECTIONS = (
    PanelPage(
        "settings#settings-system-power",
        "Zasilanie routera",
        "Router power controls",
        ("restart routera", "wyłączenie routera", "router restart", "router shutdown"),
    ),
    PanelPage(
        "settings#settings-ssh",
        "Dostęp SSH",
        "SSH access",
        (
            "ssh",
            "logowanie root przez SSH",
            "klucz publiczny SSH",
            "sesję tymczasową SSH",
            "SSH root login",
            "SSH public key",
            "temporary SSH session",
        ),
    ),
    PanelPage(
        "settings#settings-geoblock",
        "Blokowanie geograficzne",
        "Geographic blocking",
        (
            "geoblokadę",
            "geoblokada",
            "listę blokowanych krajów",
            "geo-blocking",
            "blocked countries",
            "GeoIP",
        ),
    ),
    PanelPage(
        "settings#settings-section-interface",
        "Preferencje interfejsu",
        "Interface preferences",
        ("język panelu", "język interfejsu", "panel language", "interface language"),
    ),
    PanelPage(
        "settings#settings-section-family_dns",
        "Rodzinny DNS",
        "Family DNS",
        ("ochronę DNS poza domem", "DNS protection away from home"),
    ),
    PanelPage(
        "settings#settings-section-voice_assistant",
        "Ustawienia asystenta głosowego",
        "Voice assistant settings",
        (
            "asystenta głosowego",
            "ustawienia AI asystenta",
            "voice assistant",
            "AI assistant settings",
            *_VOICE_FEEDBACK_TOPICS,
        ),
    ),
    PanelPage(
        "settings#settings-section-system_info",
        "Informacje o systemie",
        "System information",
        ("wersję systemu", "model routera", "router version", "router model"),
    ),
    PanelPage(
        "settings#settings-section-updates",
        "Źródło i automatyzacja aktualizacji",
        "Update source and automation",
        (
            "serwer aktualizacji",
            "automatyczne aktualizacje",
            "update server",
            "automatic updates",
        ),
    ),
    PanelPage(
        "settings#settings-section-security_rate_limits",
        "Limity częstotliwości żądań",
        "Rate limits",
        (
            "limity żądań API",
            "limit prób logowania na IP",
            "API rate limits",
            "login rate limit",
        ),
    ),
    PanelPage(
        "settings#settings-section-security_sessions",
        "Limity i czas trwania sesji",
        "Session limits and timeouts",
        (
            "limit sesji",
            "czas trwania sesji",
            "session timeout",
            "concurrent session limits",
        ),
    ),
    PanelPage(
        "settings#settings-section-security_password",
        "Polityka haseł i blokada konta",
        "Password policy and account lockout",
        (
            "politykę haseł",
            "wymagania dla hasła",
            "blokadę konta po nieudanych logowaniach",
            "password policy",
            "account lockout",
        ),
    ),
    PanelPage(
        "settings#settings-section-threat_intel",
        "Blokowanie złośliwych adresów",
        "Malicious address blocking",
        (
            "listy złośliwych adresów",
            "źródła threat intelligence",
            "threat intelligence feeds",
            "malicious IP feeds",
        ),
    ),
    PanelPage(
        "settings#settings-section-ssh_access",
        "Limity dostępu SSH",
        "SSH access limits",
        (
            "limit czasu sesji SSH",
            "limit kluczy SSH",
            "SSH session timeout",
            "SSH key limit",
        ),
    ),
    PanelPage(
        "settings#settings-section-remote_access",
        "Konfiguracja przekaźnika dostępu zdalnego",
        "Remote resource access settings",
        (
            "adres przekaźnika dostępu zdalnego",
            "adres przekaźnika GADNET Browser",
            "remote relay URL",
            "GADNET Browser relay URL",
        ),
    ),
    PanelPage(
        "settings#settings-section-privacy",
        "Ustawienia rejestrowania ruchu",
        "Traffic logging settings",
        (
            "retencję danych o ruchu",
            "rejestrowanie ruchu urządzeń",
            "traffic data retention",
            "device traffic accounting",
        ),
    ),
    PanelPage(
        "settings#settings-section-logging",
        "Rotacja dzienników",
        "Log rotation",
        ("rotację logów", "rozmiar pliku logu", "log file size"),
    ),
    PanelPage(
        "settings#settings-section-notifications",
        "Domyślne ustawienia powiadomień",
        "Notification defaults",
        (
            "domyślne powiadomienia",
            "domyślne ustawienia Web Push",
            "Web Push defaults",
            "default notification settings",
        ),
    ),
    PanelPage(
        "settings#settings-section-alerts",
        "Poziomy alertów administratora",
        "Admin alert levels",
        (
            "poziom alertu",
            "poziomy alertów",
            "admin alert severity",
            "admin alert level",
        ),
    ),
)

_AI_DEVICE_ACTIVITY = PanelPage(
    "ai-access#ai-activity-title",
    "Aktywność AI według urządzeń",
    "AI activity per device",
    ("statystyki ai według urządzeń", "ai usage by device", "ai usage per device"),
)

PANEL_DASHBOARD_VIEWS = (
    PanelPage(
        "?tab=start",
        "Pulpit: Start",
        "Dashboard: Start",
        ("widok główny pulpitu", "main dashboard view"),
    ),
    PanelPage(
        "?tab=home",
        "Pulpit: Dom i strefy",
        "Dashboard: Home and zones",
        (
            "osoby i strefy na pulpicie",
            "urządzenia na pulpicie",
            "widok urządzeń na pulpicie",
            "dashboard people and zones",
            "dashboard devices",
            "devices on the dashboard",
        ),
    ),
    PanelPage(
        "?tab=rules",
        "Pulpit: Zasady",
        "Dashboard: Rules",
        ("ochrona na pulpicie", "zasady na pulpicie", "dashboard protection"),
    ),
    PanelPage(
        "?tab=stats",
        "Pulpit: Statystyki",
        "Dashboard: Statistics",
        (
            "historię routera na pulpicie",
            "statystyki na pulpicie",
            "router history on the dashboard",
        ),
    ),
)

PANEL_SECTIONS = (
    PanelPage(
        "cameras#cameras-grid-section",
        "Podgląd kamer na żywo",
        "Live camera preview",
        ("podgląd na żywo", "podgląd kamer", "live camera view", "camera preview"),
    ),
    PanelPage(
        "cameras#cameras-cred-form",
        "Logowanie do kamer",
        "Camera sign-in",
        ("ustawienia logowania do kamer", "camera sign-in settings"),
    ),
    _AI_DEVICE_ACTIVITY,
    *_SETTINGS_SECTIONS,
    PanelPage(
        "network-map#firewall-terminal-btn",
        "Terminal zapory",
        "Firewall terminal",
        ("terminal firewalla",),
    ),
    PanelPage(
        "ai-access#dashboard",
        "Pulpit dostępu do AI",
        "AI access dashboard",
    ),
    PanelPage(
        "ai-access#rules",
        "Reguły dostępu do usług AI",
        "AI access rules",
        ("regułę dostępu do ai", "ai access rule"),
    ),
    PanelPage(
        "ai-access#preview",
        "Podgląd dostępu do usług AI",
        "AI access preview",
        ("podgląd dostępu do ai", "ai service access preview"),
    ),
    PanelPage(
        "ai-access#services",
        "Katalog usług AI",
        "AI service catalogue",
        ("listę usług ai", "ai service catalog", "list of ai services"),
    ),
    PanelPage("devices#network", "Urządzenia sieciowe", "Network devices"),
    PanelPage(
        "devices#shared",
        "Usługi udostępnione",
        "Shared services",
        ("usługę udostępnioną", "shared service"),
    ),
    PanelPage(
        "settings#settings-network-diagnostics",
        "Diagnostyka sieci",
        "Network diagnostics",
        ("diagnostykę sieci", "diagnostykę połączenia", "connection diagnostics"),
    ),
    PanelPage(
        "users#users-access-panel",
        "Witryny i dostęp do treści",
        "Sites and content access",
        ("dostęp do witryn domownika", "member website access"),
    ),
    PanelPage(
        "users#users-messages-panel",
        "Wiadomości i zgody domowników",
        "Household messages and approvals",
        ("wiadomości i zgody", "messages and approvals"),
    ),
    PanelPage(
        "users#guardian",
        "Prośby o odblokowanie",
        "Unlock requests",
        (
            "prośby do opiekuna",
            "prośbę o odblokowanie",
            "unlock request",
            "guardian requests",
        ),
    ),
    PanelPage(
        "users#btn-install-browser",
        "Instalacja GADNET Browser",
        "Install GADNET Browser",
        ("GADNET Browser", "instalator GADNET Browser", "GADNET Browser installer"),
    ),
    PanelPage(
        "users#users-content",
        "Konta domowników",
        "Household accounts",
        (
            "link rejestracyjny domownika",
            "sparowane przeglądarki domownika",
            "member passkey setup link",
            "paired browsers for a household member",
        ),
    ),
    PanelPage(
        "printing#printing-config-card",
        "Limity drukowania",
        "Print quotas",
        ("limit drukowania", "limity druku", "print quota", "printing limits"),
    ),
    PanelPage(
        "ports#ports-switch",
        "Potwierdzenie zmiany WAN",
        "WAN change confirmation",
        ("zmianę WAN", "zmianę portu WAN", "WAN change", "WAN port change"),
    ),
    PanelPage(
        "ports#ports-panel-title",
        "Porty routera",
        "Router ports",
        (
            "ustawienia WAN",
            "tryb WAN",
            "konfigurację WAN",
            "PPPoE",
            "WAN settings",
            "WAN mode",
            "WAN VLAN",
        ),
    ),
    PanelPage(
        "ports#ports-checks-title",
        "Dobre praktyki dla portów",
        "Port best practices",
        (
            "diagnostykę portów",
            "ostrzeżenia portów",
            "port diagnostics",
            "port warnings",
        ),
    ),
    PanelPage(
        "ports#switches-title",
        "Switche zarządzalne",
        "Managed switches",
        (
            "przełączniki",
            "przełączniki zarządzalne",
            "przełącznik po SNMPv3",
            "przełącznik",
            "synchronizację przełączników",
            "porty przełącznika",
            "managed switch",
            "switches",
            "switch ports",
            "switch sync",
            "SNMPv3 switch",
        ),
    ),
    PanelPage(
        "remote-network#rn-relay-section",
        "Przekaźnik GADNET Browser",
        "GADNET Browser relay",
        ("przekaźnik przeglądarki", "browser relay"),
    ),
    PanelPage(
        "remote-network#rn-ddns-section",
        "Dynamiczny DNS",
        "Dynamic DNS",
        ("ddns", "ustawienia DDNS", "ddns settings"),
    ),
    PanelPage(
        "remote-network#rn-server-section",
        "Serwer WireGuard",
        "WireGuard server",
        ("wireguard", "ustawienia WireGuard", "wireguard settings"),
    ),
    PanelPage(
        "remote-network#rn-peers-section",
        "Klienci VPN i dozwolone usługi",
        "VPN clients and permitted services",
        (
            "klientów VPN",
            "klienta VPN",
            "dostęp do usług przez VPN",
            "vpn clients",
            "vpn client",
            "VPN access to LAN services",
        ),
    ),
    PanelPage(
        "dns-filter#statistics",
        "Statystyki DNS",
        "DNS statistics",
        ("statystyki zapytań DNS", "dns query statistics"),
    ),
    PanelPage(
        "dns-filter#upstream",
        "Serwery nadrzędne DNS",
        "Upstream DNS",
        (
            "szyfrowany dns",
            "nadrzędny DNS",
            "dns upstreams",
            "encrypted DNS",
            "wyjątki DNSSEC",
            "DNSSEC exceptions",
            "serwer DoH",
            "serwer DoQ",
            "DoH listener",
            "DoQ listener",
        ),
    ),
    PanelPage(
        "dns-filter#categories",
        "Polityki DNS",
        "DNS policies",
        ("politykę DNS", "dns policy"),
    ),
    PanelPage(
        "dns-filter#custom",
        "Własne listy DNS",
        "Custom DNS lists",
        ("własną listę DNS", "custom DNS list"),
    ),
    PanelPage(
        "dns-filter#conditional",
        "Reguły warunkowe DNS",
        "Conditional DNS rules",
    ),
    PanelPage(
        "dns-filter#tls-fp",
        "Odciski TLS",
        "TLS fingerprints",
        ("odcisk TLS", "tls fingerprint", "ja3", "ja4"),
    ),
    PanelPage(
        "dns-filter#subtab-domains",
        "Pojedyncze domeny w filtrze DNS",
        "Individual domains in DNS filtering",
        (
            "pojedynczą domenę w filtrze dns",
            "individual dns domain",
            "individual domains",
        ),
    ),
    PanelPage(
        "dns-filter#subtab-named-lists",
        "Nazwane listy DNS",
        "Named DNS lists",
        ("nazwaną listę dns", "named dns list"),
    ),
    PanelPage(
        "dns-filter#subtab-assignments",
        "Przypisania list DNS",
        "DNS list assignments",
        ("przypisanie listy dns", "dns list assignment"),
    ),
    PanelPage(
        "dns-filter#tls-fp-overview",
        "Przegląd odcisków TLS",
        "TLS fingerprint overview",
    ),
    PanelPage(
        "dns-filter#tls-fp-entries",
        "Wpisy odcisków TLS",
        "TLS fingerprint entries",
        ("wpis odcisku tls", "tls fingerprint entry"),
    ),
    PanelPage(
        "dns-filter#tls-fp-feeds",
        "Źródła odcisków TLS",
        "TLS fingerprint feeds",
        ("źródło odcisków tls", "tls fingerprint feed"),
    ),
    PanelPage(
        "dns-filter#tls-fp-zones",
        "Polityki odcisków TLS według stref",
        "TLS fingerprint policies by zone",
        ("politykę odcisków tls strefy", "zone tls fingerprint policy"),
    ),
    PanelPage(
        "dns-filter#tls-fp-monitoring",
        "Monitorowanie odcisków TLS",
        "TLS fingerprint monitoring",
        ("monitoring odcisków tls",),
    ),
    PanelPage(
        "dns-filter#conditional-rules",
        "Lista reguł warunkowych DNS",
        "Conditional DNS rule list",
        ("regułę warunkową dns", "conditional dns rule"),
    ),
    PanelPage(
        "dns-filter#conditional-active",
        "Aktywne zabezpieczenia warunkowe DNS",
        "Active conditional DNS protections",
        ("aktywne blokady warunkowe dns", "active conditional dns blocks"),
    ),
    PanelPage(
        "dns-filter#conditional-presets",
        "Szablony reguł warunkowych DNS",
        "Conditional DNS presets",
        ("szablon reguły warunkowej dns", "conditional dns preset"),
    ),
    PanelPage(
        "dns-filter#conditional-log",
        "Dziennik reguł warunkowych DNS",
        "Conditional DNS activity log",
        ("historię reguł warunkowych dns", "conditional dns history"),
    ),
    PanelPage(
        "dns-filter#sources",
        "Zewnętrzne źródła filtrowania DNS",
        "External DNS filtering sources",
        ("zewnętrzne listy dns", "external dns lists", "dns filter feeds"),
    ),
    PanelPage(
        "dns-filter#zones",
        "Filtrowanie DNS według stref",
        "DNS filtering by zone",
        ("filtrowanie dns dla strefy", "zone dns filtering", "safesearch"),
    ),
    PanelPage(
        "dns-filter#zones",
        "Reklamy i pliki cookie w GADNET Browser",
        "Ads and cookies in the GADNET Browser",
        ("ustawienia filtrów gadnet browser", "gadnet browser filter settings"),
    ),
    PanelPage(
        "dns-filter#devices",
        "Wyjątki DNS dla urządzeń",
        "Device DNS overrides",
        ("wyjątek dns dla urządzenia", "device dns override"),
    ),
    PanelPage(
        "dns-filter#connections",
        "Połączenia IP i porty w filtrze DNS",
        "IP connections and ports in DNS filtering",
        (
            "filtrowanie połączeń ip",
            "ip connections and ports",
            "blokadę p2p",
            "blokadę portów p2p",
            "p2p port blocking",
            "bittorrent port blocking",
        ),
    ),
    PanelPage(
        "internet-access#rules",
        "Reguły dostępu do internetu",
        "Internet access rules",
        ("regułę dostępu do internetu", "internet access rule"),
    ),
    PanelPage(
        "internet-access#zones",
        "Dostęp do internetu według stref",
        "Internet access by zone",
        ("dostęp do internetu dla stref", "zone internet access"),
    ),
    PanelPage(
        "internet-access#wireguard",
        "Wychodzący VPN",
        "Outgoing VPN",
        ("klient wireguard routera", "router wireguard client"),
    ),
    PanelPage(
        "internet-access#profiles",
        "Profile internetu",
        "Internet profiles",
        ("profil internetu", "internet profile"),
    ),
    PanelPage(
        "push-protection#message",
        "Wysyłanie wiadomości do domowników",
        "Send a household message",
        ("wiadomość do domownika", "message to a household member"),
    ),
    PanelPage(
        "push-protection#rules",
        "Reguły alertów",
        "Alert rules",
        ("regułę alertu", "alert rule"),
    ),
    PanelPage(
        "push-protection#settings",
        "Ustawienia powiadomień",
        "Notification settings",
        ("kanały powiadomień", "notification channels"),
    ),
    PanelPage(
        "push-protection#receivers",
        "Odbiorniki powiadomień",
        "Notification receivers",
        ("odbiornik powiadomień", "notification receiver"),
    ),
    PanelPage(
        "push-protection#alerts",
        "Alerty administratora",
        "Admin alerts",
        ("alerty bezpieczeństwa", "security alerts"),
    ),
    PanelPage(
        "certificates#overview",
        "Przegląd certyfikatów PKI",
        "PKI certificate overview",
    ),
    PanelPage(
        "certificates#mtls",
        "Uwierzytelnianie certyfikatem klienta (mTLS)",
        "Client certificate authentication (mTLS)",
        ("ustawienia mtls", "mtls settings"),
    ),
    PanelPage(
        "certificates#domains",
        "Domeny certyfikatów TLS",
        "TLS certificate domains",
        ("domenę certyfikatu tls", "tls certificate domain"),
    ),
    PanelPage(
        "certificates#local-tab-issue",
        "Wystawianie certyfikatu dla domeny lokalnej",
        "Issue a certificate for a local domain",
        ("certyfikat dla domeny lokalnej", "certificate for a local domain"),
    ),
    PanelPage(
        "certificates#local-tab-import",
        "Import i podpisanie certyfikatu lokalnego",
        "Import and sign a local certificate",
        ("certyfikat lokalny", "local certificate"),
    ),
    PanelPage(
        "certificates#custom-tab-issue",
        "Wystawianie certyfikatu dla domeny niestandardowej",
        "Issue a certificate for a custom domain",
        ("certyfikat dla domeny niestandardowej", "certificate for a custom domain"),
    ),
    PanelPage(
        "certificates#custom-tab-csr",
        "Podpisywanie zewnętrznego CSR",
        "Sign an external CSR",
        ("zewnętrzny csr", "external csr"),
    ),
    PanelPage(
        "certificates#issued",
        "Wydane certyfikaty",
        "Issued certificates",
        ("certyfikaty klientów", "client certificates", "issued client certificates"),
    ),
    PanelPage(
        "certificates#backups",
        "Kopie i pobieranie CA",
        "CA backups and download",
        (
            "certyfikat CA",
            "certyfikat główny CA",
            "root CA certificate",
            "ca certificate",
        ),
    ),
    PanelPage(
        "privacy#privacy-subject-title",
        "Identyfikacja osoby lub urządzenia",
        "Identify the subject",
        (
            "eksport danych",
            "usuwanie danych",
            "dane osobowe",
            "data export",
            "data erasure",
        ),
    ),
    PanelPage(
        "recovery#recovery-seed-title",
        "Fraza odzyskiwania",
        "Recovery seed",
        ("frazę odzyskiwania", "frazę odzyskiwania konta", "recovery phrase"),
    ),
    PanelPage("recovery#escrow-title", "Depozyt kluczy", "Key escrow"),
    PanelPage(
        "anomaly#anomaly-alerts-label",
        "Aktywne zdarzenia",
        "Active alerts",
        ("alerty anomalii", "alert anomalii", "anomaly alerts", "anomaly alert"),
    ),
    PanelPage(
        "anomaly#anomaly-ips-blocked-label",
        "Zablokowane urządzenia",
        "Auto-blocked devices",
        (
            "urządzenia zablokowane przez IPS",
            "blokady IPS",
            "blokadę IPS",
            "IPS blocks",
            "IPS block",
            "devices blocked by IPS",
        ),
    ),
    PanelPage(
        "anomaly#anomaly-model-health",
        "Stan modelu i diagnostyka",
        "Model health and alert statistics",
        ("uczenie modelu", "diagnostyka modelu anomalii", "anomaly model health"),
    ),
    PanelPage(
        "anomaly#anomaly-settings-form",
        "Ustawienia detektora anomalii",
        "Anomaly detector settings",
    ),
    PanelPage(
        "anomaly#anomaly-ips-settings",
        "Automatyczne blokowanie",
        "Automatic blocking",
        ("ustawienia IPS", "tryb IPS", "IPS settings", "IPS mode"),
    ),
    PanelPage(
        "settings#settings-maintenance",
        "Utrzymanie i stan",
        "Maintenance and health",
        ("kopie zapasowe", "kopię zapasową", "backup", "backups"),
    ),
    PanelPage(
        "settings#settings-system-updates",
        "Aktualizacje systemu",
        "System updates",
        (
            "aktualizacje routera",
            "aktualizację routera",
            "router updates",
            "router update",
            "harmonogram aktualizacji",
            "termin aktualizacji",
            "update schedule",
        ),
    ),
    PanelPage(
        "settings#updates-cve-details",
        "Znane podatności",
        "Known vulnerabilities",
        (
            "raport CVE",
            "listę podatności",
            "podatności routera",
            "CVE report",
            "router vulnerabilities",
        ),
    ),
    PanelPage(
        "settings#updates-sbom-details",
        "Inwentarz zainstalowanego oprogramowania (SBOM)",
        "Installed software inventory (SBOM)",
        (
            "SBOM",
            "zainstalowane pakiety",
            "spis pakietów routera",
            "installed packages",
            "router software inventory",
        ),
    ),
)

_EMERGENCY_RECOVERY = PanelPage(
    "/auth/emergency-recovery",
    "Awaryjne odzyskiwanie dostępu",
    "Emergency account recovery",
    ("formularz odzyskiwania dostępu", "emergency recovery", "recovery form"),
)
_MEMBER_SIGN_IN = PanelPage(
    "onboarding-page?view=signin",
    "Logowanie domowników",
    "Household member sign-in",
    ("logowanie domownika", "member sign-in", "member login", "household login"),
)
_ASSISTANT_HISTORY = PanelPage(
    "?view=aura",
    "Historia rozmów asystenta",
    "Assistant conversation history",
    (
        "historia asystenta",
        "historię rozmów asystenta",
        "assistant history",
        "chat history",
    ),
)

PANEL_DESTINATIONS = (
    *PANEL_PAGES,
    *PANEL_DASHBOARD_VIEWS,
    *PANEL_SECTIONS,
    _EMERGENCY_RECOVERY,
    _MEMBER_SIGN_IN,
    _ASSISTANT_HISTORY,
)

_PAGES_BY_TOPIC = {
    normalized(topic): page
    for page in PANEL_DESTINATIONS
    for topic in (page.pl, page.en, *page.aliases)
}
_PANEL_STATUS_OPERATIONS = {
    "Router ports": (
        "get_wan_address",
        "get_wan_interface_mtu",
        "get_wan_dhcp_lease",
        "get_wan_uplink_addresses",
        "get_wan_connection_status",
        "get_ports_status",
        "get_wired_port_status",
        "get_port_vlan",
    ),
    "Port best practices": ("get_wired_port_diagnostics",),
    "Managed switches": ("get_managed_switch_status", "get_managed_switch_port"),
    "Network map": ("get_network_map_overview", "get_topology_status"),
    "Security zones": (
        "get_zone_labels",
        "get_zone_statistics",
        "get_zone_online_devices",
        "get_zone_configuration",
        "get_zone_ipv6_warnings",
        "get_zone_access",
        "get_zone_matrix",
        "get_dhcp_pool_status",
        "get_dhcp_lease_duration",
        "get_dhcp_gateway_options",
    ),
    "Connection rules": ("get_saved_connection_rules",),
    "Wi-Fi settings": (
        "get_wifi_status",
        "get_wifi_security",
        "get_wifi_pmf",
        "get_wifi_radio",
        "get_wifi_ssid_visibility",
        "get_wifi_client_limits",
    ),
    "DNS filtering": ("get_dns_policy_path", "get_dns_filter_apply"),
    "DNS statistics": ("get_dns_query_counts",),
    "Upstream DNS": (
        "get_dot_upstream_health",
        "get_dns_upstream_resolvers",
        "get_dns_resolver_presets",
        "get_dnssec_exceptions",
        "get_dnssec_runtime",
        "get_dnssec_rejection",
        "get_dnssec_path",
        "get_doh_status",
        "get_doq_status",
    ),
    "DNS policies": (
        "get_dns_category_statistics",
        "get_dns_categories",
        "get_dns_category_detail",
        "get_dns_policy_statistics",
        "get_dns_policy_detail",
        "get_dns_policy_assignments",
        "get_dns_policy_scope_assignments",
    ),
    "External DNS filtering sources": (
        "get_dns_subscribed_sources",
        "get_dns_subscribed_source_detail",
    ),
    "Individual domains in DNS filtering": ("get_dns_custom_domains",),
    "Named DNS lists": ("get_dns_named_lists", "get_dns_named_list_detail"),
    "DNS list assignments": (
        "get_dns_list_assignments",
        "get_scoped_dns_list_assignments",
    ),
    "Device DNS overrides": ("get_dns_device_overrides",),
    "DNS filtering by zone": ("get_client_safe_search",),
    "Conditional DNS rule list": ("get_dns_conditional_status",),
    "Conditional DNS presets": ("get_dns_conditional_presets",),
    "Active conditional DNS protections": ("get_dns_conditional_activations",),
    "Voice assistant settings": ("get_voice_feedback_status",),
    "Geographic blocking": ("get_geoblock_status",),
    "P2P port blocking": ("get_p2p_block_status",),
    "SSH access": ("get_ssh_access_status", "get_ssh_sessions"),
    "Malicious address blocking": ("get_threat_ip_status", "get_threat_ip_sources"),
    "Active alerts": (
        "get_anomaly_alerts",
        "get_security_anomaly_alerts",
        "get_latest_anomaly_alert",
    ),
    "Model health and alert statistics": (
        "get_anomaly_model_status",
        "get_anomaly_trend",
    ),
    "Automatic blocking": ("get_ips_config",),
    "Auto-blocked devices": ("get_ips_blocked_inventory",),
    "TLS fingerprint overview": (
        "get_tls_fingerprint_status",
        "get_tls_fingerprint_statistics",
    ),
    "TLS fingerprint entries": (
        "get_tls_fingerprint_entry",
        "get_tls_fingerprint_entries",
    ),
    "TLS fingerprint feeds": ("get_tls_fingerprint_feeds",),
    "TLS fingerprint policies by zone": ("get_zone_tls_fingerprint_policy",),
    "Client certificate authentication (mTLS)": ("get_admin_mtls_status",),
    "Issued certificates": (
        "get_issued_certificate_detail",
        "get_issued_certificate_inventory",
    ),
    "CA backups and download": ("get_ca_backup_inventory",),
    "Dynamic DNS": ("get_ddns_status",),
    "WireGuard server": ("get_wireguard_status", "get_wireguard_maintenance_status"),
    "VPN clients and permitted services": (
        "get_vpn_client_access",
        "get_vpn_handshake_status",
    ),
    "Outgoing VPN": ("get_vpn_kill_switch",),
    "GADNET Browser relay": ("get_browser_relay_status",),
    "Smart home": (
        "get_smart_home_status",
        "get_smart_home_zone_assignments",
        "get_smart_home_devices",
    ),
    "Cameras": ("get_cameras_status",),
    "Live camera preview": ("get_camera_grid_status",),
    "Printing": ("get_printing_status", "get_printing_devices"),
    "Print quotas": ("get_printing_config",),
    "Internet access rules": ("get_internet_access_status",),
    "Internet access by zone": ("get_zone_internet_access",),
    "AI access policy": ("get_ai_access_status",),
    "Maintenance and health": (
        "get_backup_status",
        "get_local_backup_storage",
        "get_backup_warning_status",
        "get_backup_destinations",
        "get_offsite_backup_status",
    ),
    "System updates": (
        "get_update_status",
        "get_update_outcome",
        "get_update_download_space",
        "get_update_schedule",
        "get_update_bundle_status",
    ),
}
_PAGES_BY_STATUS = {
    operation: _PAGES_BY_TOPIC[normalized(topic)]
    for topic, operations in _PANEL_STATUS_OPERATIONS.items()
    for operation in operations
}
_WIREGUARD_PAGES = {
    "inbound": _PAGES_BY_STATUS["get_wireguard_status"],
    "outbound": _PAGES_BY_TOPIC["outgoing vpn"],
}
PANEL_LOCATION_FOLLOWUPS = frozenset(
    {
        "gdzie to ustawic",
        "gdzie to zmienic",
        "gdzie to znajde",
        "a gdzie to ustawic",
        "where do i configure that",
        "where can i change that",
        "where can i find that",
        "where is that setting",
    }
)


def destinations_for_statuses(
    reads: Iterable[tuple[str, str | None]],
) -> tuple[PanelPage, ...]:
    pages = {}
    for operation, target in reads:
        if operation == "get_wireguard_status":
            destinations = (
                (_WIREGUARD_PAGES[target],)
                if target is not None and target in _WIREGUARD_PAGES
                else tuple(_WIREGUARD_PAGES.values())
            )
        elif (operation, target) == ("get_dns_protection", "transport"):
            destinations = (_PAGES_BY_TOPIC["upstream dns"],)
        elif page := _PAGES_BY_STATUS.get(operation):
            destinations = (page,)
        else:
            return ()
        for page in destinations:
            pages.setdefault(page.path, page)
    return tuple(pages.values())


def _navigation_message(label: str, language: str) -> str:
    return (
        f"W panelu administratora otwórz „{label}”."
        if language == "pl"
        else f"Open “{label}” in the admin panel."
    )


def navigation_reply(
    page: PanelPage,
    language: str,
    *,
    message: str | None = None,
    path: str | None = None,
) -> dict:
    label = page.pl if language == "pl" else page.en
    if path is None:
        path = f"/admin/{page.path}" if page.path else "/admin"
    return {
        "success": True,
        "message": (
            message if message is not None else _navigation_message(label, language)
        ),
        "details": {"navigation": {"label": label, "path": path}},
    }


_REFUSED_FACTORY_RESET = re.compile(r"\b(?:fabryczn\w*|factory|reset\w*|zresetuj)\b")
_REFUSED_WIFI = re.compile(r"\b(?:wifi|wi fi|sieci)\b")
_REFUSED_PASSWORD = re.compile(r"\b(?:hasl\w*|password\w*)\b")
_REFUSED_ADMIN = re.compile(r"\b(?:admin\w*|panelu|routera|rutera|router)\b")
_REFUSED_SHUTDOWN = re.compile(
    r"\b(?:wylacz\w*|shutdown|shut down|poweroff|turn off)\b"
)
_REFUSED_RESTART = re.compile(r"\b(?:z?restart\w*|reboot|uruchom\w* ponownie)\b")
_ROUTER_ITSELF = re.compile(r"\b(?:router\w*|ruter\w*|system\w*)\b")


def refusal_reply(prompt: str, language: str) -> dict | None:
    text = normalized(prompt)
    if _REFUSED_FACTORY_RESET.search(text):
        return None
    if _REFUSED_PASSWORD.search(text):
        if _REFUSED_WIFI.search(text):
            topic, control = "wi fi settings", "wifi-page-edit-current"
            pl = "Nie podaję ani nie zmieniam haseł w rozmowie. Nazwę i hasło Wi-Fi zmienisz na stronie Wi-Fi. Po zmianie urządzenia trzeba połączyć ponownie."
            en = "I never show or change passwords in a conversation. Change the Wi-Fi name and password on the Wi-Fi page. Devices have to reconnect afterwards."
        elif _REFUSED_ADMIN.search(text):
            topic, control = "security keys", None
            pl = "Administrator loguje się kluczem dostępu, nie hasłem. Kluczami zarządzasz na stronie Klucze bezpieczeństwa."
            en = "The administrator signs in with a passkey, not a password. Manage the keys on the Security keys page."
        else:
            return None
    elif not _ROUTER_ITSELF.search(text):
        return None
    elif _REFUSED_RESTART.search(text):
        topic, control = "router power controls", "system-power-reboot"
        pl = "Nie uruchamiam routera ponownie z rozmowy. Zrobisz to w Ustawieniach, w sekcji Zasilanie routera. Internet zniknie na kilka minut."
        en = "I do not restart the router from a conversation. Do it in Settings, under Router power controls. The internet stops for a few minutes."
    elif _REFUSED_SHUTDOWN.search(text):
        topic, control = "router power controls", "system-power-shutdown"
        pl = "Nie wyłączam routera z rozmowy. Zrobisz to w Ustawieniach, w sekcji Zasilanie routera. Potem włączysz go tylko ręcznie, przy urządzeniu."
        en = "I do not turn the router off from a conversation. Do it in Settings, under Router power controls. You can only turn it on again by hand, at the device."
    else:
        return None
    page = _PAGES_BY_TOPIC[topic]
    path = f"/admin/{page.path.split('#', 1)[0]}"
    reply = navigation_reply(
        page,
        language,
        message=pl if language == "pl" else en,
        path=f"{path}#{control}" if control else path,
    )
    return {**reply, "success": False, "needs_clarification": True}


_NAVIGATION = re.compile(
    r"(?:gdzie(?: w panelu)?(?: jest| sa| znajde| szukac| sprawdze| sprawdzic| ustawie|"
    r" ustawic| zmienie| zmienic| wlacze| wlaczyc| skonfiguruje| skonfigurowac"
    r"| zwolnie| zwolnic| zamkne| zamknac| przejrze| przejrzec| zrobie| zrobic| zainstaluje| zainstalowac"
    r"| dodam| dodac| utworze| utworzyc| pobiore| pobrac| usune| usunac| wyeksportuje| wyeksportowac| zsynchronizuje| zsynchronizowac| potwierdze| potwierdzic"
    r"| zatwierdze| zatwierdzic| odrzuce| odrzucic| wysle| wyslac"
    r"| wystawie| wystawic| zaimportuje| zaimportowac| podpisze| podpisac)?"
    r"|where (?:(?:is|are)|(?:(?:can|do) i|to) (?:find|check|configure|change|enable|release|resolve|review|make|install"
    r"|add|create|download|export|request|manage|sync|confirm|approve|deny|send|issue|import|sign))"
    r"|przejdz do|otworz(?: (?:strone|sekcje))?|(?:go to|open)(?: (?:page|section))?) "
    r"(?:(?:the|an|a) )?(?P<topic>.+?)(?: in the admin panel| w panelu)?"
)
_AI_NAMED_DEVICE_USAGE = re.compile(
    r"(?:(?:(?:pokaz|sprawdz|podaj) )?(?:uzycie|statystyki|aktywnosc) (?:uslug )?ai"
    r" (?:dla urzadzenia|na urzadzeniu)"
    r"|(?:(?:show(?: me)?|check) )?(?:ai(?: service)? usage|ai activity) (?:for|on)(?: the)? device)"
    r" [a-z0-9][a-z0-9 ]{0,79}"
)
_RECOVER_ADMIN_ACCESS = re.compile(
    r"(?:jak (?:moge )?|gdzie (?:moge )?)odzyskac dostep do (?:routera|rutera|panelu|konta administratora)"
    r"|(?:jak odzyskac konto administratora|nie moge zalogowac sie jako administrator)"
    r"|(?:how (?:can|do) i|where (?:can|do) i) (?:recover|regain) (?:my )?"
    r"(?:admin(?:istrator)? access|access to (?:the |my )?(?:router|admin panel)|(?:admin|administrator) account)"
    r"|i (?:lost admin access|(?:cant|can t|cannot) (?:sign|log) in as (?:an |the )?admin(?:istrator)?)"
)
_FIND_MEMBER_SIGN_IN = re.compile(
    r"(?:gdzie|jak) (?:zaloguje sie domownik|domownik (?:moze sie zalogowac|sie zaloguje)|"
    r"zalogowac sie jako domownik)"
    r"|(?:where|how) (?:does|can) (?:a |the )?(?:household )?member (?:sign|log) in"
    r"|(?:where|how) (?:do|can) i (?:sign|log) in as (?:a |the )?(?:household )?member"
)
_CLEAR_ASSISTANT_HISTORY = re.compile(
    r"(?:(?:jak|gdzie) (?:moge )?)?wyczysc(?:ic|e)? (?:moja )?historie"
    r"(?: (?:rozmow(?: z asystentem| asystenta)?|asystenta|czatu))?"
    r"|(?:(?:how|where) (?:can|do) i |how to )?clear (?:my |the )?"
    r"(?:assistant(?: conversation)?|chat|conversation) history"
)
_CHECK_UPDATES_NOW = re.compile(
    r"sprawdz (?:teraz (?:dostepne )?aktualizacje|(?:dostepne )?aktualizacje teraz)(?: gadnet)?"
    r"|(?:wyszukaj|odswiez) (?:dostepne )?aktualizacje(?: gadnet)?"
    r"|check (?:for )?(?:gadnet )?updates now|refresh (?:the )?(?:gadnet )?update check"
    r"|(?:jak|gdzie) sprawdzic (?:dostepne )?aktualizacje(?: gadnet)?"
    r"|(?:how|where) (?:can|do) i check for (?:gadnet )?updates"
)
_RESTORE_PREVIOUS_RELEASE = re.compile(
    r"(?:(?:jak|gdzie) (?:moge )?)?cofn(?:ij|ac) (?:ostatnia )?aktualizacje(?: gadnet)?"
    r"|przywroc poprzednia wersje(?: gadnet)?"
    r"|(?:how (?:can|do) i |can you )?roll back (?:the )?(?:last |latest )?(?:gadnet )?update"
    r"|restore (?:the )?previous gadnet release"
)
_MTLS_CHANGE = re.compile(
    r"(?:(?:jak |gdzie (?:moge )?)?(?:wlacz(?:yc|e)?|wylacz(?:yc|e)?)"
    r"|(?:(?:how|where) (?:can|do) i |how to )?(?:enable|disable|turn (?:on|off)))"
    r" m ?tls(?: (?:panelu administratora|in the admin panel))?"
)
_CAMERA_PREVIEW_NAVIGATION = re.compile(
    r"(?:otworz|wlacz|pokaz) podglad kamer(?: na zywo)?"
    r"|(?:open|show|start) (?:the )?(?:live )?camera preview"
)
_VOICE_FEEDBACK_CHANGE = re.compile(
    r"(?:(?:jak |gdzie (?:moge )?)?(?:wlacz(?:yc|e)?|wylacz(?:yc|e)?)"
    r"|(?:(?:how|where) (?:can|do) i |how to )?"
    r"(?:enable|disable|turn (?:on|off))) (?:the )?(?P<topic>.+)"
)
_VOICE_FEEDBACK_KEYS = frozenset(normalized(topic) for topic in _VOICE_FEEDBACK_TOPICS)


def _voice_feedback_topic(text: str) -> bool:
    if text in _VOICE_FEEDBACK_KEYS:
        return True
    change = _VOICE_FEEDBACK_CHANGE.fullmatch(text)
    if change:
        return change["topic"] in _VOICE_FEEDBACK_KEYS
    navigation = _NAVIGATION.fullmatch(text)
    return bool(navigation and navigation["topic"] in _VOICE_FEEDBACK_KEYS)


def destination_for_prompt(prompt: str) -> PanelPage | None:
    text = normalized(prompt)
    return _panel_destination(text, action_for_prompt(text))


def _panel_destination(text: str, action: PanelAction | None) -> PanelPage | None:
    if action:
        return _PAGES_BY_TOPIC[normalized(action.destination)]
    if _AI_NAMED_DEVICE_USAGE.fullmatch(text):
        return _AI_DEVICE_ACTIVITY
    if _RECOVER_ADMIN_ACCESS.fullmatch(text):
        return _EMERGENCY_RECOVERY
    if _FIND_MEMBER_SIGN_IN.fullmatch(text):
        return _MEMBER_SIGN_IN
    if _CLEAR_ASSISTANT_HISTORY.fullmatch(text):
        return _ASSISTANT_HISTORY
    if _CHECK_UPDATES_NOW.fullmatch(text) or _RESTORE_PREVIOUS_RELEASE.fullmatch(text):
        return _PAGES_BY_TOPIC["system updates"]
    if _MTLS_CHANGE.fullmatch(text):
        return _PAGES_BY_TOPIC["mtls settings"]
    if _CAMERA_PREVIEW_NAVIGATION.fullmatch(text):
        return _PAGES_BY_TOPIC["live camera preview"]
    match = _NAVIGATION.fullmatch(text)
    if match and (page := _PAGES_BY_TOPIC.get(match["topic"])):
        return page
    return _PAGES_BY_TOPIC["piper"] if _voice_feedback_topic(text) else None


def navigation_examples() -> list[HelpExample]:
    examples: list[HelpExample] = []
    for destination in PANEL_DESTINATIONS:
        pl, en = (
            ("sekcję", "section")
            if "#" in destination.path or destination.path.startswith("?tab=")
            else ("stronę", "page")
        )
        examples.append(
            {
                "pl": f"Otwórz {pl} „{destination.pl}”",
                "en": f"Open {en} “{destination.en}”",
                "keywords": destination.aliases,
            }
        )
    return examples


def answer(prompt: str, language: str) -> dict | None:
    text = normalized(prompt)
    action = action_for_prompt(text)
    page = _panel_destination(text, action)
    if page is None:
        return None
    label = page.pl if language == "pl" else page.en
    message = _navigation_message(label, language)
    path = f"/admin/{page.path}" if page.path else "/admin"
    if action:
        message = action.pl if language == "pl" else action.en
        if action.control:
            path = f"{path.split('#', 1)[0]}#{action.control}"
    elif page is _EMERGENCY_RECOVERY:
        path = page.path
        message = (
            "Użyj formularza awaryjnego odzyskiwania przy logowaniu. Wpisz zapisaną frazę tylko w formularzu. "
            "Po udanym odzyskaniu dotychczasowe logowania zostaną unieważnione i trzeba zarejestrować nowe urządzenie."
            if language == "pl"
            else "Use the emergency recovery form on the sign-in page. Enter your saved recovery phrase only in that form. "
            "Successful recovery revokes existing sign-ins and requires enrolling a new device."
        )
    elif page is _AI_DEVICE_ACTIVITY:
        message += (
            " Raport zlicza zdarzenia według adresu IP. Adres mógł należeć do różnych urządzeń w wybranym okresie."
            if language == "pl"
            else " The report counts requests by IP address. An address may have been used by different devices during the selected period."
        )
    elif page is _MEMBER_SIGN_IN:
        message = (
            "Domownik loguje się własnym kluczem dostępu. Po zalogowaniu może sprawdzić swoje urządzenia i wysłać prośbę do opiekuna."
            if language == "pl"
            else "Household members sign in with their own passkey. They can then view their devices and send a request to their guardian."
        )
    elif page is _ASSISTANT_HISTORY:
        message = (
            "W poprzednim widoku pulpitu otwórz w oknie asystenta menu „Historia” i wybierz „Wyczyść”. "
            "Jeśli panel poprosi o potwierdzenie, użyj klucza dostępu. Zostanie usunięta historia Twojego konta."
            if language == "pl"
            else "In the previous dashboard view, open the assistant’s History menu and select “Clear”. "
            "If the panel asks for confirmation, use your passkey. This clears your account’s assistant history."
        )
    elif page is _PAGES_BY_TOPIC["piper"] and _voice_feedback_topic(text):
        message = (
            "Wybierz Ustawienia → Ogólne → Asystent głosowy. Przełącznik „Odczytywanie odpowiedzi” steruje lokalną syntezą mowy Piper. Zapisz ustawienia po jego zmianie."
            if language == "pl"
            else "Go to Settings → General → Voice Assistant. The “Spoken voice feedback” toggle controls local Piper speech synthesis. Save the settings after changing it."
        )
    elif (
        page.path == "settings#settings-system-updates"
        and _CHECK_UPDATES_NOW.fullmatch(normalized(prompt))
    ):
        path = "/admin/settings#updates-check-btn"
        message = (
            "W sekcji Ustawienia → Aktualizacje systemu wybierz „Sprawdź teraz”."
            if language == "pl"
            else "In Settings → System Updates, select “Check now”."
        )
    elif (
        page.path == "settings#settings-system-updates"
        and _RESTORE_PREVIOUS_RELEASE.fullmatch(normalized(prompt))
    ):
        path = "/admin/settings#updates-rollback-btn"
        message = (
            "W sekcji Ustawienia → Aktualizacje systemu wybierz „Przywróć poprzednie wydanie”, jeśli przycisk jest dostępny."
            if language == "pl"
            else "In Settings → System Updates, select “Restore previous release” if it is available."
        )
    elif page.path == "cameras#cameras-grid-section":
        message = (
            "W trybie podglądu wybierz kamerę w sekcji „Podgląd kamer na żywo”."
            if language == "pl"
            else "In preview mode, choose a camera in the Live camera preview section."
        )
    return navigation_reply(page, language, message=message, path=path)
