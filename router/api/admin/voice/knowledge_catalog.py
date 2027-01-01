from dataclasses import dataclass


@dataclass(frozen=True)
class Article:
    aliases: tuple[str, ...]
    pl: str
    en: str
    source: str
    url: str
    extra_sources: tuple[tuple[str, str], ...] = ()
    live_aliases: tuple[str, ...] = ()
    polish_topic: str | None = None
    english_topic: str | None = None
    coverage_key: str | None = None


CREDENTIAL_DISCLOSURE_QUESTIONS = (
    "podałem hasło na fałszywej stronie",
    "podałam hasło na fałszywej stronie",
    "wpisałem hasło na fałszywej stronie",
    "wpisałam hasło na fałszywej stronie",
    "co zrobić jeśli podałem hasło na fałszywej stronie",
    "co zrobić jeśli podałam hasło na fałszywej stronie",
    "co zrobić jeśli wpisałem hasło na fałszywej stronie",
    "i entered my password on a phishing site",
    "i entered my password on a fake website",
    "what should i do if i entered my password on a phishing site",
)

_GADNET_API = ("GADNET API", "/docs")
_NIST_DNS_GUIDE = (
    "NIST SP 800-81 Rev. 3",
    "https://csrc.nist.gov/pubs/sp/800/81/r3/final",
)


NETWORK_AND_SECURITY_ARTICLES = (
    Article(
        (
            "reset katalogów konfiguracji",
            "przywróć domyślne katalogi konfiguracji",
            "jak zresetować katalogi konfiguracji",
            "configuration catalog reset",
            "reset configuration catalogs",
            "how do i reset configuration catalogs",
        ),
        "Reset katalogów w API GADNET nadpisuje wspólne listy, m.in. typy i tagi urządzeń oraz opcje Wi-Fi. "
        "Przywraca też wybrane wartości domyślne, takie jak strefa czasowa i czas sesji. "
        "To operacja na magazynie konfiguracji. Sprawdź zakres w dokumentacji API przed użyciem.",
        "The GADNET API catalog reset overwrites shared lists such as device types, tags and Wi-Fi options. "
        "It also restores selected defaults, including the time zone and session timeout. "
        "The operation applies to the configuration store. Check its scope in the API documentation.",
        *_GADNET_API,
        english_topic="configuration catalog reset",
        coverage_key="configuration-catalog-reset",
    ),
    Article(
        (
            "katalog typów urządzeń",
            "dodaj typ urządzenia do katalogu",
            "usuń typ urządzenia z katalogu",
            "jak dodać nowy typ urządzenia",
            "device type catalog",
            "add a device type to the catalog",
            "remove a device type from the catalog",
            "how do i add a new device type",
        ),
        "Katalog typów zawiera opcje dostępne przy edycji urządzenia. "
        "W API GADNET dodanie typu przyjmuje identyfikator, etykietę i opcjonalną ikonę, a usunięcie wskazuje identyfikator. "
        "Aby zmienić typ konkretnego sprzętu, edytuj go w panelu Urządzenia.",
        "The type catalog supplies the choices in the device editor. "
        "The GADNET API adds a type by ID and label with an optional icon, and removes it by ID. "
        "To change the type of one device, edit that device in the Devices panel.",
        *_GADNET_API,
        english_topic="device type catalog",
        coverage_key="device-type-catalog",
    ),
    Article(
        (
            "katalog tagów urządzeń",
            "dodaj tag do katalogu",
            "usuń tag z katalogu",
            "jak dodać tag do katalogu",
            "device tag catalog",
            "add a tag to the catalog",
            "remove a tag from the catalog",
            "how do i add a tag to the catalog",
        ),
        "Katalog zawiera wspólne tagi do wyboru. W API GADNET dodanie tagu wymaga identyfikatora i etykiety, "
        "z opcjonalnym kolorem. Usunięcie wskazuje identyfikator. Tagi konkretnego sprzętu zmienisz w panelu Urządzenia. "
        "O aktualne wpisy zapytaj „Pokaż dostępne etykiety urządzeń”.",
        "The catalog lists predefined tags. The GADNET API adds a tag by ID and label with an optional color, "
        "and removes it by ID. To change tags on one device, use the Devices panel. Ask “List device tag options” to read the current entries.",
        *_GADNET_API,
        english_topic="device tag catalog",
        coverage_key="device-tag-catalog",
    ),
    Article(
        (
            "kolory i etykiety stref",
            "zmień kolor strefy w katalogu",
            "zmień etykietę strefy w katalogu",
            "jak zmienić kolor strefy",
            "zone catalog colors and labels",
            "change a zone catalog color",
            "change a zone catalog label",
            "how do i change a zone color",
        ),
        "API GADNET zapisuje kolor lub etykietę w katalogu według identyfikatora strefy. Kolor ma format szesnastkowy RGB. "
        "Nazwę i reguły samej strefy edytujesz w panelu Strefy bezpieczeństwa. Zmiana wyglądu w katalogu dotyczy prezentacji.",
        "The GADNET API sets a catalog color or label by zone ID. Colors use hexadecimal RGB. "
        "Edit the zone's name and rules in the Security zones panel. A catalog appearance change affects presentation.",
        *_GADNET_API,
        english_topic="zone catalog colors and labels",
        coverage_key="zone-appearance-catalog",
    ),
    Article(
        (
            "katalog trybów zabezpieczeń wi-fi",
            "dodaj tryb zabezpieczeń wi-fi do katalogu",
            "usuń tryb zabezpieczeń wi-fi z katalogu",
            "jak dodać tryb zabezpieczeń wi-fi do katalogu",
            "wi-fi security mode catalog",
            "add a wi-fi security mode to the catalog",
            "remove a wi-fi security mode from the catalog",
            "how do i add a wi-fi security mode to the catalog",
        ),
        "API GADNET dodaje opcję katalogu zabezpieczeń Wi-Fi według identyfikatora i etykiety. Usunięcie wskazuje identyfikator. "
        "Ustawienia działającej sieci zmienia się w konfiguracji Wi-Fi. Zapytaj „Jakie są dostępne tryby zabezpieczeń Wi-Fi?”.",
        "The GADNET API adds a Wi-Fi security catalog entry by ID and label, and removes it by ID. "
        "Change a running network's security through Wi-Fi settings. Ask “Which Wi-Fi security modes are available?”.",
        *_GADNET_API,
        english_topic="Wi-Fi security mode catalog",
        coverage_key="wifi-security-mode-catalog",
    ),
    Article(
        (
            "zmiana zapisanego klucza konfiguracji",
            "jak zmienić klucz konfiguracji",
            "zmień klucz konfiguracji",
            "configuration key update",
            "how do i update a configuration key",
            "update a configuration key",
        ),
        "API GADNET przyjmuje dozwolony klucz oraz wartość prostą lub płaską listę takich wartości. Klucze tylko do odczytu są chronione. "
        "Ogólny zapis aktualizuje magazyn konfiguracji. Ustawienia bieżących usług zmieniaj przez ich sekcje panelu lub dedykowane operacje API.",
        "The GADNET API accepts an allowlisted key and a primitive value or flat list of primitives. Read-only keys are protected. "
        "The generic write updates the configuration store. To change a running service, use its settings section or dedicated API operation.",
        *_GADNET_API,
        english_topic="configuration key update",
        coverage_key="configuration-key-update",
    ),
    Article(
        (
            "trasa wielościeżkowa",
            "routing wielościeżkowy",
            "multipath route",
            "multipath routing",
            "ecmp",
            "ustaw trasę wielościeżkową",
            "configure a multipath route",
            "jak ustawić trasę wielościeżkową",
            "how do i configure a multipath route",
        ),
        "Trasa wielościeżkowa daje kilka bram dla jednego prefiksu. Wagi wpływają na rozkład ruchu między bramami. "
        "W GADNET administrator definiuje w API prefiks, co najmniej dwie pary brama–interfejs oraz ich wagi. "
        "Aby sprawdzić trasę do konkretnego adresu, zapytaj „Którędy router wyśle ruch do 192.0.2.3?”.",
        "A multipath route gives one prefix several possible gateways. Weights influence how traffic is distributed. "
        "The GADNET administrator API accepts a prefix, at least two gateway–interface pairs and their weights. "
        "To check the route to a specific address, ask “Show the route to 2001:db8::3”.",
        "iproute2 routing manual",
        "https://man7.org/linux/man-pages/man8/ip-route.8.html",
        english_topic="multipath routing",
        coverage_key="multipath-routing",
    ),
    Article(
        ("oom killer", "mechanizm oom", "linux oom", "out of memory killer"),
        "Gdy jądro nie może przydzielić potrzebnej pamięci, mechanizm OOM może zakończyć proces. "
        "Licznik od uruchomienia wskazuje zakończone procesy. "
        "W GADNET zapytaj „Czy routerowi zabrakło RAM?” o bieżący odczyt.",
        "When the kernel cannot allocate the memory it needs, the OOM killer can terminate "
        "a process. The count since boot tracks those terminations. "
        "In GADNET, ask “Did the router run out of memory?” for the current counter.",
        "Linux kernel virtual memory documentation",
        "https://docs.kernel.org/admin-guide/sysctl/vm.html#oom-kill-allocating-task",
        polish_topic="mechanizm OOM",
        english_topic="OOM killer",
    ),
    Article(
        ("rss procesu", "pamięć rss", "process rss", "resident set size", "rss memory"),
        "RSS podaje, ile stron pamięci procesu znajduje się obecnie w RAM. Obejmuje również "
        "strony współdzielone, np. kod bibliotek. Dodanie RSS kilku procesów może policzyć tę samą stronę kilka razy. "
        "W GADNET zapytaj „Pokaż użycie RAM procesów GADNET”.",
        "RSS reports how much of a process's mapped memory is resident in RAM. It includes shared "
        "pages, such as library code. Adding several RSS readings can count a shared page more than once. "
        "In GADNET, ask “Show memory usage for GADNET processes”.",
        "Linux kernel procfs documentation",
        "https://docs.kernel.org/filesystems/proc.html",
        polish_topic="RSS procesu",
        english_topic="process RSS",
    ),
    Article(
        (
            "pss procesu",
            "pamięć pss",
            "process pss",
            "proportional set size",
            "pss memory",
        ),
        "PSS przypisuje procesowi całą pamięć prywatną oraz proporcjonalną część pamięci współdzielonej. "
        "Gdy dwa procesy współdzielą stronę, każdy otrzymuje połowę jej rozmiaru. "
        "Wynik PSS i odczyt RSS odpowiadają na różne pytania o użycie RAM.",
        "PSS counts a process's private resident memory and its proportional share of shared pages. "
        "If two processes share a page, each receives half its size. PSS and RSS describe different aspects of RAM use.",
        "Linux kernel procfs documentation",
        "https://docs.kernel.org/filesystems/proc.html",
        polish_topic="PSS procesu",
        english_topic="process PSS",
    ),
    Article(
        ("swclock", "software clock reference", "zegar rozruchowy openrc"),
        "OpenRC używa czasu modyfikacji pliku odniesienia do ustawienia zegara przy starcie. "
        "GADNET okresowo odświeża ten plik. Zachowanie tej wartości po awarii zależy od sposobu zapisu na nośniku. "
        "Chrony osobno synchronizuje zegar systemowy ze źródłem czasu.",
        "OpenRC uses the reference file's modification time to set the clock at boot. "
        "GADNET refreshes this file periodically. Whether that value survives a power loss depends on storage. "
        "Chrony separately synchronizes the system clock with a time source.",
        "OpenRC swclock service",
        "https://github.com/OpenRC/openrc/blob/master/init.d/swclock.in",
        live_aliases=("swclock",),
    ),
    Article(
        (
            "vlan",
            "vlanem",
            "vlan-em",
            "sieć vlan",
            "wirtualna sieć lokalna",
            "virtual lan",
        ),
        "VLAN wydziela logiczną sieć warstwy drugiej na wspólnych przełącznikach. "
        "Łącze trunk może przenosić wiele sieci VLAN, a znaczniki 802.1Q identyfikują VLAN danej ramki. "
        "W GADNET przypisania portów sprawdzisz w sekcji Porty sieciowe, a dostęp między strefami w Regułach połączeń.",
        "A VLAN divides shared switches into logical Layer 2 networks. "
        "A trunk can carry multiple VLANs, and 802.1Q tags identify the VLAN of a frame. "
        "In GADNET, see Network ports for port assignments and Connection rules for access between zones.",
        "IEEE 802.1Q-2022",
        "https://standards.ieee.org/ieee/802.1Q/10323/",
        (
            (
                "Linux kernel Ethernet bridging",
                "https://docs.kernel.org/networking/bridge.html#vlan",
            ),
        ),
    ),
    Article(
        (
            "podsieć",
            "podsieci",
            "podsiecią",
            "maska podsieci",
            "prefiks sieci",
            "cidr",
            "subnet",
            "subnet mask",
            "network prefix",
        ),
        "Podsieć to zakres adresów IP ze wspólnym prefiksem. W zapisie CIDR długość prefiksu po ukośniku "
        "mówi, ile początkowych bitów adresu jest wspólnych. Przykładowo 192.0.2.0/24 ma 24 bity prefiksu. "
        "VLAN opisuje segment warstwy drugiej, a podsieć opisuje adresację IP.",
        "A subnet is a range of IP addresses with a common prefix. In CIDR notation, the length after the slash "
        "counts the leading bits shared by those addresses. For example, 192.0.2.0/24 has a 24-bit prefix. "
        "A VLAN describes a Layer 2 segment, while a subnet describes IP addressing.",
        "IETF RFC 4632",
        "https://www.rfc-editor.org/rfc/rfc4632.html#section-3.1",
        english_topic="subnet",
    ),
    Article(
        ("arp", "protokół arp", "address resolution protocol"),
        "ARP ustala adres MAC urządzenia, do którego trzeba wysłać ramkę Ethernet w lokalnym segmencie IPv4. "
        "Jeśli cel leży poza lokalną podsiecią, ARP zwykle ustala adres MAC bramy. "
        "W IPv6 analogiczną funkcję pełni Neighbor Discovery.",
        "ARP resolves the MAC address needed to send an Ethernet frame on a local IPv4 segment. "
        "If the destination is outside the local subnet, ARP normally resolves the gateway's MAC address. "
        "IPv6 uses Neighbor Discovery for the equivalent function.",
        "IETF RFC 826",
        "https://www.rfc-editor.org/rfc/rfc826.html",
    ),
    Article(
        (
            "ndp",
            "neighbor discovery",
            "ipv6 neighbor discovery",
            "wykrywanie sąsiadów ipv6",
        ),
        "Neighbor Discovery używa komunikatów ICMPv6 do wykrywania sąsiadów i routerów na tym samym łączu. "
        "Pozwala m.in. ustalić adres warstwy łącza sąsiada i wykryć niedostępnego sąsiada. "
        "Komunikaty Router Advertisement informują hosty o routerach i dostępnych prefiksach.",
        "Neighbor Discovery uses ICMPv6 to discover neighbors and routers on the same link. "
        "It resolves a neighbor's link-layer address and helps detect when a neighbor is no longer reachable. "
        "Router Advertisements tell hosts about routers and available prefixes.",
        "IETF RFC 4861",
        "https://www.rfc-editor.org/rfc/rfc4861.html#section-3",
        english_topic="Neighbor Discovery",
    ),
    Article(
        ("slaac", "autokonfiguracja ipv6", "ipv6 stateless address autoconfiguration"),
        "SLAAC pozwala hostowi samodzielnie zbudować adres IPv6 z prefiksu ogłoszonego przez router. "
        "Host sprawdza, czy adres nie jest już używany. Router Advertisements dostarczają też informacji o bramie, "
        "a DHCPv6-PD służy do delegowania całego prefiksu routerowi.",
        "SLAAC lets a host form its own IPv6 address from a prefix advertised by the router. "
        "The host checks whether the address is already in use. Router Advertisements also provide gateway information, "
        "and DHCPv6-PD delegates a whole prefix to a router.",
        "IETF RFC 4862",
        "https://www.rfc-editor.org/rfc/rfc4862.html#section-1",
        (
            ("IETF RFC 4861", "https://www.rfc-editor.org/rfc/rfc4861.html#section-6"),
            (
                "IETF RFC 9915",
                "https://www.rfc-editor.org/rfc/rfc9915.html#section-6.3",
            ),
        ),
    ),
    Article(
        (
            "ra guard",
            "ochrona przed fałszywymi ogłoszeniami ipv6",
            "router advertisement guard",
        ),
        "RA Guard ogranicza ogłoszenia routera IPv6 do zaufanych źródeł. Pomaga zapobiec przyjęciu przez klientów "
        "nieprawidłowej bramy lub prefiksu. W GADNET zapytaj o ostrzeżenia IPv6 dla strefy, aby odczytać "
        "zapisane obserwacje dla konkretnej sieci.",
        "RA Guard limits IPv6 Router Advertisements to trusted sources. It helps prevent clients from "
        "accepting an incorrect gateway or prefix. In GADNET, ask about zone IPv6 warnings to retrieve "
        "recorded observations for a particular network.",
        "IETF RFC 6105",
        "https://www.rfc-editor.org/rfc/rfc6105.html#section-2",
        (("IETF RFC 7113", "https://www.rfc-editor.org/rfc/rfc7113.html"),),
    ),
    Article(
        ("icmp", "icmpv4", "icmpv6", "internet control message protocol"),
        "ICMP przenosi komunikaty diagnostyczne i informacje o błędach IP. Ping używa komunikatów Echo. "
        "ICMPv6 obsługuje też ważne funkcje IPv6, w tym wykrywanie sąsiadów i sygnalizowanie zbyt dużych pakietów. "
        "Reguły zapory powinny uwzględniać typ i kierunek komunikatu.",
        "ICMP carries diagnostic messages and IP errors. Ping uses Echo messages. "
        "ICMPv6 also supports essential IPv6 functions, including neighbor discovery and Packet Too Big messages. "
        "Firewall rules should account for message type and direction.",
        "IETF RFC 4443",
        "https://www.rfc-editor.org/rfc/rfc4443.html",
        (
            ("IETF RFC 792", "https://www.rfc-editor.org/rfc/rfc792.html"),
            ("IETF RFC 4890", "https://www.rfc-editor.org/rfc/rfc4890.html"),
        ),
    ),
    Article(
        ("tcp", "transmission control protocol"),
        "TCP dostarcza aplikacji uporządkowany strumień bajtów. Wykrywa straty i ponawia wysyłanie danych. "
        "Aplikacja wyznacza granice swoich wiadomości wewnątrz strumienia.",
        "TCP gives an application an ordered byte stream. It detects loss and retransmits data. "
        "The application defines its own message boundaries within the stream.",
        "IETF RFC 9293",
        "https://www.rfc-editor.org/rfc/rfc9293.html#section-2.2",
    ),
    Article(
        ("udp", "user datagram protocol"),
        "UDP wysyła osobne datagramy bez potwierdzania dostarczenia i gwarancji kolejności. "
        "Jeśli usługa wymaga niezawodności, zapewnia ją aplikacja lub protokół wyższej warstwy, taki jak QUIC.",
        "UDP sends individual datagrams without acknowledging delivery or guaranteeing their order. "
        "If a service needs reliability, the application or a higher-layer protocol such as QUIC provides it.",
        "IETF RFC 768",
        "https://www.rfc-editor.org/rfc/rfc768.html",
        (("IETF RFC 9000", "https://www.rfc-editor.org/rfc/rfc9000.html#section-2"),),
    ),
    Article(
        ("ntp", "network time protocol"),
        "NTP synchronizuje zegar urządzenia ze źródłami czasu przez sieć. "
        "Klient na podstawie znaczników czasu szacuje różnicę zegarów oraz opóźnienie wymiany. "
        "Stratum opisuje odległość od zegara referencyjnego w hierarchii NTP.",
        "NTP synchronizes a device clock with time sources over a network. "
        "The client uses timestamps to estimate clock offset and exchange delay. "
        "Stratum describes the distance from a reference clock in the NTP hierarchy.",
        "IETF RFC 5905",
        "https://www.rfc-editor.org/rfc/rfc5905",
    ),
    Article(
        ("nts", "network time security", "nts dla ntp", "nts for ntp"),
        "NTS chroni wymianę NTP przed podszyciem się pod serwer i zmianą pakietów. "
        "Klient używa TLS, żeby uwierzytelnić serwer i uzgodnić klucze. "
        "Uwierzytelniony serwer nadal potrzebuje poprawnego źródła czasu.",
        "NTS protects NTP exchanges against server impersonation and packet tampering. "
        "The client uses TLS to authenticate the server and establish keys. "
        "An authenticated server still needs an accurate time source.",
        "IETF RFC 8915",
        "https://www.rfc-editor.org/rfc/rfc8915",
    ),
    Article(
        ("odcisk TLS", "TLS fingerprint", "JA3", "JA4", "JA3 i JA4", "JA3 and JA4"),
        "JA3 i JA4 tworzą odciski na podstawie wybranych cech wiadomości ClientHello. "
        "Odcisk pomaga grupować podobne zachowania klientów TLS. Różne aplikacje mogą mieć ten sam odcisk, "
        "więc przy ocenie zagrożenia warto uwzględnić też inne sygnały.",
        "JA3 and JA4 derive fingerprints from selected features of a TLS ClientHello. "
        "A fingerprint helps group similar TLS client behaviour. Different applications can share a fingerprint, "
        "so combine it with other evidence when assessing a threat.",
        "Salesforce JA3",
        "https://github.com/salesforce/ja3",
        (("FoxIO JA4", "https://github.com/FoxIO-LLC/ja4"),),
        english_topic="TLS fingerprint",
    ),
    Article(
        (
            "pętla sieciowa",
            "pętla ethernet",
            "switching loop",
            "ethernet loop",
            "network loop",
        ),
        "Pętla w sieci Ethernet może sprawić, że te same ramki wielokrotnie krążą między przełącznikami. "
        "Powielony ruch rozgłoszeniowy może przeciążyć sieć. STP ogranicza ten problem przez blokowanie nadmiarowych ścieżek.",
        "An Ethernet loop can cause the same frames to circulate repeatedly between switches. "
        "Repeated broadcasts can overwhelm the network. STP prevents loops by blocking redundant paths.",
        "Linux kernel Ethernet bridging",
        "https://docs.kernel.org/networking/bridge.html#stp",
        english_topic="Ethernet loop",
    ),
    Article(
        (
            "uzgodnienie WireGuard",
            "handshake WireGuard",
            "WireGuard handshake",
            "co oznacza uzgodnienie WireGuard",
        ),
        "Uzgodnienie WireGuard ustanawia klucze sesji do szyfrowania ruchu. "
        "W bezczynnym tunelu odstęp od ostatniego uzgodnienia może być długi. "
        "Datę uzgodnienia i dostępność konkretnej usługi sprawdza się osobno.",
        "A WireGuard handshake establishes session keys for encrypted traffic. "
        "An idle tunnel can go a long time without a new handshake. "
        "Check the handshake age and the reachability of a particular service separately.",
        "WireGuard protocol",
        "https://www.wireguard.com/protocol/",
        (("WireGuard Quick Start", "https://www.wireguard.com/quickstart/"),),
        english_topic="WireGuard handshake",
    ),
    Article(
        ("brama domyślna", "default gateway", "trasa domyślna", "default route"),
        "Trasa domyślna pasuje do pakietów, dla których tablica routingu nie ma bardziej szczegółowej trasy. "
        "Jeśli wskazuje bramę, pakiety trafiają do tego następnego routera. Na łączu punkt-punkt trasa może wskazywać sam interfejs.",
        "A default route matches traffic for which the routing table has no more specific route. "
        "When it names a gateway, packets go to that next router. On a point-to-point link the route can name just the interface.",
        "ip-route manual",
        "https://man7.org/linux/man-pages/man8/ip-route.8.html",
        english_topic="default gateway",
    ),
    Article(
        ("routing oparty na regułach", "routing polityk", "policy routing", "PBR"),
        "Routing oparty na regułach pozwala wybrać tablicę tras według dodatkowych cech pakietu, "
        "takich jak adres źródłowy, znacznik lub interfejs wejściowy. Reguły są sprawdzane według priorytetu.",
        "Policy routing can select a routing table using packet attributes such as the source address, "
        "a packet mark, or the incoming interface. Rules are evaluated in priority order.",
        "ip-rule manual",
        "https://man7.org/linux/man-pages/man8/ip-rule.8.html",
        live_aliases=("policy routing",),
        english_topic="policy routing",
    ),
    Article(
        (
            "SQM",
            "zarządzanie kolejkami WAN",
            "Smart Queue Management",
            "sqm wan",
            "wan sqm",
            "kolejkowanie wan",
            "włącz sqm",
            "wyłącz sqm",
            "enable sqm",
            "disable sqm",
            "jak włączyć sqm",
            "jak wyłączyć sqm",
            "how do i enable sqm",
            "how do i disable sqm",
        ),
        "SQM ogranicza opóźnienie pod obciążeniem. API GADNET ustawia interfejs i limity. "
        "Router próbuje użyć CAKE, który rozdziela ruch na przepływy. Tryb zastępczy obsługuje tylko wysyłanie. "
        "Wyłączenie zleca usunięcie aktywnych kolejek. „Sprawdź stan kolejki WAN” porówna zapisane ustawienia z aktywnymi.",
        "SQM limits delay under load. The GADNET API sets the interface and rates. GADNET tries CAKE, which isolates flows. "
        "The fallback handles upload only. Disabling requests removal of the active queues. "
        "Ask “Is SQM active on the WAN?” to compare saved settings with live queues.",
        "CAKE manual",
        "https://man7.org/linux/man-pages/man8/tc-cake.8.html",
        coverage_key="wan-sqm",
    ),
    Article(
        ("FRR", "FRRouting"),
        "FRRouting to zestaw usług routingu obsługujący między innymi BGP i OSPF. Usługi wymieniają "
        "informacje o trasach z sąsiadami i współpracują z tablicami routingu systemu.",
        "FRRouting is a suite of routing services that includes BGP and OSPF. The services exchange "
        "route information with neighbors and integrate with the system routing tables.",
        "FRRouting user guide",
        "https://docs.frrouting.org/en/latest/about.html",
    ),
    Article(
        ("BGP", "Border Gateway Protocol", "eBGP", "iBGP"),
        "BGP wymienia informacje o osiągalności prefiksów. eBGP działa między systemami autonomicznymi, "
        "a iBGP wewnątrz jednego systemu. Stan Established oznacza zestawioną sesję. "
        "Polityki importu i eksportu określają, które trasy uczestnicy mogą przyjąć lub ogłosić.",
        "BGP exchanges prefix reachability. eBGP runs between autonomous systems and iBGP runs "
        "within one. Established means the session is up. Import and export policy controls "
        "which routes a peer can accept or advertise.",
        "IETF RFC 4271",
        "https://www.rfc-editor.org/rfc/rfc4271.html",
        extra_sources=(
            ("IETF RFC 8212", "https://www.rfc-editor.org/rfc/rfc8212.html#section-3"),
        ),
    ),
    Article(
        (
            "filtry tras BGP",
            "polityka eBGP",
            "BGP route filtering",
            "eBGP policy",
            "BGP Policy",
            "RFC 8212",
        ),
        "RFC 8212 określa domyślne zachowanie eBGP. Trasy przychodzące wymagają polityki importu, "
        "a ogłoszenia wychodzące polityki eksportu. W FRR oznaczenie Policy w podsumowaniu "
        "sąsiada wskazuje brak wymaganego filtra w co najmniej jednym kierunku.",
        "RFC 8212 defines the eBGP default. Incoming routes require an import policy and "
        "outgoing advertisements require an export policy. FRR's Policy indicator in the peer "
        "summary signals a missing required filter in at least one direction.",
        "IETF RFC 8212",
        "https://www.rfc-editor.org/rfc/rfc8212.html#section-3",
        extra_sources=(
            (
                "FRRouting eBGP policy",
                "https://docs.frrouting.org/en/latest/bgp.html#require-policy-on-ebgp",
            ),
        ),
        english_topic="BGP route filtering",
    ),
    Article(
        ("OSPF", "OSPFv2", "Open Shortest Path First", "OSPF 2-Way", "OSPF Full"),
        "OSPFv2 wyznacza trasy IPv4 wewnątrz systemu autonomicznego na podstawie stanu łączy. "
        "Stan Full oznacza zsynchronizowane sąsiedztwo. W sieci wielodostępowej stan 2-Way może być "
        "prawidłowy dla pary routerów, które pozostawiają synchronizację routerom wyznaczonym.",
        "OSPFv2 computes IPv4 routes within an autonomous system from link-state information. "
        "Full indicates a synchronized adjacency. On a multiaccess network, 2-Way can be "
        "normal between peers that form full adjacencies with designated routers.",
        "IETF RFC 2328",
        "https://www.rfc-editor.org/rfc/rfc2328.html#section-10.1",
    ),
    Article(
        ("BFD", "Bidirectional Forwarding Detection"),
        "BFD szybko wykrywa utratę łączności na monitorowanej ścieżce między dwoma urządzeniami. "
        "Protokoły takie jak BGP mogą użyć tego sygnału do szybszego przeliczenia tras. "
        "Stan Up opisuje sesję BFD na tej ścieżce.",
        "BFD detects loss of connectivity on a monitored forwarding path between two systems. "
        "Protocols such as BGP can use that signal to react sooner. Up describes the BFD "
        "session on the monitored path.",
        "IETF RFC 5880",
        "https://www.rfc-editor.org/rfc/rfc5880.html#section-1",
        extra_sources=(
            ("IETF RFC 9384", "https://www.rfc-editor.org/rfc/rfc9384.html"),
        ),
    ),
    Article(
        (
            "RPKI",
            "ROA",
            "BGP origin validation",
            "route origin validation",
            "walidacja pochodzenia tras",
        ),
        "ROA to podpisana autoryzacja w RPKI wskazująca, który AS może ogłaszać dany prefiks "
        "i jakie długości prefiksów są dozwolone. Walidacja pochodzenia BGP porównuje ogłoszenie "
        "z tymi autoryzacjami. Wynik może mieć stan Valid, Invalid lub NotFound. "
        "Sprawdzenie całej ścieżki AS wymaga dodatkowego mechanizmu.",
        "A ROA is a signed RPKI authorization naming which AS may originate a prefix "
        "and which prefix lengths are permitted. BGP origin validation compares an announcement "
        "with those authorizations. The result can be Valid, Invalid or NotFound. "
        "Checking the whole AS path requires another mechanism.",
        "IETF RFC 9582",
        "https://www.rfc-editor.org/rfc/rfc9582.html",
        extra_sources=(
            ("IETF RFC 6811", "https://www.rfc-editor.org/rfc/rfc6811.html#section-2"),
        ),
    ),
    Article(
        (
            "wyciek tras BGP",
            "BGP route leak",
            "route leak",
            "role BGP",
            "BGP Roles",
            "BGP OTC",
        ),
        "Wyciek tras BGP to rozgłoszenie trasy poza zakres uzgodniony między sieciami. "
        "Polityka eksportu ogranicza rozgłaszanie tras do właściwych sąsiadów. "
        "Role BGP pozwalają uzgodnić rodzaj relacji na sesji eBGP, a atrybut Only to Customer "
        "pomaga wykrywać i ograniczać wycieki przy przekazywaniu trasy.",
        "A BGP route leak propagates a route beyond the scope agreed between networks. "
        "Export policy limits advertisements to the intended peers. BGP Roles let eBGP "
        "neighbors agree on their relationship, and the Only to Customer attribute helps "
        "detect and prevent leaks when a route is propagated.",
        "IETF RFC 9234",
        "https://www.rfc-editor.org/rfc/rfc9234.html#section-1",
        extra_sources=(
            ("IETF RFC 7908", "https://www.rfc-editor.org/rfc/rfc7908.html#section-2"),
        ),
        english_topic="BGP route leak",
    ),
    Article(
        ("PPPoE", "PPP over Ethernet"),
        "PPPoE zestawia sesję PPP przez Ethernet. Router najpierw wykrywa koncentrator operatora, "
        "a następnie zestawia z nim sesję. Operator może w tej sesji uwierzytelnić abonenta.",
        "PPPoE sets up a PPP session over Ethernet. The router first discovers the provider's "
        "access concentrator and then establishes a session with it. The provider can authenticate "
        "the subscriber during that session.",
        "IETF RFC 2516",
        "https://www.rfc-editor.org/rfc/rfc2516.html#section-3",
    ),
    Article(
        (
            "DHCPv6-PD",
            "delegowanie prefiksów IPv6",
            "IPv6 prefix delegation",
            "prefix delegation",
        ),
        "DHCPv6-PD pozwala routerowi poprosić operatora o blok adresów IPv6. Router może podzielić "
        "ten blok na mniejsze prefiksy dla sieci lokalnych. Czas używania adresów przydzielonych "
        "z takiego prefiksu zależy od czasu ważności delegacji.",
        "DHCPv6 Prefix Delegation lets a router request an IPv6 address block from its provider. "
        "The router can subnet the block for its local networks. Addresses derived from a delegated "
        "prefix inherit the delegation's lifetime limits.",
        "IETF RFC 9915",
        "https://www.rfc-editor.org/rfc/rfc9915.html#section-6.3",
    ),
    Article(
        ("IPv6 link-local", "adres link-local", "link-local address", "link-local"),
        "Adres IPv6 link-local działa tylko w obrębie jednego łącza. Urządzenia używają takich "
        "adresów między innymi do wykrywania sąsiadów i automatycznej konfiguracji. Router nie "
        "przekazuje pakietów z takim adresem źródłowym lub docelowym na inne łącze.",
        "An IPv6 link-local address is scoped to one link. Devices use these addresses for functions "
        "such as neighbor discovery and automatic configuration. Routers cannot forward packets "
        "with a link-local source or destination to another link.",
        "IETF RFC 4291, section 2.5.6",
        "https://www.rfc-editor.org/rfc/rfc4291.html#section-2.5.6",
        english_topic="link-local address",
    ),
    Article(
        ("ULA", "adres ULA", "unique local address", "IPv6 ULA"),
        "Adresy ULA to adresy IPv6 przeznaczone do komunikacji wewnątrz sieci lub między "
        "połączonymi sieciami prywatnymi. Routery mogą je przekazywać w tych sieciach. ULA nie są "
        "przeznaczone do routingu w globalnym internecie.",
        "IPv6 Unique Local Addresses are intended for communication within a site or between "
        "connected private sites. Routers can forward them within those networks. ULA are outside "
        "the intended scope of global Internet routing.",
        "IETF RFC 4193",
        "https://www.rfc-editor.org/rfc/rfc4193.html#section-1",
    ),
    Article(
        (
            "tymczasowy adres IPv6",
            "tymczasowe adresy IPv6",
            "rozszerzenia prywatności IPv6",
            "dlaczego mam kilka adresów IPv6",
            "czemu mam kilka adresów IPv6",
            "dlaczego adres IPv6 urządzenia się zmienia",
            "czemu mój IPv6 się zmienia",
            "temporary IPv6 address",
            "temporary IPv6 addresses",
            "IPv6 privacy extensions",
            "why do i have multiple ipv6 addresses",
            "why do i have several ipv6 addresses",
            "why does my ipv6 address change",
        ),
        "Urządzenie może mieć stabilny adres IPv6 i adresy tymczasowe. Te drugie zmieniają się okresowo "
        "i zwykle służą do nowych połączeń wychodzących. Stały prefiks i logowanie nadal pozwalają "
        "powiązać sesje. Adres urządzenia może się też zmienić wraz z prefiksem sieci.",
        "A device can have a stable IPv6 address and temporary addresses. Temporary addresses rotate "
        "and are typically used for new outgoing connections. A stable prefix and account sign-in "
        "can still link sessions. The device address can also change when the network prefix changes.",
        "IETF RFC 8981",
        "https://www.rfc-editor.org/rfc/rfc8981.html#section-3.1",
        extra_sources=(
            (
                "IETF RFC 8981, privacy limits",
                "https://www.rfc-editor.org/rfc/rfc8981.html#section-8",
            ),
            ("IETF RFC 8978", "https://www.rfc-editor.org/rfc/rfc8978.html#section-3"),
        ),
        english_topic="temporary IPv6 address",
    ),
    Article(
        (
            "zmiana prefiksu IPv6",
            "dlaczego zmienia się prefiks IPv6",
            "zmiana adresacji IPv6",
            "IPv6 prefix change",
            "why did my IPv6 prefix change",
            "IPv6 renumbering",
        ),
        "Po zmianie prefiksu od operatora urządzenia w LAN mogą dostać nowe adresy. Stare mogą pozostać "
        "przez okres przejściowy. Po upływie preferowanego czasu nowe połączenia użyją innego "
        "preferowanego adresu, jeśli jest dostępny. Całkowity czas ważności wyznacza wygaśnięcie adresu.",
        "A new prefix from the provider can give LAN devices new addresses. Old addresses may remain "
        "during the transition. After the preferred lifetime, new connections use another preferred "
        "address when one is available. The valid lifetime determines when the old address expires.",
        "IETF RFC 8978",
        "https://www.rfc-editor.org/rfc/rfc8978.html#section-3",
        extra_sources=(
            (
                "IETF RFC 4862",
                "https://www.rfc-editor.org/rfc/rfc4862.html#section-5.5.4",
            ),
            (
                "IETF RFC 9096",
                "https://www.rfc-editor.org/rfc/rfc9096.html#section-3.3",
            ),
        ),
        english_topic="IPv6 prefix change",
    ),
    Article(
        (
            "wykrywanie konfliktu adresu IPv6",
            "wykrywanie duplikatów adresów IPv6",
            "IPv6 DAD",
            "co to jest DAD",
            "what is DAD",
            "IPv6 duplicate address detection",
            "duplicate address detection",
            "tentative IPv6 address",
            "adres IPv6 tentative",
        ),
        "Duplicate Address Detection sprawdza za pomocą Neighbor Discovery, czy ktoś na tym samym "
        "łączu używa nowego adresu IPv6. Podczas sprawdzania adres ma stan tentative. Wykryty "
        "duplikat wyklucza przypisanie adresu. Wzmocniony wariant DAD potrafi rozpoznać własną sondę "
        "zawróconą przez pętlę.",
        "Duplicate Address Detection uses Neighbor Discovery to check whether the new IPv6 address "
        "is in use on the same link. The address is tentative while being checked. If a duplicate "
        "is detected, the interface cannot use that address. Enhanced DAD can recognize a looped-back "
        "probe that it sent itself.",
        "IETF RFC 4862",
        "https://www.rfc-editor.org/rfc/rfc4862.html#section-5.4",
        extra_sources=(
            ("IETF RFC 7527", "https://www.rfc-editor.org/rfc/rfc7527.html#section-1"),
        ),
        english_topic="IPv6 duplicate address detection",
    ),
    Article(
        (
            "MTU ścieżki",
            "PMTUD",
            "wykrywanie MTU ścieżki",
            "czarna dziura MTU",
            "path MTU",
            "path MTU discovery",
            "PMTU black hole",
            "MTU black hole",
        ),
        "MTU ścieżki to największy pakiet, który przejdzie całą trasą bez fragmentacji. W IPv6 "
        "ICMPv6 Packet Too Big pomaga nadawcy zmniejszyć pakiet. Bez tych komunikatów TCP może się "
        "zestawić, a przesył danych stanąć. MTU interfejsu WAN opisuje jedno łącze na trasie.",
        "The path MTU is the largest packet that can traverse the route without fragmentation. IPv6 "
        "uses ICMPv6 Packet Too Big to tell senders to use smaller packets. If these messages are "
        "lost, TCP may connect and then stall. The WAN interface MTU describes one link along the route.",
        "IETF RFC 8201",
        "https://www.rfc-editor.org/rfc/rfc8201.html#section-1",
        extra_sources=(
            (
                "IETF RFC 4890",
                "https://www.rfc-editor.org/rfc/rfc4890.html#section-4.3.1",
            ),
        ),
        english_topic="path MTU discovery",
    ),
    Article(
        ("nftables", "nft"),
        "Nftables to mechanizm filtrowania pakietów w jądrze Linuksa. "
        "Polecenie nft konfiguruje reguły, a rodzina inet pozwala użyć wspólnych reguł dla IPv4 i IPv6.",
        "Nftables is a packet filtering framework in the Linux kernel. "
        "The nft command configures rules, and the inet family lets IPv4 and IPv6 share rules.",
        "Netfilter project: nftables",
        "https://netfilter.org/projects/nftables/index.html",
        extra_sources=(
            ("nft manual", "https://netfilter.org/projects/nftables/manpage.html"),
        ),
    ),
    Article(
        ("iptables", "ip6tables"),
        "Iptables konfiguruje reguły filtrowania i translacji adresów dla IPv4. "
        "Odpowiednie narzędzie dla IPv6 to ip6tables. Wersja iptables-nft zachowuje składnię "
        "iptables i przekazuje reguły do nftables.",
        "Iptables configures IPv4 filtering and address translation rules. "
        "The corresponding tool for IPv6 is ip6tables. The iptables-nft variant keeps the iptables "
        "syntax and sends the rules to nftables.",
        "Netfilter project: iptables",
        "https://netfilter.org/projects/iptables/index.html",
        extra_sources=(
            (
                "xtables-nft manual",
                "https://manpages.debian.org/unstable/iptables/xtables-nft.8.en.html",
            ),
        ),
    ),
    Article(
        ("dbm", "decybele względem miliwata", "decibels relative to one milliwatt"),
        "dBm to logarytmiczna jednostka mocy odniesiona do 1 mW. "
        "0 dBm oznacza 1 mW, a wzrost o 10 dB oznacza dziesięciokrotny wzrost mocy. "
        "Wartość ujemna oznacza moc mniejszą niż 1 mW.",
        "dBm expresses power on a logarithmic scale relative to 1 mW. "
        "0 dBm equals 1 mW, and a 10 dB increase means ten times the power. "
        "A negative dBm value denotes power below 1 mW.",
        "Cisco Wireless RF Reference Guide",
        "https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/technical-reference/wireless-rf-reference-guide.html",
        polish_topic="dBm",
        english_topic="dBm",
    ),
    Article(
        (
            "rssi",
            "wskaźnik siły odbieranego sygnału",
            "received signal strength indicator",
        ),
        "RSSI to wskaźnik siły odbieranego sygnału. Skala może zależeć od urządzenia. "
        "Linuxowe iw podaje poziom sygnału stacji w dBm. Przy porównywalnych odczytach "
        "−50 dBm oznacza silniejszy odbiór niż −70 dBm.",
        "RSSI is an indicator of received signal strength, and its scale can depend on the device. "
        "Linux iw can report a station's received signal level in dBm. In comparable readings, "
        "−50 dBm is stronger than −70 dBm.",
        "Linux Wireless: iw station information",
        "https://wireless.docs.kernel.org/en/latest/en/users/documentation/iw.html",
        (
            (
                "Cisco Wireless RF Reference Guide",
                "https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/technical-reference/wireless-rf-reference-guide.html",
            ),
        ),
        polish_topic="RSSI",
        english_topic="RSSI",
    ),
    Article(
        (
            "eirp",
            "równoważna moc promieniowana izotropowo",
            "equivalent isotropically radiated power",
        ),
        "EIRP opisuje moc promieniowaną w określonym kierunku w odniesieniu do anteny izotropowej. "
        "Dla pojedynczego toru do mocy nadajnika w dBm dodaje się zysk anteny w dBi "
        "i odejmuje straty toru w dB. Sam odczyt mocy nadajnika nie wystarcza do wyznaczenia EIRP.",
        "EIRP expresses power radiated in a given direction relative to an isotropic antenna. "
        "For a single path, add antenna gain in dBi to transmitter power in dBm and subtract "
        "path losses in dB. A transmit-power reading alone is insufficient to determine EIRP.",
        "NTIA Redbook, Annex K",
        "https://redbook.ntia.gov/view/K-13",
        polish_topic="EIRP",
        english_topic="EIRP",
    ),
    Article(
        ("ukryty ssid", "ukryta sieć wi-fi", "hidden ssid", "hidden wi-fi network"),
        "W ukrytej sieci punkt dostępowy pomija nazwę SSID w ogłoszeniach sieci. "
        "Nazwę można nadal poznać z innego ruchu zarządzającego. Dostęp do sieci zabezpieczają "
        "mechanizmy uwierzytelniania i szyfrowania, takie jak WPA2 lub WPA3.",
        "A hidden access point omits the SSID from network announcements. Other management "
        "traffic can still reveal the name. Authentication and encryption such as WPA2 or WPA3 "
        "provide the actual network access protection.",
        "Apple Platform Deployment: Wi-Fi network design",
        "https://support.apple.com/guide/deployment/optimize-your-wi-fi-networks-dep2af1caf35/web",
        polish_topic="ukryty SSID",
        english_topic="hidden SSID",
    ),
    Article(
        ("wpa2", "wpa2 personal", "wpa2 psk"),
        "WPA2-Personal uwierzytelnia urządzenia za pomocą wspólnego sekretu. "
        "CCMP oparty na AES chroni ramki danych. W starszych konfiguracjach tryb zgodności "
        "może dopuszczać TKIP. Zabezpieczenia WPA2-Enterprise wykorzystują mechanizmy 802.1X i EAP.",
        "WPA2-Personal authenticates devices with a shared secret. AES-based CCMP protects data frames. "
        "Compatibility settings on older deployments can allow TKIP. "
        "WPA2-Enterprise uses 802.1X and EAP.",
        "Cisco IOS XE 26.x WLAN security guide",
        "https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/26-1/configuration-guide/wl-26-1-cg/configuring-wlan-security/wpa1-and-wpa2.html",
        (("IETF RFC 3748", "https://www.rfc-editor.org/rfc/rfc3748"),),
    ),
    Article(
        (
            "wpa3",
            "wpa3 personal",
            "tryb przejściowy wpa2 wpa3",
            "wpa2 wpa3 transition mode",
        ),
        "WPA3-Personal używa SAE do uwierzytelniania hasłem. Tryb przejściowy pozwala urządzeniom "
        "łączyć się przez WPA2-Personal albo WPA3-Personal, zależnie od obsługi klienta. "
        "Tryb wyłącznie WPA3-Personal wymaga ochrony ramek zarządzających (PMF).",
        "WPA3-Personal uses SAE for password authentication. Transition mode lets clients connect "
        "with WPA2-Personal or WPA3-Personal, depending on client support. A WPA3-Personal-only access "
        "point requires Protected Management Frames (PMF).",
        "hostapd reference configuration",
        "https://android.googlesource.com/platform/external/wpa_supplicant_8/+/master/hostapd/hostapd.conf",
    ),
    Article(
        (
            "pmf",
            "protected management frames",
            "ochrona ramek zarządzających",
        ),
        "PMF chroni wybrane ramki zarządzające Wi-Fi po uwierzytelnieniu klienta, np. ramki rozłączenia. "
        "Przy ustawieniu opcjonalnym starszy klient nadal może się połączyć. Przy ustawieniu wymaganym "
        "urządzenie musi obsługiwać PMF.",
        "PMF protects selected Wi-Fi management frames after client authentication, including "
        "disconnection frames. With PMF optional, a legacy client can still connect. "
        "With PMF required, clients must support PMF.",
        "hostapd reference configuration",
        "https://android.googlesource.com/platform/external/wpa_supplicant_8/+/master/hostapd/hostapd.conf",
    ),
    Article(
        ("ccmp", "ccmp-128", "ccmp-256", "aes ccmp"),
        "CCMP chroni poufność i integralność ramek Wi-Fi za pomocą AES w trybie CCM. "
        "Liczby 128 i 256 w nazwach wariantów oznaczają długość klucza AES w bitach.",
        "CCMP protects the confidentiality and integrity of Wi-Fi frames using AES in CCM mode. "
        "In the variant names, 128 and 256 give the AES key length in bits.",
        "IEEE 802.11-2024",
        "https://standards.ieee.org/ieee/802.11/10548/",
        (("NIST SP 800-38C", "https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final"),),
    ),
    Article(
        ("gcmp", "gcmp-128", "gcmp-256", "aes gcmp"),
        "GCMP chroni poufność i integralność ramek Wi-Fi za pomocą AES w trybie GCM. "
        "Warianty GCMP-128 i GCMP-256 używają kluczy AES o różnych długościach. "
        "Połączenie może użyć GCMP, gdy obsługują go zarówno punkt dostępowy, jak i klient.",
        "GCMP protects the confidentiality and integrity of Wi-Fi frames using AES in GCM mode. "
        "GCMP-128 and GCMP-256 use different AES key lengths. "
        "A connection can use GCMP when both the access point and client support it.",
        "IEEE 802.11-2024",
        "https://standards.ieee.org/ieee/802.11/10548/",
        (("NIST SP 800-38D", "https://csrc.nist.gov/pubs/sp/800/38/d/final"),),
    ),
    Article(
        ("tkip", "Temporal Key Integrity Protocol"),
        "TKIP to starszy mechanizm ochrony ramek Wi-Fi z czasów WPA, wykorzystujący RC4. "
        "Został wprowadzony dla zgodności ze starszym sprzętem. WPA2 w typowej konfiguracji "
        "korzysta z CCMP opartego na AES.",
        "TKIP is a legacy WPA mechanism for protecting Wi-Fi frames using RC4. "
        "It was designed for compatibility with older hardware. A typical WPA2 configuration "
        "uses AES-based CCMP.",
        "Cisco IOS XE 26.x WLAN security guide",
        "https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/26-1/configuration-guide/wl-26-1-cg/configuring-wlan-security/wpa1-and-wpa2.html",
        (
            (
                "NIST SP 800-97 (historical protocol description)",
                "https://csrc.nist.gov/pubs/sp/800/97/final",
            ),
        ),
    ),
    Article(
        ("szyfr parowy", "szyfr grupowy", "pairwise cipher", "group cipher"),
        "Szyfr parowy chroni ramki danych unicast wymieniane między punktem dostępowym a klientem. "
        "Szyfr grupowy chroni ramki rozgłoszeniowe i multicast wysyłane przez punkt dostępowy. "
        "Punkt dostępowy może oferować kilka szyfrów parowych. Każde połączenie używa jednego z nich.",
        "A pairwise cipher protects unicast data frames exchanged between the access point and a client. "
        "A group cipher protects broadcast and multicast frames sent by the access point. "
        "An access point can offer several pairwise ciphers. Each connection uses one of them.",
        "IETF RFC 8110",
        "https://www.rfc-editor.org/rfc/rfc8110",
        (
            (
                "Cisco WLAN roaming guide",
                "https://www.cisco.com/c/en/us/products/collateral/wireless/catalyst-9800-series-wireless-controllers/cat9800-ser-primer-enterprise-wlan-guide.pdf#page=11",
            ),
        ),
        english_topic="pairwise cipher",
    ),
    Article(
        (
            "owe",
            "opportunistic wireless encryption",
            "enhanced open",
            "opportunistyczne szyfrowanie wi fi",
        ),
        "OWE szyfruje połączenie każdego klienta z otwartą siecią Wi-Fi bez wspólnego hasła. "
        "Mechanizm nie potwierdza tożsamości punktu dostępowego. "
        "Do uwierzytelniania serwisów i ochrony ruchu dalej w sieci używaj HTTPS.",
        "OWE encrypts each client's connection to an open Wi-Fi network without a shared password. "
        "It leaves the access point's identity unauthenticated. "
        "Use HTTPS to authenticate services and protect traffic beyond the wireless link.",
        "IETF RFC 8110",
        "https://www.rfc-editor.org/rfc/rfc8110",
        (
            (
                "IETF RFC 9672 (maintenance by IEEE)",
                "https://www.rfc-editor.org/rfc/rfc9672.html",
            ),
        ),
    ),
    Article(
        (
            "publiczne Wi-Fi",
            "czy publiczne Wi-Fi jest bezpieczne",
            "jak bezpiecznie korzystać z publicznego Wi-Fi",
            "czy Wi-Fi w hotelu jest bezpieczne",
            "public Wi-Fi",
            "is public Wi-Fi safe",
            "how can I use public Wi-Fi safely",
            "is hotel Wi-Fi safe",
        ),
        "Potwierdź nazwę publicznej sieci Wi-Fi u obsługi. Korzystaj z HTTPS, sprawdzaj adres strony "
        "i przerwij połączenie przy ostrzeżeniu o certyfikacie. HTTPS szyfruje połączenie, ale strona "
        "podszywająca się pod bank też może mieć ważny certyfikat dla własnej domeny. "
        "W razie wątpliwości użyj internetu komórkowego.",
        "Confirm the public Wi-Fi name with staff. Use HTTPS, check the website address, and stop if "
        "you see a certificate warning. HTTPS encrypts the connection, but a site impersonating a bank "
        "can also have a valid certificate for its own domain. Use cellular data if you are unsure.",
        "FTC: Public Wi-Fi safety",
        "https://consumer.ftc.gov/articles/are-public-wi-fi-networks-safe-what-you-need-know",
        (
            (
                "CISA: Best practices for using public Wi-Fi",
                "https://www.cisa.gov/sites/default/files/publications/Best%20Practices%20for%20Using%20Public%20WiFi.pdf",
            ),
        ),
        polish_topic="publiczne Wi-Fi",
        english_topic="public Wi-Fi",
    ),
    Article(
        (
            "captive portal",
            "portal logowania do Wi-Fi",
            "strona logowania do Wi-Fi",
            "dlaczego Wi-Fi otwiera stronę logowania",
            "Wi-Fi sign-in page",
            "why does Wi-Fi open a login page",
        ),
        "Portal logowania do Wi-Fi to strona, która może prosić o akceptację regulaminu "
        "lub zalogowanie przed uzyskaniem dostępu do internetu. HTTPS potwierdza nazwę serwera "
        "portalu, a zaufanie do operatora sieci trzeba ocenić osobno. Przy niespodziewanej stronie "
        "sprawdź nazwę sieci i procedurę logowania u obsługi, zanim podasz dane.",
        "A Wi-Fi captive portal may ask you to accept terms or sign in before granting internet "
        "access. HTTPS verifies the portal server's name. You still need to decide whether you trust "
        "the network operator. If the page is unexpected, confirm the network name and sign-in process "
        "with staff before entering information.",
        "IETF RFC 8908",
        "https://www.rfc-editor.org/rfc/rfc8908.html#section-4.1",
        (("IETF RFC 8952", "https://www.rfc-editor.org/rfc/rfc8952.html"),),
        polish_topic="portal logowania do Wi-Fi",
        english_topic="captive portal",
    ),
    Article(
        (
            "fałszywy hotspot",
            "fałszywa sieć Wi-Fi",
            "jak rozpoznać fałszywy hotspot",
            "evil twin",
            "fake Wi-Fi hotspot",
            "how can I spot a fake Wi-Fi hotspot",
        ),
        "Fałszywy hotspot może mieć tę samą lub podobną nazwę co sieć hotelu czy kawiarni. "
        "Sama zgodność nazwy nie wystarcza do rozpoznania operatora. Potwierdź u obsługi nazwę "
        "i sposób logowania. Jeśli portal niespodziewanie prosi o dane lub przeglądarka ostrzega "
        "o certyfikacie, rozłącz się i skorzystaj z zaufanej sieci lub internetu komórkowego.",
        "A fake hotspot can use the same or a similar name as the hotel's or café's network. "
        "The matching name alone cannot identify the operator. Confirm the network name and sign-in "
        "process with staff. If the portal unexpectedly requests information or the browser shows a "
        "certificate warning, disconnect and switch to a trusted network or cellular data.",
        "CISA: Best practices for using public Wi-Fi",
        "https://www.cisa.gov/sites/default/files/publications/Best%20Practices%20for%20Using%20Public%20WiFi.pdf",
        (
            (
                "IETF RFC 8110: security considerations",
                "https://www.rfc-editor.org/rfc/rfc8110.html#section-7",
            ),
        ),
        polish_topic="fałszywy hotspot",
        english_topic="fake Wi-Fi hotspot",
    ),
    Article(
        (
            "802.1x",
            "ieee 802.1x",
            "eap",
            "extensible authentication protocol",
            "wpa enterprise",
        ),
        "802.1X kontroluje dostęp urządzenia do sieci. EAP pozwala wybrać metodę uwierzytelnienia, "
        "np. EAP-TLS oparty na certyfikatach. Punkt dostępowy może przekazać wymianę do "
        "serwera uwierzytelniającego. W Wi-Fi Enterprise taki mechanizm zastępuje wspólne hasło sieci.",
        "802.1X controls a device's network access. EAP supports a choice of authentication methods, "
        "such as certificate-based EAP-TLS. The access point can relay the exchange to an "
        "authentication server. Enterprise Wi-Fi uses this mechanism in place of a shared network password.",
        "IETF RFC 3748",
        "https://www.rfc-editor.org/rfc/rfc3748",
        (("IETF RFC 9190", "https://www.rfc-editor.org/rfc/rfc9190"),),
    ),
    Article(
        (
            "eap-tls",
            "certyfikat serwera eap",
            "weryfikacja certyfikatu wi-fi enterprise",
            "jak sprawdzić certyfikat serwera wi-fi enterprise",
            "eap server certificate",
            "enterprise wi-fi server certificate validation",
            "how do i verify the enterprise wi-fi server certificate",
        ),
        "EAP-TLS umożliwia uwierzytelnianie w sieci za pomocą certyfikatów. "
        "Profil klienta powinien sprawdzać zaufany urząd certyfikacji i oczekiwaną nazwę serwera w polu SAN. "
        "Jeśli nazwa lub urząd certyfikacji się nie zgadzają, sprawdź profil z administratorem sieci przed połączeniem.",
        "EAP-TLS enables certificate-based network authentication. "
        "The client profile should check a trusted certification authority and the expected server name in the SAN. "
        "If the name or authority differs, verify the profile with the network administrator before connecting.",
        "IETF RFC 9190 § 2.2",
        "https://www.rfc-editor.org/rfc/rfc9190.html#section-2.2",
        english_topic="EAP-TLS",
    ),
    Article(
        (
            "radius",
            "radsec",
            "radius over tls",
            "radius po tls",
            "radius 1.1",
            "różnica między radius a radsec",
            "difference between radius and radsec",
        ),
        "RADIUS przekazuje decyzje o dostępie między urządzeniem sieciowym a serwerem uwierzytelniającym. "
        "RadSec chroni ten odcinek za pomocą TLS. Eksperymentalny profil RADIUS/1.1 uzgadniany przez ALPN usuwa użycie MD5 w tym transporcie.",
        "RADIUS carries access decisions between a network access device and an authentication server. "
        "RadSec protects that link with TLS. The experimental RADIUS/1.1 profile uses ALPN to remove MD5 from this transport.",
        "IETF RFC 6614",
        "https://www.rfc-editor.org/rfc/rfc6614.html",
        (
            (
                "IETF RFC 9765 (experimental)",
                "https://www.rfc-editor.org/rfc/rfc9765.html",
            ),
        ),
        polish_topic="RadSec",
        english_topic="RadSec",
    ),
    Article(
        (
            "dpp",
            "device provisioning protocol",
            "wi-fi easy connect",
            "dpp w wi-fi",
            "dpp in wi-fi",
        ),
        "DPP, znany jako Wi-Fi Easy Connect, konfiguruje dostęp nowego urządzenia do sieci. "
        "Na przykład urządzenie konfigurujące może zeskanować kod QR urządzenia i przekazać mu ustawienia sieci. "
        "Wynik diagnostyki z etykietą DPP opisuje odczyt konkretnego połączenia.",
        "DPP, known as Wi-Fi Easy Connect, provisions a new device for network access. "
        "For example, the configurator can scan the device’s QR code and send it the network configuration. "
        "A diagnostic entry labeled DPP describes the observed connection.",
        "Android Open Source Project: Wi-Fi Easy Connect",
        "https://source.android.com/docs/core/connect/wifi-easy-connect",
        polish_topic="DPP",
        english_topic="DPP",
    ),
    Article(
        ("fils", "fast initial link setup", "fils w wi-fi", "fils in wi-fi"),
        "FILS skraca zestawianie połączenia między zgodnym klientem Wi-Fi a punktem dostępowym. "
        "Diagnostyka może pokazać tę metodę uwierzytelniania osobno od szyfru przesyłanych danych.",
        "FILS speeds up the initial connection between a compatible Wi-Fi client and access point. "
        "Diagnostics can show this authentication method separately from the cipher protecting data traffic.",
        "IEEE 802.11 Working Group: Fast Initial Link Setup",
        "https://ieee802.org/11/overview.html",
        polish_topic="FILS",
        english_topic="FILS",
    ),
    Article(
        (
            "mud",
            "manufacturer usage description",
            "profil mud urządzenia iot",
            "iot device mud profile",
        ),
        "MUD pozwala producentowi opisać ruch sieciowy potrzebny urządzeniu IoT. "
        "Zgodny kontroler może wykorzystać ten opis do ograniczenia połączeń urządzenia. "
        "Przed zastosowaniem zasad sprawdź na przykład aktualizacje urządzenia i działanie potrzebnych usług.",
        "MUD lets a manufacturer describe the network traffic an IoT device needs. "
        "A compatible controller can use that description to restrict the device’s connections. "
        "Before enforcing the policy, verify that required services and device updates still work.",
        "IETF RFC 8520",
        "https://www.rfc-editor.org/rfc/rfc8520.html",
        (
            (
                "ITU-T Q.4080 (2026): Testing and monitoring MUD",
                "https://www.itu.int/rec/T-REC-Q.4080-202601-I/en",
            ),
        ),
        polish_topic="MUD",
        english_topic="MUD",
    ),
    Article(
        (
            "NAT",
            "NAT-em",
            "translacja adresów",
            "network address translation",
            "czy NAT zastępuje zaporę",
            "does NAT replace a firewall",
        ),
        "NAT zmienia adresy IP. Odmiana NAPT tłumaczy też porty TCP i UDP, "
        "dzięki czemu wiele urządzeń może współdzielić adres IPv4. Ruch dopuszcza zapora.",
        "NAT translates IP addresses. NAPT also translates TCP and UDP ports so "
        "devices can share one IPv4 address. Firewall rules decide what traffic is allowed.",
        "IETF RFC 3022",
        "https://www.rfc-editor.org/rfc/rfc3022",
        (("NIST SP 800-41 Rev. 1", "https://csrc.nist.gov/pubs/sp/800/41/r1/final"),),
    ),
    Article(
        ("podwójny NAT", "podwójnego NAT", "double NAT", "two layers of NAT"),
        "Podwójny NAT oznacza dwie translacje adresów po drodze, np. przez dwie bramy. "
        "Połączenie przychodzące musi przejść przez obie. Prywatny WAN może wynikać "
        "z drugiego domowego routera. Zakres 100.64.0.0/10 służy do współdzielonej "
        "adresacji, m.in. w CGNAT operatora.",
        "Double NAT means traffic crosses two address translators, such as a home router and "
        "an upstream gateway. An inbound connection needs a permitted path through both. "
        "A private WAN address can come from a second home router. The 100.64.0.0/10 range "
        "is reserved for shared addressing, including ISP CGNAT deployments.",
        "IETF RFC 3022",
        "https://www.rfc-editor.org/rfc/rfc3022",
        (("IETF RFC 6598", "https://www.rfc-editor.org/rfc/rfc6598"),),
        english_topic="double NAT",
    ),
    Article(
        (
            "zapora stanowa",
            "filtrowanie stanowe",
            "zapora bezstanowa",
            "różnica między zaporą stanową a bezstanową",
            "czym różni się zapora stanowa od bezstanowej",
            "zapora",
            "zapory",
            "stateful firewall",
            "stateful inspection",
            "stateless firewall",
            "firewall",
        ),
        "Zapora stanowa śledzi stan połączeń i rozpoznaje odpowiedzi na dozwolony ruch. "
        "Filtr bezstanowy ocenia każdy pakiet według reguł adresów, portów i protokołu.",
        "A stateful firewall tracks connections and recognizes replies to allowed traffic. "
        "Stateless filters evaluate each packet against address, port and protocol rules.",
        "NIST SP 800-41 Rev. 1",
        "https://csrc.nist.gov/pubs/sp/800/41/r1/final",
        live_aliases=("zapora", "zapory", "firewall"),
        english_topic="stateful firewall",
    ),
    Article(
        (
            "przekierowanie portów",
            "przekierowanie portu",
            "port forwarding",
            "port mapping",
            "czy przekierowanie portów jest bezpieczne",
            "is port forwarding safe",
        ),
        "Przekierowanie portu IPv4 kieruje wybrany ruch przychodzący do usługi w sieci "
        "lokalnej. Osiągalność zależy od działającej usługi, reguł zapory i drogi przez "
        "sieć dostawcy. Jeśli udostępniasz usługę, ogranicz dopuszczone źródła i użyj "
        "uwierzytelniania w samej usłudze.",
        "IPv4 port forwarding directs selected inbound traffic to a service on the local "
        "network. Reachability depends on a running service, firewall policy and the "
        "upstream path. If you expose a service, restrict allowed sources and require "
        "authentication on the service itself.",
        "IETF RFC 3022",
        "https://www.rfc-editor.org/rfc/rfc3022",
        (("NIST SP 800-41 Rev. 1", "https://csrc.nist.gov/pubs/sp/800/41/r1/final"),),
        english_topic="port forwarding",
    ),
    Article(
        (
            "automatyczne przekierowanie portów",
            "automatyczne mapowanie portów",
            "automatic port mapping",
            "UPnP",
            "UPnP IGD",
            "NAT-PMP",
            "PCP",
            "Port Control Protocol",
            "czy wyłączyć UPnP",
            "should i disable upnp",
        ),
        "UPnP IGD pozwala aplikacjom poprosić bramę o mapowanie portu. NAT-PMP "
        "obsługuje NAT IPv4. Jego następca PCP obsługuje też IPv6 i zapory. "
        "Mapowanie może udostępnić usługę na zewnątrz. Zostaw tę funkcję wyłączoną, "
        "jeśli jej nie potrzebujesz.",
        "UPnP IGD lets apps ask a gateway for a port mapping. NAT-PMP maps through IPv4 "
        "NAT. Its successor PCP also supports IPv6 and firewall mappings. Automatic "
        "mappings can expose services to the internet. Leave the feature disabled "
        "unless you need it.",
        "OCF UPnP Internet Gateway Device v2",
        "https://openconnectivity.org/developer/specifications/upnp-resources/upnp/internet-gateway-device-igd-v-2-0/",
        (
            ("RFC 6886 (NAT-PMP)", "https://www.rfc-editor.org/rfc/rfc6886"),
            ("IETF RFC 6887", "https://www.rfc-editor.org/rfc/rfc6887"),
        ),
        english_topic="automatic port mapping",
    ),
    Article(
        (
            "zapora IPv6",
            "filtrowanie IPv6",
            "czy publiczny IPv6 wystawia urządzenie do internetu",
            "czy IPv6 potrzebuje zapory",
            "czy publiczny IPv6 oznacza dostęp z internetu",
            "czy po IPv6 widać mnie z internetu",
            "IPv6 firewall",
            "IPv6 filtering",
            "does a public IPv6 address expose my device",
            "does IPv6 need a firewall",
            "does a global IPv6 address make my device reachable from the internet",
            "can the internet reach my device just because it has IPv6",
        ),
        "Globalny adres IPv6 można routować bez translacji. Dostęp z internetu zależy od trasy, "
        "reguł zapory i nasłuchującej usługi. Zapora stanowa może ograniczać nowe połączenia z WAN. "
        "Przepuszczaj niezbędny ICMPv6, w tym Packet Too Big potrzebny do dopasowania rozmiaru pakietów.",
        "A global IPv6 address can be routed directly. Internet reachability depends on routing, "
        "firewall rules and a listening service. A stateful firewall can restrict new inbound connections. "
        "Allow essential ICMPv6, including Packet Too Big for path MTU discovery.",
        "IETF RFC 6092",
        "https://www.rfc-editor.org/rfc/rfc6092",
        (
            ("IETF RFC 4890", "https://www.rfc-editor.org/rfc/rfc4890"),
            ("IETF RFC 9099", "https://www.rfc-editor.org/rfc/rfc9099.html#section-5"),
        ),
        english_topic="IPv6 firewall",
    ),
    Article(
        (
            "filtrowanie ICMPv6",
            "czy blokować cały ICMPv6",
            "czy wyłączyć icmpv6 na zaporze",
            "filtering ICMPv6",
            "should i block all icmpv6",
            "should i disable icmpv6 on the firewall",
        ),
        "Filtruj ICMPv6 według typu, kierunku i zakresu adresów. "
        "Na łączu lokalnym IPv6 potrzebuje komunikatów wykrywania sąsiadów i routerów. "
        "Komunikat Packet Too Big informuje nadawcę, że ścieżka wymaga mniejszych pakietów. "
        "Politykę dla pingów Echo możesz ustalić osobno.",
        "Filter ICMPv6 by message type, direction and address scope. "
        "IPv6 uses Neighbor Discovery and router discovery on the local link. "
        "Packet Too Big informs the sender when the path requires smaller packets. "
        "Set a separate policy for Echo messages used by ping.",
        "IETF RFC 4890",
        "https://www.rfc-editor.org/rfc/rfc4890.html#section-4.3.1",
        (("IETF RFC 9099", "https://www.rfc-editor.org/rfc/rfc9099.html#section-3.1"),),
        english_topic="filtering ICMPv6",
    ),
    Article(
        (
            "adres WAN",
            "adresem WAN",
            "WAN IP",
            "WAN address",
            "publiczne IP",
            "publicznym IP",
            "publicznego IP",
            "publiczny adres IP",
            "publicznym adresem IP",
            "public IP",
            "public IP address",
            "CGNAT",
            "CGN",
        ),
        "Adres WAN jest przypisany do interfejsu routera od strony dostawcy. Publiczny IPv4 można routować "
        "w internecie. Przy CGNAT dostawca może przydzielić routerowi adres z zakresu 100.64.0.0/10 "
        "i tłumaczyć ruch na wspólny publiczny IPv4. Przekierowanie portu tylko na routerze domowym "
        "nie otwiera wtedy dostępu przez NAT dostawcy.",
        "The WAN address belongs to the router's upstream interface. A public IPv4 address is globally "
        "routable. With CGNAT, a provider can assign an address from 100.64.0.0/10 and translate traffic "
        "through a shared public IPv4 address. A port forward on the home router alone cannot open a path "
        "through the provider's NAT.",
        "IETF RFC 6598",
        "https://www.rfc-editor.org/rfc/rfc6598",
        live_aliases=(
            "adres WAN",
            "WAN IP",
            "WAN address",
            "publiczne IP",
            "publiczny adres IP",
            "public IP",
            "public IP address",
        ),
        english_topic="WAN address",
    ),
    Article(
        (
            "zabezpieczenie DNS",
            "bezpieczeństwo DNS",
            "jak zabezpieczyć DNS",
            "jak chronić DNS",
            "jak zabezpieczyć DNS na routerze",
            "jak zabezpieczyć DNS na moim routerze",
            "DNS security",
            "DNS hardening",
            "how to secure DNS",
            "how do I secure DNS",
            "how do I secure DNS on my router",
        ),
        "Używaj zaufanego resolvera. DNSSEC sprawdza pochodzenie i integralność podpisanych "
        "odpowiedzi, a szyfrowany transport chroni zapytania do resolvera. Filtrowanie DNS "
        "ogranicza dostęp do domen rozpoznanych jako szkodliwe. W GADNET zapytaj „Czy DNSSEC "
        "działa?” i „Czy filtr DNS działa?”, żeby sprawdzić te zabezpieczenia osobno.",
        "Use a trusted resolver. DNSSEC verifies the origin and integrity of signed "
        "answers, and encrypted transport protects queries to the resolver. DNS filtering "
        "limits access to domains identified as malicious. In GADNET, ask “Is DNSSEC "
        "validating?” and “Is DNS filtering active?” to check those controls separately.",
        *_NIST_DNS_GUIDE,
        english_topic="DNS security",
    ),
    Article(
        (
            "dns rebinding",
            "rebinding dns",
            "ochrona przed dns rebindingiem",
            "dns rebinding protection",
        ),
        "DNS rebinding może narazić usługi sieci domowej, gdy publiczna nazwa zaczyna wskazywać "
        "na adres wewnętrzny. Resolver może odfiltrować takie odpowiedzi z nadrzędnego DNS. "
        "Lokalne rekordy nadal mogą celowo wskazywać na urządzenia w sieci domowej. "
        "Zapytaj „Czy router chroni przed DNS rebindingiem?”, aby odczytać zapisaną konfigurację GADNET.",
        "DNS rebinding can expose local services when a public name begins resolving to an internal "
        "address. The resolver can filter such upstream DNS answers. Locally configured records can "
        "still point to devices on the home network. Ask “Is DNS rebinding protection configured?” "
        "to read the saved configuration on GADNET.",
        "NLnet Labs: Unbound private-address and private-domain",
        "https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html#unbound-conf-private-address",
        extra_sources=(
            (
                "Dnsmasq manual: DNS rebinding protection",
                "https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html",
            ),
        ),
        polish_topic="DNS rebinding",
        english_topic="DNS rebinding",
    ),
    Article(
        ("ochronny DNS", "DNS ochronny", "protective DNS"),
        "Ochronny DNS stosuje reguły bezpieczeństwa podczas rozwiązywania nazw. Resolver "
        "może zablokować odpowiedź dla znanej domeny phishingowej lub domeny używanej "
        "przez złośliwe oprogramowanie. Decyzja dotyczy nazwy w zapytaniu DNS. W GADNET "
        "stan ścieżki filtrowania sprawdzisz pytaniem „Czy filtr DNS działa?”.",
        "Protective DNS applies security rules during name resolution. The resolver can "
        "block a response for a known phishing domain or a domain used by malware. The "
        "decision applies to the name in the DNS query. In GADNET, ask “Is DNS filtering "
        "active?” to check the filtering path.",
        *_NIST_DNS_GUIDE,
        english_topic="protective DNS",
    ),
    Article(
        ("dnssec", "walidacja dnssec"),
        "DNSSEC pozwala resolverowi sprawdzić pochodzenie i integralność podpisanych danych DNS. "
        "Walidacja wykorzystuje podpisy i łańcuch zaufania. Poufność zapytań wymaga osobnego zabezpieczenia transportu.",
        "DNSSEC lets the resolver verify the origin and integrity of signed DNS data. Validation uses "
        "signatures and a chain of trust. Query confidentiality requires a separate transport protection.",
        "IETF RFC 4033",
        "https://www.rfc-editor.org/rfc/rfc4033",
    ),
    Article(
        (
            "szyfrowany dns",
            "szyfrowanym dns",
            "szyfrowanego dns",
            "encrypted dns",
        ),
        "Szyfrowany DNS chroni zapytania i odpowiedzi na odcinku między klientem DNS a resolverem. "
        "DoH używa HTTPS, DoT używa TLS, a DoQ używa QUIC. Resolver nadal może odczytywać zapytania, "
        "więc jego wybór ma znaczenie dla prywatności.",
        "Encrypted DNS protects queries and replies between the DNS client and resolver. DoH uses HTTPS, "
        "DoT uses TLS and DoQ uses QUIC. The resolver can still read queries, so the choice of resolver matters for privacy.",
        "IETF RFC 9076",
        "https://www.rfc-editor.org/rfc/rfc9076",
        (
            ("IETF RFC 8484", "https://www.rfc-editor.org/rfc/rfc8484.html"),
            ("IETF RFC 7858", "https://www.rfc-editor.org/rfc/rfc7858.html"),
            ("IETF RFC 9250", "https://www.rfc-editor.org/rfc/rfc9250.html"),
        ),
        english_topic="encrypted DNS",
    ),
    Article(
        ("doh", "dns over https", "dns przez https"),
        "DoH przesyła DNS przez HTTPS, zwykle na porcie 443. Klient uwierzytelnia serwer DoH.",
        "DoH carries DNS over HTTPS, normally on port 443. The client authenticates the server.",
        "IETF RFC 8484",
        "https://www.rfc-editor.org/rfc/rfc8484.html",
    ),
    Article(
        ("dot", "dns over tls", "dns przez tls"),
        "DoT przesyła DNS w połączeniu TLS przez TCP. Standardowy port to TCP 853.",
        "DoT carries DNS in a TLS connection over TCP. Its standard port is TCP 853.",
        "IETF RFC 7858",
        "https://www.rfc-editor.org/rfc/rfc7858.html",
    ),
    Article(
        ("doq", "dns over quic", "dns przez quic"),
        "DoQ przesyła DNS w strumieniach QUIC, domyślnie przez UDP 853. Strumienie obsługują równoległe zapytania.",
        "DoQ carries DNS in QUIC streams, using UDP 853 by default. Streams carry concurrent queries.",
        "IETF RFC 9250",
        "https://www.rfc-editor.org/rfc/rfc9250.html",
    ),
    Article(
        (
            "sni",
            "ech",
            "encrypted client hello",
            "co widzi monitoring sni",
            "what can sni monitoring see",
        ),
        "SNI wskazuje nazwę serwera przy nawiązywaniu połączenia TLS. ECH szyfruje wewnętrzny "
        "ClientHello z właściwą nazwą, gdy klient i serwer obsługują ECH i uzgodnienie się powiedzie. "
        "Sieć nadal widzi adres IP serwera i może widzieć publiczną nazwę z zewnętrznego ClientHello. "
        "Samo SNI zawiera nazwę hosta, bez ścieżki URL i treści żądania.",
        "SNI identifies the server name during the TLS handshake. ECH encrypts the inner ClientHello "
        "with the intended server name when both endpoints support it and negotiation succeeds. "
        "The network can still see the server IP and may see the public name in the outer ClientHello. "
        "SNI itself carries the hostname, without the URL path or request contents.",
        "IETF RFC 9849",
        "https://www.rfc-editor.org/rfc/rfc9849",
        (("IETF RFC 6066", "https://www.rfc-editor.org/rfc/rfc6066.html#section-3"),),
    ),
    Article(
        (
            "mdns",
            "multicast dns",
            "dns sd",
            "wykrywanie usług lokalnych",
            "local service discovery",
        ),
        "mDNS pozwala urządzeniom rozpoznawać lokalne nazwy, zwykle zakończone na .local. DNS-SD "
        "pozwala odnaleźć usługi, takie jak drukowanie. Komunikaty mDNS mają zasięg lokalnego łącza. "
        "Wykrywanie usług między segmentami wymaga osobnej konfiguracji.",
        "mDNS resolves local names, commonly ending in .local. DNS-SD discovers services such as printing. "
        "mDNS messages are link-local. Discovery between network segments requires separate configuration.",
        "IETF RFC 6762",
        "https://www.rfc-editor.org/rfc/rfc6762",
        (("IETF RFC 6763", "https://www.rfc-editor.org/rfc/rfc6763"),),
    ),
    Article(
        (
            "ids",
            "ips",
            "idps",
            "wykrywanie anomalii",
            "anomaly detection",
            "false positive",
            "fałszywy alarm",
        ),
        "IDS wykrywa zdarzenia i zgłasza alerty. IPS może dodatkowo zareagować według polityki, "
        "na przykład zablokować ruch. Anomalia to odstępstwo od oczekiwanego zachowania. "
        "Fałszywy alarm oznacza, że normalną aktywność uznano za zagrożenie. Sprawdź źródło, czas i powiązane zdarzenia.",
        "An IDS detects events and raises alerts. An IPS can also take policy actions, such as blocking traffic. "
        "An anomaly indicates a departure from expected behaviour. A false positive flags normal activity as "
        "a threat. Check the source, timing and related events before responding.",
        "NIST SP 800-94",
        "https://csrc.nist.gov/pubs/sp/800/94/final",
    ),
    Article(
        (
            "tls",
            "tls 1.3",
            "protokół tls",
            "certyfikat tls",
            "tls certificate",
            "certyfikat https",
            "https certificate",
        ),
        "TLS zapewnia poufność i integralność połączenia. W HTTPS przeglądarka używa certyfikatu serwera, "
        "żeby zweryfikować jego tożsamość. Certyfikat wiąże publiczny klucz serwera z nazwą lub adresem usługi.",
        "TLS protects a connection's confidentiality and integrity. With HTTPS, the browser uses the "
        "server certificate to authenticate the server. The certificate binds the server's public key to a service name or address.",
        "IETF RFC 9846",
        "https://www.rfc-editor.org/rfc/rfc9846.html",
        (("IETF RFC 9525", "https://www.rfc-editor.org/rfc/rfc9525"),),
    ),
    Article(
        (
            "tls 1.2",
            "bezpieczeństwo tls 1.2",
            "czy tls 1.2 jest bezpieczny",
            "czy tls 1.2 nadal jest bezpieczny",
            "is tls 1.2 safe",
            "is tls 1.2 still safe",
            "is tls 1.2 still secure",
        ),
        "Nowe protokoły korzystające z TLS muszą domyślnie używać TLS 1.3. "
        "TLS 1.2 może być dodatkową opcją zgodności, jeśli wymaga tego wdrożenie. "
        "Bezpieczna konfiguracja TLS 1.2 wymaga aktualnych zaleceń. "
        "RFC 10015 wyklucza w TLS 1.2 statyczną wymianę kluczy RSA i wymianę Diffiego–Hellmana nad ciałem skończonym.",
        "New protocols that use TLS must default to TLS 1.3. "
        "TLS 1.2 can be an additional compatibility option where deployment requires it. "
        "A secure TLS 1.2 configuration requires current guidance. "
        "RFC 10015 rules out static RSA and finite-field Diffie–Hellman for key exchange in TLS 1.2.",
        "IETF RFC 9852",
        "https://www.rfc-editor.org/rfc/rfc9852.html#section-4",
        (
            ("IETF RFC 9325", "https://www.rfc-editor.org/rfc/rfc9325.html"),
            ("IETF RFC 10015", "https://www.rfc-editor.org/rfc/rfc10015.html"),
        ),
    ),
    Article(
        ("mtls", "mutual tls", "wzajemne tls", "wzajemne uwierzytelnianie tls"),
        "W mTLS obie strony uwierzytelniają się certyfikatami. Klient sprawdza certyfikat serwera, a serwer "
        "sprawdza certyfikat klienta. Każda strona potwierdza w trakcie uzgadniania TLS, że ma odpowiadający mu klucz prywatny.",
        "In mutual TLS, both peers authenticate with certificates. The client verifies the server certificate "
        "and the server verifies the client certificate. During the TLS handshake, each proves possession of the corresponding private key.",
        "IETF RFC 9846",
        "https://www.rfc-editor.org/rfc/rfc9846.html",
    ),
    Article(
        (
            "root ca",
            "główny ca",
            "głównego ca",
            "głównym ca",
            "główny certyfikat ca",
            "główny urząd certyfikacji",
            "kotwica zaufania",
            "trust anchor",
        ),
        "Główny CA zwykle stanowi kotwicę zaufania. Przeglądarka lub system ufa mu na podstawie konfiguracji "
        "magazynu zaufania. Jego klucz publiczny pozwala zweryfikować podpis urzędu pośredniego.",
        "A root CA typically acts as a trust anchor. The browser or operating system trusts it through "
        "its configured trust store. The root public key can verify the signature on an intermediate CA certificate.",
        "IETF RFC 5280",
        "https://www.rfc-editor.org/rfc/rfc5280",
        polish_topic="główny urząd certyfikacji",
    ),
    Article(
        (
            "intermediate ca",
            "pośredni ca",
            "pośredniego ca",
            "pośrednim ca",
            "pośredni urząd certyfikacji",
            "pośredni certyfikat ca",
            "certyfikat pośredni",
        ),
        "Pośredni CA dostaje certyfikat podpisany przez nadrzędny urząd i może wystawiać certyfikaty w granicach "
        "swoich uprawnień. Klient używa certyfikatów pośrednich, żeby powiązać certyfikat usługi z zaufanym głównym CA.",
        "An intermediate CA gets a certificate signed by a parent authority and can issue certificates within "
        "its permitted scope. The client uses intermediate certificates to link a service certificate to a trusted root.",
        "IETF RFC 5280",
        "https://www.rfc-editor.org/rfc/rfc5280",
        polish_topic="pośredni urząd certyfikacji",
    ),
    Article(
        (
            "łańcuch zaufania",
            "łańcuch certyfikatów",
            "łańcuch certyfikatu",
            "łańcuch tls",
            "certificate chain",
            "tls certificate chain",
            "chain of trust",
        ),
        "Łańcuch certyfikatów łączy certyfikat usługi przez urzędy pośrednie z zaufaną kotwicą. "
        "Klient sprawdza podpisy, daty i ograniczenia ścieżki, a przy TLS również dopasowanie tożsamości usługi.",
        "A certificate chain links a service certificate through intermediate authorities to a configured trust anchor. "
        "The client checks signatures, validity dates and path constraints. In TLS it also checks the service identity.",
        "IETF RFC 5280",
        "https://www.rfc-editor.org/rfc/rfc5280",
        (("IETF RFC 9525", "https://www.rfc-editor.org/rfc/rfc9525"),),
        live_aliases=(
            "łańcuch zaufania",
            "łańcuch certyfikatów",
            "łańcuch certyfikatu",
            "łańcuch tls",
            "certificate chain",
            "tls certificate chain",
            "chain of trust",
        ),
        english_topic="certificate chain",
    ),
    Article(
        (
            "błąd nazwy certyfikatu",
            "niezgodność nazwy certyfikatu",
            "certificate name mismatch",
            "hostname mismatch",
            "subject alternative name",
            "subjectaltname",
        ),
        "Błąd nazwy certyfikatu oznacza, że adres użyty przez klienta nie pasuje do nazwy lub adresu wpisanego "
        "w polu Subject Alternative Name (SAN). Sprawdź dokładny adres w przeglądarce i wpisy SAN w certyfikacie.",
        "A certificate name mismatch means the address used by the client does not match the DNS name or IP "
        "in the certificate's Subject Alternative Name (SAN). Compare the exact browser address with the SAN entries.",
        "IETF RFC 9525",
        "https://www.rfc-editor.org/rfc/rfc9525",
        english_topic="certificate name mismatch",
    ),
    Article(
        (
            "ostrzeżenie o certyfikacie",
            "dlaczego przeglądarka nie ufa certyfikatowi",
            "dlaczego przeglądarka odrzuca certyfikat",
            "certificate warning",
            "why doesn t my browser trust the certificate",
            "why is my browser rejecting the certificate",
        ),
        "Ostrzeżenie może wynikać z niezgodnej nazwy usługi, wygaśnięcia certyfikatu, niewłaściwego czasu na urządzeniu "
        "lub braku zaufanej ścieżki do CA. Sprawdź dokładny komunikat, adres w przeglądarce i datę na urządzeniu. "
        "Jeśli pojawi się ostrzeżenie, wyjaśnij przyczynę przed podaniem hasła lub innych danych.",
        "A warning can come from a service name mismatch, an expired certificate, an incorrect device clock, "
        "or a missing trust path to a CA. Check the exact error, the browser address and the device date. "
        "Resolve the warning before entering a password or other data.",
        "IETF RFC 5280",
        "https://www.rfc-editor.org/rfc/rfc5280",
        (("IETF RFC 9525", "https://www.rfc-editor.org/rfc/rfc9525"),),
        english_topic="certificate warning",
    ),
    Article(
        ("crl", "lista unieważnionych certyfikatów", "certificate revocation list"),
        "CRL to podpisana lista certyfikatów unieważnionych przez upoważnionego wystawcę. "
        "Klient sprawdza, czy lista dotyczy danego certyfikatu, czy jest aktualna i czy zawiera jego numer seryjny.",
        "A CRL is a signed list of certificates revoked by an authorised issuer. "
        "The client checks whether the list applies to the certificate, is current and contains its serial number.",
        "IETF RFC 5280",
        "https://www.rfc-editor.org/rfc/rfc5280",
    ),
    Article(
        (
            "ocsp",
            "online certificate status protocol",
            "sprawdzanie unieważnienia certyfikatu online",
        ),
        "OCSP pozwala sprawdzić status pojedynczego certyfikatu. Upoważniony serwer może odpowiedzieć, "
        "że certyfikat nie figuruje jako unieważniony, jest unieważniony albo ma nieznany status. "
        "Klient nadal sprawdza ważność i łańcuch certyfikatu.",
        "OCSP checks the status of an individual certificate. An authorised responder can report good, revoked or unknown. "
        "The client still checks the certificate's validity and chain.",
        "IETF RFC 6960",
        "https://www.rfc-editor.org/rfc/rfc6960#section-2.2",
    ),
    Article(
        ("passkey", "passkeys", "klucz dostępu", "klucze dostępu", "webauthn"),
        "Klucz dostępu używa pary kryptograficznej. Serwis zapisuje klucz publiczny, a urządzenie "
        "podpisuje wyzwanie kluczem prywatnym. Powiązanie uwierzytelniania z serwisem zapewnia "
        "odporność na phishing. Klucze dostępu mogą być przypisane do urządzenia lub synchronizowane.",
        "A passkey uses a cryptographic key pair. The service stores the public key and the device "
        "signs a challenge with the private key. Binding authentication to the service makes passkeys "
        "phishing-resistant. A passkey can be device-bound or synchronised.",
        "FIDO Alliance",
        "https://fidoalliance.org/passkeys/",
        (("NIST SP 800-63B-4", "https://csrc.nist.gov/pubs/sp/800/63/B/4/final"),),
    ),
    Article(
        (
            "mfa fatigue",
            "push bombing",
            "nieoczekiwane prośby mfa",
            "nieoczekiwaną prośbę mfa",
            "nieoczekiwane powiadomienia mfa",
            "z nieoczekiwaną prośbą mfa",
            "unexpected mfa prompts",
            "unexpected mfa prompt",
        ),
        "Seria nieoczekiwanych próśb MFA może oznaczać próbę przejęcia konta. Odrzuć je i zgłoś "
        "administratorowi. Jeśli widzisz obce logowania, zmień hasło na zaufanym urządzeniu i zakończ "
        "pozostałe sesje. Wybierz klucz dostępu lub klucz bezpieczeństwa. Przy powiadomieniach push "
        "włącz dopasowanie numeru.",
        "Repeated unexpected sign-in approvals can signal an account takeover attempt. Reject and report "
        "the prompts. If you see unfamiliar sign-ins, change your password on a trusted device and revoke "
        "other sessions. Choose a passkey or security key. Enable number matching if you use push prompts.",
        "CISA Implementing Phishing-Resistant MFA",
        "https://www.cisa.gov/sites/default/files/2023-01/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf",
        (
            (
                "FTC Recovering a Hacked Account",
                "https://consumer.ftc.gov/articles/how-recover-your-hacked-email-or-social-media-account",
            ),
        ),
        polish_topic="nieoczekiwane prośby MFA",
        english_topic="unexpected MFA prompts",
    ),
    Article(
        (
            "zasada najmniejszych uprawnień",
            "najmniejsze uprawnienia",
            "least privilege",
            "principle of least privilege",
        ),
        "Nadaj osobie lub usłudze uprawnienia potrzebne do wykonania zadania. Używaj oddzielnego konta "
        "administratora do czynności uprzywilejowanych, ogranicz czas wyjątków i sprawdzaj przyznane dostępy po zmianie roli.",
        "Grant a person or service the permissions needed for the task. Use a separate admin account for "
        "privileged work, time-limit exceptions and review access after role changes.",
        "NIST SP 800-53 Rev. 5, AC-6",
        "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
        english_topic="least privilege",
    ),
    Article(
        (
            "modelowanie zagrożeń",
            "model zagrożeń",
            "threat modeling",
            "threat modelling",
            "threat model",
        ),
        "Opisz system, ważne dane i miejsca, w których dane przekraczają granice zaufania. "
        "Określ możliwe zagrożenia i ich skutki, wybierz zabezpieczenia i sprawdź je w testach. "
        "Wróć do modelu po istotnej zmianie architektury lub po incydencie.",
        "Describe the system, valuable data and where data crosses trust boundaries. Identify possible threats "
        "and impacts, choose mitigations and test them. Revisit the model after a significant design change or incident.",
        "OWASP Threat Modeling Cheat Sheet",
        "https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html",
        english_topic="threat modeling",
    ),
    Article(
        (
            "bezpieczne tworzenie oprogramowania",
            "ssdf",
            "secure software development",
            "secure development",
        ),
        "Włącz bezpieczeństwo do całego cyklu tworzenia oprogramowania. Ustal odpowiedzialność "
        "i wymagania, chroń kod oraz proces wydania, sprawdzaj zmiany przed publikacją i analizuj przyczyny wykrytych podatności.",
        "Integrate security throughout software development. Assign responsibilities and requirements, "
        "protect the code and release process, verify changes before publication and analyse the causes of discovered vulnerabilities.",
        "NIST SP 800-218",
        "https://csrc.nist.gov/pubs/sp/800/218/final",
        english_topic="secure software development",
    ),
    Article(
        (
            "bezpieczeństwo łańcucha dostaw",
            "ryzyko dostawców",
            "supply chain security",
            "software supply chain",
        ),
        "Sprawdź, od kogo pochodzą komponenty, jak powstają aktualizacje i jak dostawcy reagują na podatności. "
        "Utrzymuj listę istotnych zależności i weryfikuj pochodzenie otrzymanych artefaktów przed wdrożeniem.",
        "Check who supplies your components, how updates are produced and how suppliers respond to vulnerabilities. "
        "Maintain a list of important dependencies and verify the provenance of received artifacts before deployment.",
        "NIST SP 800-161 Rev. 1",
        "https://csrc.nist.gov/pubs/sp/800/161/r1/upd1/final",
        english_topic="supply chain security",
    ),
    Article(
        ("sbom", "software bill of materials", "wykaz składników oprogramowania"),
        "SBOM to spis składników oprogramowania dla konkretnego wydania. Pomaga ustalić wersje "
        "komponentów, także zależności pośrednich, i zestawić je z komunikatami o podatnościach. "
        "Sprawdź, czy wykaz dotyczy wersji, której faktycznie używasz.",
        "A software bill of materials (SBOM) lists components for a specific software release. "
        "It helps identify versions, including indirect dependencies, and match them against "
        "security advisories. Check which release the inventory describes.",
        "CISA 2026 SBOM minimum elements",
        "https://content.govdelivery.com/accounts/USDHSCISA/bulletins/422a7eb",
        polish_topic="SBOM",
        english_topic="SBOM",
    ),
    Article(
        ("vex", "vulnerability exploitability exchange", "status podatności vex"),
        "VEX to oświadczenie o tym, czy konkretna podatność dotyczy określonej wersji produktu. "
        "Status może wskazywać, że produkt jest podatny, że podatność go nie dotyczy, że zastosowano "
        "poprawkę albo że analiza trwa. Sprawdź autora oświadczenia, wersję produktu i datę.",
        "A Vulnerability Exploitability eXchange (VEX) statement describes how a particular flaw applies "
        "to a specific product version. It can say the product is affected, unaffected, fixed or under "
        "investigation. Check the author, product version and date before relying on the statement.",
        "CISA VEX minimum requirements",
        "https://www.cisa.gov/sites/default/files/2023-04/minimum-requirements-for-vex-508c.pdf",
        polish_topic="VEX",
        english_topic="VEX",
    ),
    Article(
        ("cve", "identyfikator cve", "cve id", "common vulnerabilities and exposures"),
        "CVE to wspólny identyfikator publicznie opisanej podatności. Użyj go, żeby połączyć informacje "
        "z raportu, komunikatu producenta i wykazu poprawek. Ustal, czy zgłoszenie dotyczy wersji "
        "i konfiguracji używanej w Twoim środowisku.",
        "A CVE ID identifies a publicly disclosed vulnerability across reports and advisories. "
        "Use it to match a finding to the vendor bulletin and available fixes, then compare the affected "
        "versions and conditions with your installation.",
        "CVE Program official CVE List",
        "https://github.com/CVEProject/cvelistV5",
        polish_topic="CVE",
        english_topic="CVE",
    ),
    Article(
        ("cvss", "ocena cvss", "cvss score", "common vulnerability scoring system"),
        "CVSS opisuje techniczną dotkliwość podatności. Wektor CVSS podaje metryki stojące za wynikiem, "
        "między innymi warunki wykorzystania i możliwe skutki. Przy ustalaniu priorytetu uwzględnij też "
        "narażenie konkretnego systemu i znaczenie usługi.",
        "The Common Vulnerability Scoring System (CVSS) describes a vulnerability's technical severity. "
        "The vector records the metrics behind the score, including exploitation conditions and impact. "
        "Prioritization also depends on the system's exposure and the service's importance.",
        "FIRST CVSS v4.0 specification",
        "https://www.first.org/cvss/v4.0/specification-document",
        polish_topic="CVSS",
        english_topic="CVSS",
    ),
    Article(
        ("epss", "ocena epss", "epss score", "exploit prediction scoring system"),
        "EPSS szacuje prawdopodobieństwo wykorzystania opublikowanej podatności w rzeczywistych atakach "
        "w ciągu najbliższych 30 dni. Liczba zmienia się wraz z danymi. Przy wyborze poprawek uwzględnij "
        "także możliwe skutki i to, czy podatny system jest osiągalny.",
        "The Exploit Prediction Scoring System (EPSS) estimates the chance of a published vulnerability "
        "being exploited in the wild in the next 30 days. The estimate changes as signals change. "
        "Consider impact and the affected system's exposure when prioritizing fixes.",
        "FIRST EPSS",
        "https://www.first.org/epss/",
        polish_topic="EPSS",
        english_topic="EPSS",
    ),
    Article(
        ("kev", "cisa kev", "known exploited vulnerabilities", "katalog kev"),
        "Katalog KEV prowadzony przez CISA wymienia podatności, których wykorzystanie potwierdzono "
        "w rzeczywistych atakach. Sprawdź, czy dotyczy to używanej wersji i nadaj priorytet poprawce "
        "lub działaniu ograniczającemu ryzyko, jeśli Twój system jest podatny.",
        "CISA's Known Exploited Vulnerabilities (KEV) catalog lists vulnerabilities with confirmed "
        "exploitation in the wild. Check whether your version is affected, and prioritize the fix "
        "or mitigation for exposed installations.",
        "CISA KEV catalog",
        "https://github.com/cisagov/kev-data",
        polish_topic="katalog KEV",
        english_topic="CISA KEV",
    ),
    Article(
        (
            "dziennik audytu",
            "logi bezpieczeństwa",
            "audit log",
            "security logs",
            "log management",
        ),
        "Dziennik audytu pomaga odtworzyć przebieg zdarzeń. Sprawdź czas, źródło, działanie i wynik, "
        "a potem porównaj wpis z innymi logami i stanem urządzenia. Chroń dziennik przed zmianą i ogranicz dostęp do niego.",
        "An audit log helps reconstruct events. Check the timestamp, source, action and outcome, "
        "then correlate the entry with other logs and device state. Protect logs from modification and restrict access.",
        "NIST SP 800-92",
        "https://csrc.nist.gov/pubs/sp/800/92/final",
        english_topic="audit log",
    ),
    Article(
        (
            "test odtwarzania kopii",
            "test kopii zapasowej",
            "backup testing",
            "restore testing",
            "backup verification",
        ),
        "Test odtwarzania polega na odzyskaniu danych ze wskazanej kopii w odizolowanym środowisku "
        "i sprawdzeniu, czy da się ich użyć. Zapisz datę testu, jego zakres i czas odzyskania. "
        "Przechowuj przynajmniej jedną kopię poza siecią produkcyjną.",
        "A restore test recovers data from a selected backup in an isolated environment and checks that "
        "the data is usable. Record the test date, scope and recovery time. Keep at least one backup outside the production network.",
        "CISA StopRansomware Guide",
        "https://www.cisa.gov/sites/default/files/2025-03/StopRansomware-Guide%20508.pdf",
        english_topic="restore testing",
    ),
    Article(
        ("RPO", "recovery point objective", "cel punktu odtworzenia"),
        "RPO określa, do jakiego momentu trzeba odzyskać dane po awarii. "
        "Cel jednej godziny oznacza, że można zaakceptować utratę najwyżej godziny zmian. "
        "Wiek użytecznej migawki w chwili awarii pozwala ocenić, czy ten cel został osiągnięty.",
        "Recovery point objective (RPO) sets the point in time to which data must be recovered. "
        "A one-hour objective allows up to one hour of lost changes. "
        "Compare the age of a usable snapshot at the time of the outage with that target.",
        "NIST CSRC: Recovery Point Objective",
        "https://csrc.nist.gov/glossary/term/rpo",
        english_topic="RPO",
    ),
    Article(
        ("RTO", "recovery time objective", "cel czasu odtworzenia"),
        "RTO określa, w jakim czasie po awarii trzeba przywrócić usługę do wymaganego poziomu działania. "
        "W próbie odtworzenia zmierz czas od ustalonego początku awarii do potwierdzenia, że usługa znowu spełnia wymagania.",
        "Recovery time objective (RTO) sets how soon a service must return to the required level after an outage. "
        "In a recovery exercise, measure from the agreed start of the outage until service checks confirm that level.",
        "NIST CSRC: Recovery Time Objective",
        "https://csrc.nist.gov/glossary/term/recovery_time_objective",
        english_topic="RTO",
    ),
    Article(
        (
            "zasada 3-2-1",
            "reguła 3-2-1",
            "3-2-1 backup rule",
            "3-2-1 backup strategy",
        ),
        "Zasada 3-2-1 zaleca trzy egzemplarze ważnych danych, w tym dwie kopie zapasowe. "
        "Użyj dwóch rodzajów nośników i przechowuj jedną kopię poza główną lokalizacją. "
        "Sprawdź, czy można ją odtworzyć.",
        "The 3-2-1 rule calls for three copies of important data in total, including two backups. "
        "Use two types of media and keep one copy offsite. Test whether you can restore it.",
        "CISA: Data Backup Options",
        "https://www.cisa.gov/sites/default/files/publications/data_backup_options.pdf",
        english_topic="3-2-1 backup rule",
    ),
    Article(
        (
            "phishing",
            "przed phishingiem",
            "wyłudzanie danych",
            "podejrzana wiadomość",
            "z podejrzaną wiadomością",
            "jak zgłosić phishing",
            "how to report phishing",
            "suspicious email",
        ),
        "Phishing polega na podszywaniu się pod osobę lub instytucję. Uważaj na presję czasu i prośby "
        "o hasła lub płatność. Omiń linki i załączniki. Zweryfikuj nadawcę przez znany numer lub oficjalną "
        "stronę otwartą samodzielnie. Zgłoś wiadomość w poczcie lub do CERT Polska.",
        "Phishing impersonates someone you trust. Watch for urgency and requests for passwords or payment. "
        "Avoid links and attachments. Verify the sender through a known number or by opening the official "
        "site yourself. Use your mail provider's phishing report feature.",
        "CERT Polska",
        "https://wiedza.cert.pl/bezpieczenstwo-osobiste/rozpoznanie-phishingu/",
        (
            (
                "CISA Secure Our World: Phishing",
                "https://www.cisa.gov/sites/default/files/2024-09/Secure-Our-World-Phishing-Tip-Sheet.pdf",
            ),
        ),
    ),
    Article(
        (
            "smishing",
            "phishing przez sms",
            "fałszywy sms o dopłacie do paczki",
            "dostałem sms z dopłatą do paczki",
            "dostałam sms z dopłatą do paczki",
            "text message phishing",
            "fake parcel delivery text",
            "i got a text asking me to pay a delivery fee",
        ),
        "Smishing to próba wyłudzenia przez SMS. Jeśli wiadomość żąda dopłaty, "
        "sprawdź przesyłkę w aplikacji przewoźnika lub na stronie otwartej samodzielnie. "
        "Pomiń link w SMS-ie. Podejrzaną wiadomość z linkiem możesz przekazać w Polsce na 8080.",
        "Smishing is phishing by text message. If a text asks for a delivery fee, "
        "check the shipment in the carrier's app or on its official site. Skip the link "
        "in the message. In Poland, you can forward a suspicious text with a link to 8080.",
        "CERT Polska: Rozpoznawanie phishingu",
        "https://wiedza.cert.pl/bezpieczenstwo-osobiste/rozpoznanie-phishingu/",
        english_topic="smishing",
    ),
    Article(
        (
            "vishing",
            "phishing przez telefon",
            "oszustwo telefoniczne na pracownika banku",
            "dzwonią z banku i każą mi zrobić przelew",
            "bank impersonation call",
            "phone phishing",
            "the bank called and asked me to transfer money",
        ),
        "Vishing to wyłudzenie przez telefon. Wyświetlony numer można podrobić. "
        "Zakończ rozmowę i zadzwoń pod numer z aplikacji banku lub z karty. "
        "Wstrzymaj przelew i zachowaj kody autoryzacji dla siebie. "
        "Jeśli pieniądze już wysłano, od razu zgłoś to bankowi.",
        "Vishing is phishing by phone. Caller ID can be spoofed. Hang up and call "
        "the number in your bank's app or on your card. Pause the transfer and keep "
        "authorization codes to yourself. If you already sent money, contact your bank immediately.",
        "CERT Polska: Fałszywi konsultanci",
        "https://cert.pl/baza-wiedzy/falszywi-konsultanci/",
        (
            (
                "FTC: Unexpected calls about your money",
                "https://consumer.ftc.gov/consumer-alerts/2026/01/how-handle-unexpected-calls-claim-your-money-risk",
            ),
        ),
        english_topic="vishing",
    ),
    Article(
        (
            "oszustwo ze sklonowanym głosem",
            "klonowanie głosu",
            "deepfake głosowy",
            "ktoś brzmi jak mój syn i prosi o pieniądze",
            "voice cloning scam",
            "ai voice scam",
            "voice deepfake",
            "someone sounds like my son and asks for money",
        ),
        "Znajomy głos może być sklonowany przez AI. Jeśli rozmówca prosi o pilny przelew, "
        "rozłącz się i skontaktuj z bliską osobą pod zapisanym wcześniej numerem. "
        "Jeśli się nie dodzwonisz, sprawdź wiadomość u innego członka rodziny. "
        "Wstrzymaj płatność do potwierdzenia prośby.",
        "A familiar voice can be cloned with AI. If the caller asks for an urgent "
        "payment, hang up and call the person on a number you already have. If they "
        "are unavailable, check with another family member. Wait for confirmation before paying.",
        "FTC: Family emergency scams",
        "https://consumer.ftc.gov/articles/scammers-use-fake-emergencies-steal-your-money",
        english_topic="voice cloning scam",
    ),
    Article(
        (
            "ocena podejrzanego logowania",
            "podejrzane logowanie",
            "jak ocenić podejrzane logowanie",
            "co oznacza nieudane logowanie",
            "czy nieudane logowanie oznacza włamanie",
            "suspicious sign in",
            "unfamiliar sign in",
            "what does a failed login mean",
            "does a failed login mean i was hacked",
        ),
        "Nieudana próba oznacza odrzucenie logowania. Możliwe przyczyny to pomyłka, zgadywanie hasła "
        "lub odrzucony drugi składnik. Sprawdź czas, wynik i urządzenie w historii konta. Jeśli udane "
        "logowanie nadal wygląda na obce, zmień hasło, zakończ obce sesje i sprawdź dane odzyskiwania w oficjalnym panelu.",
        "A failed sign-in entry records a rejected attempt. A mistake, password guessing or a rejected "
        "second factor can explain it. Check the time, outcome and device. If a successful sign-in still "
        "looks unfamiliar, use the official account page to change the password, end unfamiliar sessions and review recovery methods.",
        "Microsoft Support: Reviewing sign-in activity",
        "https://support.microsoft.com/en-us/accounts-billing/work-school/view-your-work-or-school-account-sign-in-activity-from-my-sign-ins",
        (
            (
                "FTC: Account recovery",
                "https://consumer.ftc.gov/consumer-alerts/2024/10/email-or-social-media-hacked-heres-what-do",
            ),
        ),
        english_topic="suspicious sign in",
    ),
    Article(
        (
            "podanie danych na fałszywej stronie",
            "po podaniu danych na fałszywej stronie",
            "podałem dane na fałszywej stronie",
            "podałam dane na fałszywej stronie",
            "credential disclosure after phishing",
            "account recovery after phishing",
            *CREDENTIAL_DISCLOSURE_QUESTIONS,
        ),
        "Z zaufanego urządzenia otwórz oficjalną stronę usługi. Na każdym koncie z ujawnionym hasłem ustaw "
        "nowe, unikalne hasło. Zakończ aktywne sesje, sprawdź dane odzyskiwania i włącz dodatkowy składnik "
        "uwierzytelniania. Po utracie dostępu użyj oficjalnej procedury odzyskiwania konta.",
        "Use a trusted device to open the official site. Replace the exposed password with a different one on each "
        "account that used it. End sessions, review recovery details and enable multi-factor authentication. "
        "Use official account recovery if you lost access. Notify your IT team for a work account.",
        "CERT Polska: Phishing targeting email accounts",
        "https://cert.pl/posts/2023/04/phishing-webmail/",
        (
            (
                "FTC: Account recovery",
                "https://consumer.ftc.gov/consumer-alerts/2024/10/email-or-social-media-hacked-heres-what-do",
            ),
        ),
        english_topic="account recovery after phishing",
    ),
    Article(
        (
            "weryfikacja alertu bezpieczeństwa",
            "jak zweryfikować alert anomalii",
            "jak sprawdzić czy alert jest fałszywy",
            "co zrobić po alercie anomalii",
            "security alert triage",
            "how to verify an anomaly alert",
            "how do i verify a security alert",
            "how do i tell if an alert is a false positive",
        ),
        "Zapisz czas, urządzenie i powód alertu. Sprawdź, czy działała aktualizacja lub kopia zapasowa. "
        "Porównaj alert z niezależnym źródłem, np. dziennikiem urządzenia. W GADNET sprawdź Wykrywanie anomalii "
        "i Dziennik audytu. Oceń zakres i wpływ przed uznaniem zdarzenia za incydent lub fałszywy alarm.",
        "Record the time, device and reason for the alert. Check for an expected update or backup at that time. "
        "Compare the alert with an independent source such as the device's logs. In GADNET, review Anomaly "
        "detection and the Audit log. Assess scope and impact before declaring an incident or marking it "
        "as a false positive.",
        "NIST SP 800-61 Rev. 3: Adverse event analysis",
        "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf#page=33",
        english_topic="security alert triage",
    ),
    Article(
        (
            "podejrzenie przejęcia routera",
            "podejrzewam włamanie do routera",
            "co zrobić gdy podejrzewam włamanie do routera",
            "jak sprawdzić czy router został przejęty",
            "suspected router compromise",
            "i think my router was hacked",
            "how do i check if my router was compromised",
        ),
        "Sprawdź z zaufanego urządzenia logowania administratora, ustawienia dostępu zdalnego i DNS. "
        "Porównaj je z oczekiwaną konfiguracją i zachowaj zapisy. Po potwierdzeniu przejęcia ogranicz dostęp "
        "z internetu, jeśli to bezpieczne. Skorzystaj z procedury odzyskiwania producenta lub operatora.",
        "From a trusted device, check administrator activity, remote management and DNS settings. Compare them "
        "with the expected settings and preserve records before changing them. If you confirm a compromise, "
        "restrict internet access when safe and use the vendor's or ISP's official recovery process.",
        "NSA: Compromised Personal Network Indicators and Mitigations",
        "https://www.nsa.gov/Press-Room/Digital-Media-Center/Document-Gallery/igphoto/2002499615/",
        (
            ("NIST SP 800-61 Rev. 3", "https://csrc.nist.gov/pubs/sp/800/61/r3/final"),
            (
                "U.S. Department of Justice: Router DNS remediation",
                "https://www.justice.gov/opa/pr/justice-department-conducts-court-authorized-disruption-dns-hijacking-network-controlled",
            ),
        ),
        english_topic="suspected router compromise",
    ),
    Article(
        (
            "reakcja na incydent",
            "reagowanie na incydent",
            "reagowanie na incydenty",
            "po incydencie bezpieczeństwa",
            "po wykryciu incydentu",
            "gdy podejrzewam włamanie",
            "incident response",
            "suspected compromise",
        ),
        "Zapisz czas i objawy. Porównaj niezależne źródła, by ustalić zakres, i powiadom osobę prowadzącą "
        "reakcję. Ogranicz skutki, np. izolując zagrożone urządzenie, jeśli pozwala na to jego rola. "
        "Zabezpiecz dane przed usunięciem zagrożenia i odtwarzaniem.",
        "Record the time, symptoms and available evidence. Confirm scope using independent sources and notify "
        "the person responsible for response. Choose containment that fits the situation, such as isolating an affected "
        "device when its role permits. Preserve relevant data before removing the threat and starting recovery.",
        "NIST SP 800-61 Rev. 3",
        "https://csrc.nist.gov/pubs/sp/800/61/r3/final",
        english_topic="incident response",
    ),
    Article(
        (
            "zabezpieczenie dowodów",
            "zachowanie dowodów",
            "jak zabezpieczyć dowody",
            "evidence preservation",
            "incident evidence",
            "how to preserve incident evidence",
        ),
        "Zapisz, kto, kiedy i z jakiego źródła zebrał materiał. Zachowaj oryginalne logi i metadane, analizuj "
        "kopie, ogranicz dostęp i udokumentuj każdą przekazaną kopię. Przy formalnym postępowaniu stosuj "
        "procedurę dowodową swojej organizacji i skontaktuj się z osobą prowadzącą incydent.",
        "Record who collected the material, when and from which source. Preserve original logs and metadata, "
        "analyse copies, restrict access and document transfers. For a formal investigation, follow the organization's "
        "evidence-handling process and contact the incident lead.",
        "NIST SP 800-61 Rev. 3",
        "https://csrc.nist.gov/pubs/sp/800/61/r3/final",
        (("NIST SP 800-86", "https://csrc.nist.gov/pubs/sp/800/86/final"),),
        english_topic="evidence preservation",
    ),
    Article(
        (
            "odtwarzanie po incydencie",
            "odzyskiwanie po incydencie",
            "jak odzyskać system po incydencie",
            "incident recovery",
            "recovering from an incident",
        ),
        "Ustal, które usługi trzeba przywrócić najpierw i od czego zależą. Sprawdź integralność kopii i usuń "
        "przyczynę incydentu przed powrotem do produkcji. Po odtworzeniu zweryfikuj dane i działanie usług, "
        "monitoruj ich zachowanie oraz zapisz wnioski do kolejnego przeglądu.",
        "Identify which services must return first and what they depend on. Check backup integrity and address the "
        "cause before putting systems back into production. Verify restored data and services, monitor their behaviour "
        "and record follow-up findings.",
        "NIST SP 800-61 Rev. 3",
        "https://csrc.nist.gov/pubs/sp/800/61/r3/final",
        (("NIST SP 800-184", "https://csrc.nist.gov/pubs/sp/800/184/final"),),
        english_topic="incident recovery",
    ),
    Article(
        (
            "łańcuch skrótów audytu",
            "integralność dziennika audytu",
            "łańcuch skrótów logów",
            "audit hash chain",
            "audit log integrity",
        ),
        "W GADNET kolejne wpisy w łańcuchu zawierają skrót SHA3-256 poprzedniego wpisu. Pierwszy wskazuje "
        "ustalony skrót początkowy. Kontrola odtwarza skróty i sprawdza ich powiązania z zapisanym "
        "skrótem najnowszego wpisu. Zgodność potwierdza "
        "ciągłość badanego odcinka. Brak lub niespójny skrót wymaga sprawdzenia źródła rozbieżności. "
        "Punkt odniesienia zachowany poza audytowanym systemem daje niezależny dowód wcześniejszego stanu.",
        "In GADNET, chained records carry the SHA3-256 digest of the preceding record. The first entry "
        "points to a fixed starting digest. The check recomputes digests and verifies the links against "
        "the stored digest of the newest record. A match "
        "establishes continuity for the checked section. A missing or mismatched digest calls for "
        "investigation. A checkpoint kept outside the audited system provides independent evidence of an earlier state.",
        "NIST FIPS 202",
        "https://csrc.nist.gov/pubs/fips/202/final",
        (
            (
                "NIST SP 800-53 Rev. 5: AU-9",
                "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
            ),
        ),
        live_aliases=("integralność dziennika audytu", "audit log integrity"),
        english_topic="audit hash chain",
    ),
    Article(
        (
            "kolejność logów audytu",
            "indeks czasu audytu",
            "rozbieżność kolejności logów audytu",
            "rozbieżność indeksu audytu",
            "audit log ordering",
            "audit time index",
            "audit index order",
            "audit index order differs",
        ),
        "Indeks czasu w GADNET pomaga znaleźć wpisy według czasu zapisania do indeksu. Łańcuch skrótów "
        "porządkuje wpisy według zapisanych powiązań. Te dwie kolejności mogą się rozminąć. Podczas "
        "analizy sprawdź stan powiązań, czasy i źródła wpisów jako osobne dowody.",
        "The GADNET time index helps find entries by the time they were indexed. Hash links give an "
        "order defined by the recorded predecessor relationships. The two orders can differ. During an "
        "investigation, examine the link checks, timestamps and event sources as separate evidence.",
        "NIST SP 800-53 Rev. 5: AU-8 and AU-9",
        "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
        english_topic="audit log ordering",
    ),
    Article(
        (
            "skrót kryptograficzny",
            "skrótu kryptograficznego",
            "skrót kryptograficzny pliku",
            "cryptographic hash",
            "message digest",
        ),
        "Funkcja skrótu kryptograficznego wylicza z danych krótki skrót o ustalonej długości. "
        "Porównanie z zaufanym skrótem pomaga wykryć zmianę danych. Przy ocenie pochodzenia "
        "danych sprawdza się, skąd pochodzi użyty do porównania skrót.",
        "A cryptographic hash function computes a short, fixed-length digest from the input. "
        "Comparing it with a trusted digest helps detect changes. Assess the origin of the "
        "reference digest when establishing where the data came from.",
        "NIST FIPS 202",
        "https://csrc.nist.gov/pubs/fips/202/final",
        english_topic="cryptographic hash",
    ),
    Article(
        ("podpis cyfrowy", "podpisu cyfrowego", "digital signature"),
        "Podpis cyfrowy powstaje przy użyciu klucza prywatnego. Weryfikacja odpowiednim kluczem publicznym "
        "sprawdza integralność podpisanych danych. Jeśli klucz publiczny wiarygodnie przypisano "
        "podpisującemu, poprawny podpis pozwala także potwierdzić pochodzenie danych.",
        "A digital signature is made with a private key. Verifying it with the corresponding public "
        "key checks the integrity of the signed data. When that public key is reliably bound to the "
        "signer, a valid signature also authenticates the origin of the data.",
        "NIST FIPS 186-5",
        "https://csrc.nist.gov/pubs/fips/186-5/final",
        english_topic="digital signature",
    ),
    Article(
        (
            "ttl w redisie",
            "ttl redis",
            "brak terminu wygaśnięcia w redisie",
            "redis ttl",
            "redis key expiry",
            "redis key expiration",
            "no expiry in redis",
        ),
        "TTL w Redisie to pozostały czas do wygaśnięcia klucza. TTL zwraca sekundy, a PTTL milisekundy. "
        "W obecnych wersjach wynik −1 oznacza klucz bez ustawionego wygaśnięcia, a −2 brak klucza. "
        "W GADNET kolejny zapis do podsumowania ruchu może odnowić jego termin wygaśnięcia.",
        "Redis TTL is the time left until a key expires. TTL returns seconds and PTTL returns milliseconds. "
        "In current versions, −1 means the key has no expiry and −2 means the key is absent. "
        "In GADNET, a later write can refresh a traffic summary's expiry.",
        "Redis: PTTL",
        "https://redis.io/docs/latest/commands/pttl/",
        (("Redis: EXPIRE", "https://redis.io/docs/latest/commands/expire/"),),
        english_topic="Redis TTL",
    ),
    Article(
        (
            "retencja danych",
            "retencji danych",
            "retencja dziennika audytu",
            "data retention",
            "audit record retention",
        ),
        "Retencja to zasady określające, jak długo przechowywać dane i co zrobić po upływie tego okresu. "
        "W GADNET pozostały TTL próbki dotyczy rekordów w bieżącym Redisie. Przy ustalaniu okresu "
        "dostępności danych sprawdza się także zasady dotyczące plików, archiwów i kopii zapasowych.",
        "Retention rules define how long to keep data and what to do when that period ends. "
        "In GADNET, the remaining TTL in a sample applies to records in live Redis. To establish how "
        "long data remains available, also check the rules for files, archives and backups.",
        "NIST SP 800-53 Rev. 5: AU-11",
        "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
        (("Redis: PTTL", "https://redis.io/docs/latest/commands/pttl/"),),
        live_aliases=("retencja danych", "data retention"),
        english_topic="data retention",
    ),
    Article(
        (
            "wskaźniki kompromitacji",
            "oznaki włamania",
            "wskaźnik kompromitacji",
            "ioc",
            "indicators of compromise",
            "indicator of compromise",
        ),
        "Wskaźnik kompromitacji to ślad, który może wskazywać na incydent, np. znany złośliwy skrót pliku "
        "lub połączenie z domeną powiązaną z atakiem. Zweryfikuj czas, źródło i kontekst zdarzenia, a następnie "
        "poszukaj zgodnych obserwacji w logach urządzenia i sieci. Dopasowanie wymaga oceny przed eskalacją.",
        "An indicator of compromise is an observation that can point to an incident, such as a known malicious file "
        "hash or a connection to a domain associated with an attack. Verify time, source and context, then look for "
        "supporting observations in device and network logs. Assess a match before escalating it.",
        "NIST SP 800-61 Rev. 3",
        "https://csrc.nist.gov/pubs/sp/800/61/r3/final",
        english_topic="indicators of compromise",
    ),
    Article(
        (
            "ocena ryzyka",
            "zarządzanie ryzykiem",
            "ryzyko cybernetyczne",
            "cyber risk",
            "risk assessment",
            "cyber risk management",
        ),
        "Wskaż, co chronisz, przed jakimi zagrożeniami i jakie istnieją słabości. Oszacuj prawdopodobieństwo "
        "zdarzenia oraz jego skutki. Ustal priorytet zabezpieczeń, zapisz przyjęte założenia i oceń ryzyko ponownie "
        "po wdrożeniu zabezpieczeń lub znaczącej zmianie systemu.",
        "Identify what you protect, the relevant threats and existing weaknesses. Estimate the likelihood and "
        "impact of an event. Prioritize safeguards, document assumptions and reassess risk after implementing "
        "the safeguards or making a significant system change.",
        "NIST SP 800-30 Rev. 1",
        "https://csrc.nist.gov/pubs/sp/800/30/r1/final",
        english_topic="risk assessment",
    ),
    Article(
        (
            "inwentaryzacja zasobów",
            "ewidencja urządzeń",
            "asset inventory",
            "device inventory",
        ),
        "Ewidencja pomaga ustalić, jakie urządzenia trzeba chronić i kto za nie odpowiada. Zapisuj identyfikator, "
        "właściciela, rolę i status dopuszczenia. Porównuj zapis z aktualnymi obserwacjami, uwzględniając również "
        "sprzęt gościnny, IoT i urządzenia łączące się zdalnie.",
        "An inventory shows which devices need protection and who owns them. Record identity, owner, purpose and "
        "approval status. Compare the inventory with current observations, including guest devices, IoT and "
        "devices connecting remotely.",
        "CIS Controls v8.1: Inventory and Control of Enterprise Assets",
        "https://www.cisecurity.org/controls/inventory-and-control-of-enterprise-assets",
        english_topic="asset inventory",
    ),
    Article(
        ("klasyfikacja danych", "klasyfikowanie danych", "data classification"),
        "Klasyfikacja opisuje wrażliwość danych, np. publiczne, wewnętrzne lub poufne. Określ dla każdej klasy, "
        "kto może uzyskać dostęp, jak dane należy przechowywać i przesyłać oraz kiedy je usuwać. "
        "Przeglądaj klasy po zmianie sposobu wykorzystania danych.",
        "Classification describes data sensitivity, for example public, internal or confidential. Define who may "
        "access each class, how to store and transfer it, and when to dispose of it. Review classifications when "
        "the way you use the data changes.",
        "CIS Controls v8.1: Data Protection",
        "https://www.cisecurity.org/controls/cis-controls-navigator",
        english_topic="data classification",
    ),
    Article(
        (
            "segmentacja sieci",
            "izolacja sieci",
            "network segmentation",
            "network isolation",
        ),
        "Segmentacja wydziela części sieci, np. urządzenia gości i urządzenia IoT. Reguły między segmentami "
        "powinny dopuszczać ruch potrzebny do działania usług i ograniczać pozostały. Sprawdź dozwolone oraz "
        "zabronione kierunki, żeby potwierdzić, że egzekwowanie odpowiada projektowi.",
        "Segmentation divides a network into groups, such as guest and IoT devices. Rules between segments "
        "should allow traffic needed by services and restrict the rest. Test allowed and blocked directions "
        "to confirm that enforcement matches the intended design.",
        "CIS Controls v8.1: Network Infrastructure Management",
        "https://cas.docs.cisecurity.org/en/latest/source/Controls12/#establish-and-maintain-a-secure-network-architecture",
        english_topic="network segmentation",
    ),
    Article(
        (
            "izolacja klientów wi fi",
            "wi fi client isolation",
            "ap isolation",
        ),
        "Izolacja klientów Wi-Fi wyłącza bezpośrednie przekazywanie ramek między klientami tego samego "
        "punktu dostępowego. Most z włączonym trybem hairpin może odesłać ramkę przez port, z którego "
        "przyszła. Na rzeczywistą łączność klientów wpływają także reguły mostu i zapory.",
        "Wi-Fi client isolation disables direct frame forwarding between clients of the same access "
        "point. A bridge with hairpin mode enabled can send a frame back through its ingress port. "
        "Bridge and firewall rules also affect whether the clients can actually communicate.",
        "hostapd driver AP parameters",
        "https://w1.fi/wpa_supplicant/devel/structwpa__driver__ap__params.html",
        (
            (
                "Linux kernel Ethernet bridging",
                "https://docs.kernel.org/networking/bridge.html",
            ),
        ),
        english_topic="Wi-Fi client isolation",
    ),
    Article(
        (
            "bezpieczna konfiguracja",
            "utwardzanie systemu",
            "secure configuration",
            "system hardening",
        ),
        "Ustal bezpieczne ustawienia bazowe, wyłącz zbędne usługi, ogranicz dostęp administracyjny "
        "i dokumentuj wyjątki. Regularnie porównuj działającą konfigurację z bazową i przeglądaj "
        "ją po większych zmianach lub wykryciu podatności.",
        "Set a secure baseline, disable unnecessary services, restrict administrative access and document exceptions. "
        "Compare the running configuration against the baseline regularly and review it after major changes or "
        "when vulnerabilities are discovered.",
        "CIS Controls v8.1: Secure Configuration",
        "https://cas.docs.cisecurity.org/en/latest/source/Controls4/",
        english_topic="secure configuration",
    ),
    Article(
        (
            "zarządzanie poprawkami",
            "aktualizacje bezpieczeństwa",
            "po co instalować aktualizacje bezpieczeństwa",
            "patch management",
            "security updates",
            "why should i install security updates",
        ),
        "Zarządzanie poprawkami obejmuje ustalenie, jakie wersje działają, wybór aktualizacji według ryzyka, "
        "instalację i sprawdzenie wyniku. Priorytet mają systemy narażone na atak i poprawki na już wykorzystywane "
        "podatności. Po aktualizacji sprawdź wersję oraz działanie najważniejszych usług.",
        "Patch management includes identifying deployed versions, prioritizing updates by risk, installing "
        "them and verifying the outcome. Prioritize exposed systems and fixes for vulnerabilities already "
        "being exploited. After updating, check the installed version and verify essential services.",
        "NIST SP 800-40 Rev. 4",
        "https://csrc.nist.gov/pubs/sp/800/40/r4/final",
        english_topic="patch management",
    ),
)
