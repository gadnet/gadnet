from .knowledge_catalog import _GADNET_API, Article

ADMINISTRATOR_ARTICLES = (
    Article(
        (
            "rejestracja klucza administratora przez API",
            "zarejestruj klucz administratora przez API",
            "administrator passkey ceremony",
            "register an administrator passkey through the API",
        ),
        "Rejestracja klucza administratora zaczyna się od opcji WebAuthn, a kończy weryfikacją odpowiedzi przeglądarki przed zapisem klucza. W panelu Klucze bezpieczeństwa wybierz dodanie urządzenia, aby przejść całą rejestrację.",
        "Administrator passkey enrollment starts with WebAuthn options and verifies the browser's response before saving the key. Use Add New Device in Security keys for the browser ceremony.",
        *_GADNET_API,
        english_topic="administrator passkey ceremony",
        coverage_key="admin-passkey-ceremony",
    ),
    Article(
        (
            "unieważnianie klucza dostępu",
            "unieważnij klucz dostępu",
            "passkey revocation",
            "revoke a passkey",
        ),
        "Unieważnienie usuwa wybrany klucz z konta osoby wykonującej operację. W Kluczach bezpieczeństwa sprawdź nazwę urządzenia i potwierdź usunięcie właściwego klucza.",
        "Revocation removes the selected passkey from the caller's account. In Security keys, verify the device name and confirm removal of the intended key.",
        *_GADNET_API,
        english_topic="passkey revocation",
        coverage_key="passkey-revocation",
    ),
    Article(
        (
            "ponowne wczytanie reguł zapory",
            "przeładuj reguły zapory",
            "firewall rules reload",
            "reload the firewall rules",
        ),
        "API administratora odbudowuje reguły zapory z bieżącej konfiguracji stref. Zdarzenie jest zapisywane w dzienniku. Odczyt stanu zapory w asystencie pozwala odrębnie sprawdzić, co działa.",
        "The administrator API rebuilds firewall rules from the current zone configuration and logs the outcome. Use the assistant's firewall health read to check live evidence separately.",
        *_GADNET_API,
        english_topic="firewall rules reload",
        coverage_key="firewall-rules-reload",
    ),
    Article(
        (
            "zmiana reguł routingu",
            "dodaj regułę routingu",
            "usuń regułę routingu",
            "managed routing rule changes",
            "add a policy routing rule",
            "remove a policy routing rule",
        ),
        "API GADNET dodaje regułę wyboru tabeli routingu według priorytetu i selektorów pakietu. Usunięcie wskazuje identyfikator reguły. Odczyt reguł lub podgląd trasy pokaże bieżącą decyzję jądra.",
        "The GADNET API adds a rule that selects a routing table using a priority and packet selectors. Removal takes the rule ID. Read the rules or preview a route to check the kernel's current decision.",
        *_GADNET_API,
        english_topic="managed routing rule changes",
        coverage_key="policy-routing-change",
    ),
    Article(
        (
            "konfiguracja blokady awaryjnej VPN",
            "ustaw blokadę awaryjną VPN",
            "vpn kill switch configuration",
            "configure the VPN kill switch",
        ),
        "API GADNET konfiguruje regułę, tabelę routingu i powiązanie z interfejsem WireGuard. Gdy wybrana ścieżka VPN zniknie, objęty ruch ma zostać zatrzymany. Zapytaj „Czy działa blokada awaryjna VPN?”, aby sprawdzić ustawienia i stan jądra.",
        "The GADNET API configures a rule, routing table and WireGuard interface. When the selected VPN path goes away, covered traffic should stop. Ask “Is the VPN kill switch installed?” to compare settings and kernel evidence.",
        *_GADNET_API,
        english_topic="VPN kill switch configuration",
        coverage_key="vpn-kill-switch-configuration",
    ),
    Article(
        ("konfiguracja FRR", "skonfiguruj FRR", "FRR configuration", "configure FRR"),
        "API GADNET zapisuje ustawienia FRR i stosuje je, gdy usługa jest dostępna. Dotyczy m.in. BGP i OSPF. Zapytaj „Czy działa FRR?”, aby sprawdzić zapisane ustawienia oraz stan usług.",
        "The GADNET API saves FRR settings and applies them when the service is available. These include BGP and OSPF. Ask “Is FRR installed?” to check saved settings and service state.",
        *_GADNET_API,
        english_topic="FRR configuration",
        coverage_key="frr-configuration",
    ),
    Article(
        (
            "zmiana trasy blackhole FRR",
            "dodaj trasę blackhole FRR",
            "FRR blackhole configuration",
            "add an FRR blackhole route",
        ),
        "Trasa blackhole odrzuca ruch do wskazanego prefiksu. API GADNET dodaje taki prefiks w FRR. Status konfiguracji i obecność dokładnej trasy w jądrze możesz sprawdzić osobnym odczytem.",
        "A blackhole route drops traffic to the selected prefix. The GADNET API adds that prefix in FRR. Use the status query to compare the saved prefix with the exact installed kernel route.",
        *_GADNET_API,
        english_topic="FRR blackhole configuration",
        coverage_key="frr-blackhole-configuration",
    ),
    Article(
        (
            "testowy alert anomalii",
            "utwórz testowy alert anomalii",
            "synthetic anomaly alert",
            "generate a test anomaly alert",
        ),
        "Generator testowego alertu działa w trybie debugowania. Syntetyczne zdarzenie trafia do obsługi alertów detektora. Na wdrożonym routerze możesz odczytać bieżące alerty w sekcji Aktywne zdarzenia.",
        "The test alert generator requires debug mode. A synthetic event goes through the detector's alert processing. Use Active alerts to view current alerts on a deployed router.",
        *_GADNET_API,
        english_topic="synthetic anomaly alert",
        coverage_key="debug-anomaly-alert",
    ),
    Article(
        (
            "odzyskiwanie urządzeń z pierwszej konfiguracji",
            "odzyskaj urządzenia sprzed rejestracji administratora",
            "pre-admin device recovery",
            "recover pre-admin devices",
        ),
        "Odzyskiwanie w API dotyczy urządzeń z pierwszej konfiguracji, które pozostały w izolacji bez powiązania z certyfikatem. Podgląd kandydatów pomaga sprawdzić zakres przed przeniesieniem ich do wybranej strefy.",
        "API recovery applies to devices left isolated during initial setup without a certificate binding. Review the candidate preview before migrating them to the selected zone.",
        *_GADNET_API,
        english_topic="pre-admin device recovery",
        coverage_key="pre-admin-device-recovery",
    ),
    Article(
        (
            "ustawienia sprawdzania mostów",
            "wybierz mosty do monitorowania",
            "bridge health check settings",
            "choose bridges for health monitoring",
        ),
        "API administratora zapisuje wybór mostów monitorowanych przez kontrolę zdrowia. Router uwzględnia obsługiwane mosty. Odczyt ustawień kontroli pozwala sprawdzić zapisany wybór oraz wynik ostatniego sprawdzenia.",
        "The administrator API saves the bridges selected for health monitoring and filters them to supported bridges. Use the health check settings read to check the saved selection and the latest result.",
        *_GADNET_API,
        english_topic="bridge health check settings",
        coverage_key="bridge-health-check-settings",
    ),
    Article(
        (
            "restart portu ethernet",
            "zrestartuj port ethernet",
            "wired port restart",
            "restart a wired port",
        ),
        "Restart portu przewodowego w API GADNET dotyczy włączonego adaptera i wymaga świeżego potwierdzenia tożsamości administratora. "
        "Operacja chwilowo przerywa ruch na tym łączu. Stan portu sprawdzisz przez bieżącą diagnostykę.",
        "The GADNET API can restart an enabled wired adapter after fresh administrator proof. "
        "The operation briefly interrupts traffic on that link. Use live port diagnostics to check the link state.",
        *_GADNET_API,
        english_topic="wired port restart",
        coverage_key="wired-port-restart",
    ),
    Article(
        (
            "kolejność resolverów dns",
            "zmień kolejność resolverów dns",
            "jak zmienić kolejność serwerów dns",
            "dns resolver order",
            "reorder dns resolvers",
            "how do i change dns resolver order",
        ),
        "API GADNET zapisuje priorytety według kolejności podanych identyfikatorów. "
        "W panelu Filtrowanie domen → Nadrzędny DNS możesz zmienić priorytet pojedynczego serwera. "
        "Zapytaj „Pokaż nadrzędne serwery DNS”, aby sprawdzić zapisaną kolejność.",
        "The GADNET API saves priorities in the order of the supplied resolver IDs. "
        "In Domain filtering → Upstream DNS, you can edit the priority of one server. "
        "Ask “Show upstream DNS resolvers” for the saved order.",
        *_GADNET_API,
        english_topic="DNS resolver order",
        coverage_key="dns-resolver-reorder",
    ),
    Article(
        (
            "test wyzwalacza dns",
            "przetestuj wyzwalacz dns",
            "zasymuluj wyzwalacz warunkowy dns",
            "dns trigger test",
            "test a conditional dns trigger",
            "simulate a conditional dns trigger",
        ),
        "Test w API GADNET sprawdza istniejącą regułę warunkową. Może uruchomić ochronę lub przedłużyć jej działanie. "
        "Zapytaj „Pokaż aktywne timery reguł warunkowych DNS”, aby odczytać bieżące aktywacje.",
        "The GADNET API test checks an existing conditional rule and can activate protection or extend its timer. "
        "Ask “Show active conditional DNS activations” to read the current activations.",
        *_GADNET_API,
        english_topic="DNS trigger test",
        coverage_key="dns-trigger-test",
    ),
    Article(
        (
            "edycja źródeł kategorii dns",
            "dodaj źródło kategorii dns",
            "edytuj źródło kategorii dns",
            "usuń źródło kategorii dns",
            "dns category source management",
            "add a dns category source",
            "edit a dns category source",
            "remove a dns category source",
        ),
        "Źródło kategorii dostarcza domeny dla jednej kategorii zasad DNS. API GADNET dodaje źródło, "
        "zmienia jego ustawienia lub usuwa wpis i zapisaną listę domen. Ogólne listy są w panelu Źródła. "
        "Zapytaj „Pokaż źródła kategorii DNS”, aby odczytać wpisy.",
        "A category feed supplies domains for one DNS policy category. The GADNET API adds feeds, changes their settings, "
        "or deletes the entry and its stored domains. The Sources panel manages general lists. "
        "Ask “Show DNS category sources” for the saved entries.",
        *_GADNET_API,
        english_topic="DNS category source management",
        coverage_key="dns-category-source-management",
    ),
    Article(
        (
            "odświeżanie źródeł kategorii dns",
            "odśwież źródło kategorii dns",
            "odśwież kategorię dns",
            "dns category refresh",
            "refresh a dns category source",
            "refresh a dns category",
        ),
        "API GADNET pobiera ponownie jedno źródło lub wszystkie włączone źródła wybranej kategorii. "
        "Po udanym pobraniu router ponownie stosuje zasady. Przycisk odświeżania w widoku kategorii przeładowuje wyświetlane dane.",
        "The GADNET API fetches one feed again or all enabled feeds in a category. "
        "A successful refresh triggers policy reapplication. The refresh button in the category view reloads displayed data.",
        *_GADNET_API,
        english_topic="DNS category refresh",
        coverage_key="dns-category-refresh",
    ),
    Article(
        (
            "synchronizacja harmonogramu dns",
            "zsynchronizuj harmonogram dns",
            "dns refresh schedule sync",
            "sync the dns refresh schedule",
        ),
        "Synchronizacja w API GADNET uzgadnia zadania z włączonymi ogólnymi źródłami filtra DNS. "
        "Dodaje brakujące zadania, aktualizuje ich odstępy i usuwa zadania nieaktywnych źródeł.",
        "The GADNET API sync reconciles jobs with enabled general DNS filter sources. "
        "It adds missing jobs, updates their intervals and removes jobs for inactive sources.",
        *_GADNET_API,
        english_topic="DNS refresh schedule sync",
        coverage_key="dns-refresh-schedule-sync",
    ),
    Article(
        (
            "zbiorcze pozycje urządzeń na mapie",
            "przenieś kilka urządzeń na mapie",
            "bulk device positions",
            "move several devices on the network map",
        ),
        "API GADNET zapisuje pozycje kilku urządzeń na mapie w jednej operacji. "
        "Pozycje określają układ widoku. W panelu Mapa sieci przeciągnij pojedyncze urządzenie lub użyj automatycznego rozmieszczenia.",
        "The GADNET API saves several device positions on the map in one operation. "
        "Positions control the layout. In Network map, drag one device or use automatic arrangement.",
        *_GADNET_API,
        english_topic="bulk device positions",
        coverage_key="network-map-bulk-positions",
    ),
    Article(
        (
            "kolejność reguł połączeń",
            "zmień kolejność reguł połączeń",
            "connection rule order",
            "reorder connection rules",
        ),
        "API GADNET zmienia zapisaną kolejność reguł mapy. Wybrana reguła zamienia priorytet z sąsiadem w górę lub w dół. "
        "Zapytaj o historię reguły połączeń, podając jej identyfikator, aby sprawdzić zapisane zmiany.",
        "The GADNET API changes the saved map rule order. A selected rule swaps priority with its neighbor above or below. "
        "Ask for connection rule history with the rule ID to check recorded changes.",
        *_GADNET_API,
        english_topic="connection rule order",
        coverage_key="network-map-rule-reorder",
    ),
    Article(
        (
            "wymuszone wykrywanie topologii",
            "wykryj ponownie topologię sieci",
            "forced topology discovery",
            "rediscover the network topology",
        ),
        "Wymuszenie w API GADNET odświeża pamięć topologii i uruchamia aktywne wykrywanie. Limit to jedna próba na minutę na administratora. "
        "Przycisk odświeżania Mapy sieci pobiera bieżący widok.",
        "Forced discovery in the GADNET API invalidates cached topology and starts active discovery. "
        "The limit is one attempt per minute per administrator. The Network map refresh button reloads the current view.",
        *_GADNET_API,
        english_topic="forced topology discovery",
        coverage_key="network-map-forced-discovery",
    ),
    Article(
        (
            "cel kopii poza routerem",
            "ustaw cel kopii poza routerem",
            "offsite backup destination setup",
            "configure an offsite backup destination",
        ),
        "API GADNET zapisuje adres docelowy SSH lub S3 w rekordzie panelu. Harmonogram korzysta z konfiguracji systemowej. "
        "Zapytaj „Czy mam skonfigurowaną kopię poza routerem?”, aby porównać oba źródła ustawień.",
        "The GADNET API saves the SSH or S3 destination in the panel record. Scheduled backups use system configuration. "
        "Ask “Are offsite backup destinations configured?” to compare both settings sources.",
        *_GADNET_API,
        english_topic="offsite backup destination setup",
        coverage_key="offsite-backup-destination",
    ),
    Article(
        (
            "tworzenie pakietu odzyskiwania",
            "utwórz pakiet odzyskiwania routera",
            "recovery bundle generation",
            "generate a router recovery bundle",
        ),
        "API GADNET pobiera z działającego routera pakiet odzyskiwania zaszyfrowany GPG. "
        "Wymaga potwierdzenia uprawnienia do eksportu kluczy i działającego mechanizmu kopii. "
        "Wprowadź frazę wyłącznie w funkcji eksportu. Panel Odzyskiwanie służy do potwierdzenia przechowania kopii.",
        "The GADNET API can download a GPG-encrypted recovery bundle from the router. "
        "It requires key export proof and a working backup pipeline. Enter the passphrase only in the export flow. "
        "Use Recovery to record that the bundle is stored.",
        *_GADNET_API,
        english_topic="recovery bundle generation",
        coverage_key="recovery-bundle-generation",
    ),
    Article(
        (
            "przesyłanie bazy geoip",
            "wgraj bazę geoip",
            "geoip database upload",
            "upload a geoip database",
        ),
        "API GADNET przyjmuje bazę GeoIP w formacie MMDB i przeładowuje ją po zapisie. "
        "Korzystaj z pliku od zaufanego wydawcy. Import listy krajów z CSV to osobna funkcja blokowania krajów.",
        "The GADNET API accepts an MMDB GeoIP database and reloads it after saving. "
        "Use a file from a trusted publisher. Country blocking has a separate CSV import for country lists.",
        *_GADNET_API,
        english_topic="GeoIP database upload",
        coverage_key="geoip-database-upload",
    ),
    Article(
        (
            "usuwanie historii przepływów",
            "usuń historię przepływów",
            "forensic flow history deletion",
            "delete forensic flow history",
        ),
        "Usunięcie historii przepływów w API GADNET trwale usuwa wszystkie rekordy trybu dochodzeniowego i ich indeksy. "
        "Wymaga świeżego potwierdzenia WebAuthn i wyraźnej zgody na usunięcie. Widok w panelu służy do odczytu.",
        "The GADNET API permanently removes all forensic flow records and their indexes. "
        "This requires fresh WebAuthn proof and explicit deletion confirmation. The panel view queries records.",
        *_GADNET_API,
        english_topic="forensic flow history deletion",
        coverage_key="forensic-flow-history-deletion",
    ),
    Article(
        (
            "rejestracja klucza dostępu",
            "jak dodać klucz dostępu",
            "passkey enrollment",
            "how do i add a passkey",
        ),
        "Nowy klucz dostępu zarejestruj w panelu Klucze bezpieczeństwa, wybierając dodanie urządzenia. "
        "Potwierdź, że to Ty, a przeglądarka przeprowadzi rejestrację WebAuthn. Dawne API bezpośredniego dodawania odrzuca rejestracje.",
        "To add a passkey, open Security keys and choose Add New Device. Confirm it is you, then the browser runs WebAuthn enrollment. "
        "The old direct-add API rejects registrations.",
        *_GADNET_API,
        english_topic="passkey enrollment",
        coverage_key="passkey-enrollment",
    ),
)
