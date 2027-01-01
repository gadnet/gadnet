<div align="center">

<img src="router/api/static/images/gadnet-logo.png" alt="GADNET" width="96" height="96">

# GADNET — Router sieciowy Zero Trust

**Router sieciowy Zero Trust dla Raspberry Pi 5 oparty na systemie Alpine Linux 3.24 i czystym `nftables`, zaprojektowany w podejściu local-first z dwujęzycznym panelem PWA (Home Hub i tryb ekspercki).**

[English](README.md) | **Polski**

![Wersja](https://img.shields.io/badge/version-0.1.86%20(Beta)-0ea5e9)
![Platforma](https://img.shields.io/badge/platform-Raspberry%20Pi%205%20%7C%20Alpine%203.24-1e293b)
![Firewall](https://img.shields.io/badge/firewall-pure%20nftables-16a34a)
![Interfejs](https://img.shields.io/badge/UI-EN%20%2F%20PL%20PWA-6366f1)
![Licencja](https://img.shields.io/badge/license-AGPL--3.0--only%20(core)-f59e0b)

[Czym jest GADNET?](#czym-jest-gadnet) ·
[Jak działa GADNET?](#jak-działa-gadnet) ·
[Najważniejsze zalety](#najważniejsze-zalety) ·
[Etap rozwoju i mapa drogowa](#etap-rozwoju-i-mapa-drogowa) ·
[Jak zacząć?](#jak-zacząć) ·
[Panel administracyjny](#panel-administracyjny) ·
[Dokumentacja](#dokumentacja) ·
[Licencja](#licencja)

<br><br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/screenshots/home-hub-green-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/screenshots/home-hub-green-light.png">
  <img src="docs/images/screenshots/home-hub-green-dark.png" alt="GADNET Home Hub z żywym kameleonem stanu" width="92%">
</picture>

<br>
<sub><em>Pulpit Home Hub automatycznie dopasowuje się do jasnego lub ciemnego motywu GitHub. Zrzuty ekranu prezentują syntetyczne dane demonstracyjne (angielska wersja interfejsu).</em></sub>

</div>

---

## Czym jest GADNET?

**GADNET** to **router sieciowy Zero Trust** zaprojektowany z myślą o komputerze **Raspberry Pi 5 (4 GB / 8 GB)** oraz systemie **Alpine Linux 3.24**. Działa w architekturze bezdyskowej, w której zmiany konfiguracyjne i stan systemu są utrwalane w nakładce `lbu` (overlay).

Architektura projektu wyraźnie rozdziela **warstwę danych** od **płaszczyzny sterowania**:

- **Warstwa danych (data plane):** jądro Linuxa z czystym firewallem **`nftables`** (`inet gadnet`, `bridge gadnet_br`, `arp gadnet_arp`) odpowiada za przekazywanie pakietów, izolację stref, ochronę przed podszywaniem się pod adresy oraz NAT. Dzięki temu ruch sieciowy jest obsługiwany z prędkością jądra, bez udziału Pythona.
- **Płaszczyzna sterowania (control plane):** jeden proces roboczy (single-worker) oparty na **Pythonie 3.14 i FastAPI 0.137.1** współpracuje z bazą **Redis 8** oraz udostępnia responsywny panel administracyjny **PWA (Vanilla JS)** pod adresem **`https://admin.gadnet.lan`**.

GADNET powstaje dla **domów, rodzin, seniorów oraz mikrofirm i biur SOHO**, które potrzebują ścisłej izolacji urządzeń, przejrzystych reguł ochrony i nowoczesnej kryptografii, a jednocześnie nie chcą uzależniać się od obowiązkowego konta w chmurze producenta.

> **Przejrzystość podejścia local-first:** konfiguracja sieci, profile urządzeń, polityki bezpieczeństwa oraz dzienniki audytu są przechowywane lokalnie na routerze i nie wymagają konta w chmurze. Router **nie** jest jednak całkowicie odcięty od internetu — nawiązuje połączenia zewnętrzne na potrzeby szyfrowanych zapytań DNS (DoT), sprawdzania podpisanych aktualizacji i instalatorów (`updates.gadnet.pl`, gdzie wysyłany jest numer seryjny certyfikatu urządzenia oraz jego adres IP), pobierania list blokowania i źródeł danych o zagrożeniach, a także opcjonalnych usług włączanych ręcznie przez administratora (kopii zapasowych SSH/S3 poza urządzeniem, wychodzącego przekaźnika `browser-relay` czy przekaźników federacji routerów).

---

## Jak działa GADNET?

```mermaid
flowchart LR
    WAN["Internet (WAN)"] <--> NFT["Jądro Linuxa nftables (inet gadnet / bridge / arp)"]

    subgraph ZONES["Strefy bezpieczeństwa (domyślna odmowa)"]
        ADMIN["admin (Zarządzanie)"]
        ISOL["isolation (Kwarantanna)"]
        TRUST["trusted (Zaufane urządzenia)"]
        GUEST["guest (Tylko internet)"]
        IOT["iot (Smart home)"]
    end

    NFT <--> ZONES

    subgraph DNS["Warstwa filtrowania DNS"]
        DM["dnsmasq"] --> UB["Unbound (RPZ + blokada obejść)"]
        UB --> DOT["Szyfrowane serwery nadrzędne DoT"]
    end

    ZONES --> DNS

    subgraph CTRL["Płaszczyzna sterowania (1 proces roboczy)"]
        API["FastAPI 0.137.1 + Redis 8 + PWA"]
        HUB["Home Hub i panel ekspercki"]
        PKI["Wewnętrzne PKI / EST / SCEP"]
        DET["Detekcja, C2 i anomalie ML"]
        GW["Bramka przeglądarki (:8446) / TURN (:3478)"]
    end

    API --- NFT
    API --- DNS
    API --- HUB
    API --- PKI
    API --- DET
    API --- GW

    GW -. "opcjonalne połączenie wychodzące" .-> EXT["browser-relay / Federacja routerów / wp-agent"]
```

### 1. Izolacja stref z domyślną odmową (`nftables`)

Każde nieznane urządzenie, które połączy się z siecią, trafia najpierw do strefy **`isolation`** bez dostępu do internetu i innych urządzeń lokalnych. Dostęp zyskuje dopiero wtedy, gdy administrator zatwierdzi je i przypisze do właściwej strefy. Pięć wbudowanych stref tworzy stanową macierz firewalla działającą na czystym `nftables`:

| Strefa | Tryb płaski (`192.168.1.0/24` na `br-lan`) | Tryb VLAN 802.1Q | VLAN ID | Przeznaczenie |
|---|---|---|---|---|
| `admin` | `192.168.1.2–192.168.1.10` | `192.168.5.0/24` | `5` | Administracja routerem (port `8443`) |
| `isolation` | `192.168.1.200–192.168.1.250` | `192.168.10.0/24` | `99` | Kwarantanna dla nowych lub niezatwierdzonych urządzeń |
| `trusted` | `192.168.1.11–192.168.1.50` | `192.168.20.0/24` | `10` | Zatwierdzone urządzenia osobiste i domowe |
| `guest` | `192.168.1.51–192.168.1.100` | `192.168.25.0/24` | `20` | Dostęp wyłącznie do internetu, z izolacją od innych stref |
| `iot` | `192.168.1.101–192.168.1.150` | `192.168.30.0/24` | `30` | Urządzenia smart home oddzielone od komputerów i telefonów |

W **trybie płaskim (flat)** wszystkie strefy współdzielą podsieć `192.168.1.0/24` na mostku `br-lan`, lecz mają osobne zakresy adresów IP, włączoną izolację klientów na punkcie dostępowym Wi-Fi oraz ścisłe powiązanie adresu MAC z przydzielonym adresem IP. W **trybie VLAN 802.1Q** każda strefa otrzymuje własną podsieć `/24` i oddzielny mostek przeznaczony do pracy z przełącznikiem zarządzanym.

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/network-map.png" alt="Interaktywna mapa sieci ze strefami i podłączonymi urządzeniami">
      <br><sub><strong>Mapa sieci</strong> — interaktywna topologia pogrupowana według stref Zero Trust</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/zones.png" alt="Menedżer stref z podsieciami VLAN i macierzą dostępu">
      <br><sub><strong>Menedżer stref</strong> — podsieci VLAN, QoS i macierz dostępu między strefami</sub>
    </td>
  </tr>
</table>

### 2. Identyfikacja urządzeń, ochrona przed spoofingiem i warstwa DNS

- **Wieloaspektowa identyfikacja urządzeń:** w trybie płaskim GADNET **nie** polega wyłącznie na samym adresie MAC. Ruch każdego urządzenia jest powiązany z parą `(adres MAC, przydzielony adres IP)` (`MAC_IP_PINNING`), a urządzenia objęte kwarantanną są dodatkowo natychmiast blokowane na podstawie adresu MAC (`GADNET_ISOLATION`). Pasywne **rozpoznawanie sygnatur DHCP (fingerprinting, RFC 2132 opcje 55/60)** (`ISOLATION_FINGERPRINT_ENABLED` oraz `NETMAP_BLOCK_FOLLOW_FINGERPRINT`) wykrywa sytuacje, w których urządzenie zmienia lub losuje adres MAC, aby obejść izolację albo regułę blokady, i automatycznie ponownie nakłada te ograniczenia. Sama sygnatura DHCP nigdy nie nadaje jednak uprawnień dostępu, ponieważ można ją podrobić — w takim przypadku router może co najwyżej zaproponować administratorowi połączenie nowego adresu MAC z istniejącym urządzeniem. Urządzenia zarządzane i uwierzytelniane można dodatkowo powiązać z **certyfikatami klienta (mTLS)** oraz **sygnaturami zachowania i ruchu TLS (JA3/JA4)**.
- **Ochrona przed ręcznym ustawieniem adresu IP (spoofingiem):** pakiety pochodzące z adresu IP, który nie został przydzielony przez serwer DHCP routera (na przykład gdy użytkownik wpisze adres ręcznie w ustawieniach urządzenia), są natychmiast odrzucane przez firewall. Zdarzenie trafia do dziennika audytu jako `ip_spoof` i wywołuje alert dla administratora.
- **Wymuszona warstwa filtrowania DNS:** ruch na porcie 53 kierowany do zewnętrznych resolverów jest przechwytywany i obsługiwany przez lokalny serwer DNS routera (`dnsmasq` → `Unbound`). Publiczne serwery DoH, DoT i DoQ, które mogłyby posłużyć do ominięcia polityk filtrowania, są blokowane zarówno po adresach IP, jak i po nazwach hostów — domyślnie obejmuje to także mechanizm automatycznego włączania DoH w przeglądarce Firefox (domena testowa `use-application-dns.net`) oraz usługę iCloud Private Relay.
- **Szyfrowany DNS:** zapytania wychodzące do internetu są wysyłane przez szyfrowane serwery nadrzędne DNS-over-TLS (DoT), a dodatkowo router może udostępniać lokalne nasłuchiwacze DoH i DoQ dla urządzeń w sieci.

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/dns-filter.png" alt="Filtrowanie domen ze statystykami zapytań i udziałem blokad">
      <br><sub><strong>Filtrowanie domen</strong> — statystyki DNS, listy blokad oraz reguły DoH/DoT/DoQ</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/connection-rules.png" alt="Reguły połączeń między urządzeniami w sieci lokalnej">
      <br><sub><strong>Reguły połączeń</strong> — jawne wyjątki, blokady i logowanie ruchu między urządzeniami LAN</sub>
    </td>
  </tr>
</table>

### 3. Dwuetapowe pierwsze uruchomienie i logowanie bez hasła

- **Etap 1 (brak skonfigurowanego administratora):** system automatycznie rozszerza partycję główną na całą pojemność karty SD, uruchamia lokalny konfigurator HDMI GUI lub konsolowy (wybór języka, strefy czasowej i parametrów sieci), generuje wewnętrzne urzędy certyfikacji Root CA oraz Intermediate CA, a następnie otwiera tymczasową sieć Setup AP i portal wdrożeniowy w sieci LAN.
- **Etap 2 (administrator jest już utworzony):** system zabezpiecza dostęp do panelu administracyjnego pod adresem **`https://admin.gadnet.lan`** za pomocą **kluczy dostępu WebAuthn/FIDO2 (passkeys)** na komputerach i kompatybilnych telefonach albo za pomocą **certyfikatu klienta i kodu PIN**. Jednocześnie wyłącza tymczasową sondę certyfikatów używaną podczas instalacji oraz aktywuje pełne polityki izolacji strefowej.

### 4. Ochrona domu, przeglądarki i urządzeń smart home

- **Polityki przypisane do ról i urządzeń:** administrator może konfigurować filtrowanie kategorii DNS, wymuszanie SafeSearch, harmonogramy dostępu do internetu oraz reguły `AIAccessPolicy` oddzielnie dla stref, konkretnych urządzeń, użytkowników i ról domowych.
- **Sparowana aplikacja `GADNET Browser` (Windows / Android):** łączy się z lokalną bramką TLS CONNECT routera (`:8446`) oraz przekaźnikiem TURN (`:3478`) z użyciem klucza passkey, tokenu DPoP oraz certyfikatu klienta domownika. Dzięki temu możliwe jest filtrowanie słów kluczowych na stronach, stosowanie reguł dla konkretnych kanałów i twórców w serwisie YouTube oraz kontrolowanie funkcji AI w wyszukiwarkach. Na wybranym urządzeniu można wymusić korzystanie wyłącznie z tej ścieżki poprzez włączenie trybu firewalla **`GADNET Browser only` (`browser_only`)**.
- **Tarcza antyfraudowa bankowości:** po skonfigurowaniu domen banków oraz wskazanych komunikatorów lub aplikacji zdalnego dostępu router blokuje te aplikacje na danym urządzeniu w momencie wykrycia połączenia ze stroną banku (co może przerwać trwające połączenie w komunikatorze) i wysyła alert, jeśli powiadomienia są włączone. Sparowana aplikacja Android `GADNET Browser` (wyłącznie po wyrażeniu świadomej zgody) przekazuje dodatkowo informację o tym, czy trwa połączenie telefoniczne, ale nigdy nie przesyła numeru telefonu. *Ograniczenia:* funkcja nie obejmuje ruchu po danych komórkowych poza przekaźnikiem, nieznanych lub nieskonfigurowanych aplikacji oraz nie weryfikuje autentyczności głosu rozmówcy.
- **Smart home, drukowanie i kamery:** kontrolowany **reflektor mDNS** między strefami oraz **proxy drukowania IPP** pozwalają wykrywać urządzenia i drukować z jednej strefy na drukarce w innej bez znoszenia izolacji całej sieci. Osobny moduł służy do kontrolowanego udostępniania kamer IP.

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/home-hub-zones.png" alt="Tablica stref w Home Hub porządkująca urządzenia domowe">
      <br><sub><strong>Dom i Strefy</strong> — czytelny podział urządzeń według stref i właścicieli</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/browser-install.png" alt="Panel parowania przeglądarki GADNET Browser z kodem QR i odciskiem CA">
      <br><sub><strong>GADNET Browser</strong> — parowanie kodem QR z weryfikacją odcisku Root CA</sub>
    </td>
  </tr>
</table>

### 5. Monitorowanie, gotowość postkwantowa i federacja

- **Wielowarstwowa detekcja zagrożeń i audyt:** system łączy reguły deterministyczne, wykrywanie komunikacji C2 w DNS (beaconing), nienadzorowany model uczenia maszynowego `IsolationForest` (który uczy się normalnego zachowania urządzeń i wykrywa anomalie), obserwację odcisków TLS JA3/JA4 oraz nazw SNI, widok kierunków ruchu (Traffic Destinations) oparty na mechanizmie `conntrack`, a także dziennik audytu zabezpieczony łańcuchem skrótów (hash-chain).
- **Wewnętrzne PKI i automatyczne wydawanie certyfikatów:** router prowadzi własne Root CA i Intermediate CA, obsługuje sprawdzanie odwołań (CRL/OCSP), udostępnia serwer **EST zgodny z RFC 7030** (`:8447`) oraz wspiera wstępne rejestrowanie certyfikatów przez **SCEP**.
- **Kryptografia postkwantowa (PQC):** hybrydowy protokół TLS 1.3 (`X25519MLKEM768` / `SecP256r1MLKEM768`) chroni obsługiwane połączenia z usługami routera, a podpisy **`SLH-DSA-128s`** zabezpieczają manifesty aktualizacji OTA. *Ograniczenie:* połączenia z bankami i zewnętrznymi stronami internetowymi nadal negocjują TLS bezpośrednio między przeglądarką użytkownika a serwerem docelowym.
- **Federacja routerów i dostęp zdalny:** zaufane routery GADNET potwierdzają swoją tożsamość za pomocą hybrydowych kluczy **Ed25519 + ML-DSA-65** (paszporty flotowe dla członków i gości oraz bieżące listy odwołań CRL). Mogą też udostępniać sobie wybrane usługi HTTP, HTTPS, WebSocket, TCP, UDP i TURN przez przekaźnik — w tym poprzez proxy Split-TLS dla hostów WWW — bez otwierania portów na interfejsie WAN. Opcjonalna usługa **`browser-relay`** daje sparowanej przeglądarce `GADNET Browser` zdalny dostęp do wybranych usług lokalnych (połączenie jest szyfrowane end-to-end w TLS 1.3 i przypięte do Root CA routera, natomiast sam przekaźnik nadal przetwarza metadane: tożsamość certyfikatu urządzenia, adres IP, stan kanału i rozmiary ramek). Opcjonalny agent **`wp-agent`** pozwala monitorować zdalne instalacje WordPress przez połączenie mTLS i przekaźnik.

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/anomaly-detection.png" alt="Detekcja anomalii ML IsolationForest i aktywne alerty">
      <br><sub><strong>Detekcja anomalii</strong> — alerty regułowe i nienadzorowany model ML <code>IsolationForest</code></sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/pqc-status.png" alt="Status kryptografii postkwantowej z hybrydowymi handshake TLS 1.3 ML-KEM">
      <br><sub><strong>Status PQC</strong> — bieżąca telemetria hybrydowego TLS 1.3 (<code>X25519MLKEM768</code>)</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/federation.png" alt="Mapa połączeń federacji routerów między zaufanymi partnerami">
      <br><sub><strong>Federacja routerów</strong> — paszporty flotowe i prywatne współdzielone usługi</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/traffic-destinations.png" alt="Kierunki ruchu z podsumowaniem wolumenu danych">
      <br><sub><strong>Kierunki ruchu</strong> — statystyki wysłanych i pobranych danych z <code>conntrack</code></sub>
    </td>
  </tr>
</table>

### 6. Prywatne serwisy bez publicznego adresu

GADNET pozwala udostępnić dysk NAS, wewnętrzny panel, kamerę lub własną aplikację wybranym osobom i lokalizacjom partnerskim **bez wystawiania ich do internetu**:

| Sposób | Kto się łączy | Jak |
|---|---|---|
| **Zdalny dostęp do LAN** | domownicy ze sparowaną przeglądarką `GADNET Browser` | jedno wskazane urządzenie i jeden port TCP na zgodę (aplikacje w telefonie wybrane przez administratora mogą dostać do 7 dodatkowych portów tego urządzenia), odblokowanie kluczem dostępu (passkey), bez dostępu do całej podsieci |
| **Federacja routerów** | urządzenia za innymi zaufanymi routerami GADNET, ze stref, które administrator partnera dopuścił na swoim routerze | usługi HTTP/HTTPS, WebSocket, TCP, UDP lub TURN; ten sam lokalny adres można udostępnić niezależnie wielu zaufanym routerom — każdy dostaje własną podpisaną ofertę, osobny sekret przekaźnika i własne zasady dostępu |

#### Przykład: firma udostępnia klientom CRM lub intranet

CRM działa na serwerze w biurze firmy i nie ma publicznego adresu. Firma oraz jej klienci A i B mają routery GADNET.

1. Administratorzy sprawdzają nawzajem swoje routery, odczytując odciski kluczy, na przykład przez telefon.
2. Administrator firmy przypisuje usługę do adresu IP serwera CRM, dodaje ją do zasad klienta A i klienta B, a potem wysyła każdemu osobną podpisaną ofertę.
3. Administrator każdego klienta wczytuje ofertę, zatwierdza nazwę i wybiera, które z jego stref mogą korzystać z CRM, na przykład `trusted`.
4. Pracownik klienta A otwiera adres podobny do `https://0123456789ab.crm.firma.lan` i loguje się do CRM jak zwykle. Przedrostek pochodzi z klucza routera firmy. Inne urządzenia w firmie pozostają niedostępne.
5. Po zakończeniu współpracy z klientem A firma zawiesza jego router. Klient A od razu traci dostęp, a klient B pracuje dalej.

Każdy router pilnuje swojej strony:

- **Router firmy** decyduje, który partner może korzystać z której usługi. Nie zna sieci klienta: widzi router partnera, a nie jego strefy i urządzenia.
- **Router klienta** decyduje, kto po stronie klienta może korzystać z usługi, i przepuszcza tylko strefy wybrane przez swojego administratora. Urządzenie pozostaje w strefie przypisanej przez administratora i samo się nie przełączy, a ruch z ręcznie wpisanego adresu jest odrzucany.

Tak samo działa intranet, portal z dokumentacją lub system zamówień.

#### Przykład: domowy dysk NAS na wyjeździe

Administrator wskazuje dysk NAS, jego port HTTPS i osobę, która może go otworzyć. Ta osoba jeden raz, w domu, paruje `GADNET Browser` i przygotowuje zdalny dostęp. Później, na przykład w hotelu, potwierdza się kluczem dostępu i otwiera NAS. Kamery, drukarka i panel routera pozostają niedostępne.

**Dlaczego to ważne:** narzędzia do automatycznych ataków, takie jak [ARTEX](https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign), masowe skanery i botnety zaczynają od znalezienia czegoś dostępnego z sieci: subdomeny, otwartego portu albo strony logowania ze znaną luką. Serwis udostępniony wyłącznie w ten sposób nie daje im takiego punktu zaczepienia:

- **Brak otwartego portu WAN i publicznego wpisu DNS dla serwisu.** Router sam nawiązuje połączenie *wychodzące* do przekaźnika, a router partnera publikuje nazwę tylko w swoim lokalnym DNS.
- **Najpierw tożsamość, potem aplikacja.** Routery w federacji potwierdzają sobie tożsamość podpisami Ed25519 + ML-DSA-65, a domownicy używają klucza dostępu (passkey) razem z kluczem sparowanej aplikacji. Wcześniej do serwisu nie trafia żaden ruch.
- **Jeden serwis, a nie cała sieć.** Samo zaufanie do routera niczego nie otwiera. Każdy serwis udostępnia się osobno wybranym partnerom na ich własnych zasadach, a stref `admin` i `isolation` nie można udostępnić.
- **Odcięcie jednego partnera bez wpływu na pozostałych.** Usunięcie usługi z zasad jednego partnera zamyka jego połączenia z tą usługą. Zawieszenie partnera, cofnięcie zaufania albo wczytanie listy CRL, która unieważnia paszport flotowy, z którym został zaufany, zamyka wszystkie jego połączenia i usuwa też jego sekret z przekaźnika. Pozostałe zaufane routery korzystające z tej samej usługi działają dalej.

> **Czego to nie zapewnia:** takie udostępnianie zmniejsza powierzchnię ataku, ale nie daje pełnej odporności. Sam przekaźnik ma publiczny adres i widzi metadane połączeń, choć nie ich treść. Przejęte urządzenie w dopuszczonej strefie nadal może zaatakować serwis, dlatego aplikację trzeba aktualizować i zostawić w niej włączone logowanie. Serwis wystawiony dodatkowo przez przekierowanie portu lub publiczny serwer nadal można tam skanować. W wersji `0.1.86` federacja wymaga trybu VLAN 802.1Q na obu routerach; tryb płaski jest obsługiwany od następnego wydania. Federacja jest w wersji beta i czeka na próbę między dwoma fizycznymi routerami. Zobacz federację routerów i zdalny dostęp do LAN.

---

## Najważniejsze zalety

- **Rzeczywisty model Zero Trust z domyślną odmową:** wymuszanie reguł przez `nftables` w jądrze Linuxa, automatyczna kwarantanna nieznanych urządzeń, powiązanie `(adres MAC, przydzielony adres IP)` wspierane przez sygnatury DHCP oraz izolacja klientów Wi-Fi skutecznie ograniczają ryzyko ruchu bocznego w sieci.
- **Prywatność w modelu local-first:** polityki, profile urządzeń i logi audytu pozostają na Twoim sprzęcie bez wymaganego konta w chmurze, a zakres połączeń wychodzących jest jasno udokumentowany.
- **Home Hub oraz tryb ekspercki (EN i PL):** czytelny pulpit dzienny z podpowiedziami dla rodzin i osób nietechnicznych współistnieje z pełnym panelem eksperckim podzielonym na sześć sekcji. Interfejs działa po polsku i angielsku, obsługuje motyw jasny i ciemny oraz jest przystosowany do urządzeń mobilnych jako PWA.
- **Nowoczesna kryptografia gotowa na erę kwantową:** logowanie za pomocą kluczy dostępu WebAuthn/FIDO2, wewnętrzne PKI z serwerem EST, hybrydowy PQ TLS 1.3 na nasłuchiwaczach routera, manifesty OTA podpisywane algorytmem `SLH-DSA-128s`, federacja routerów oparta na Ed25519 + ML-DSA-65, szyfrowanie danych zapisanych na urządzeniu (AES-256-GCM), hashowanie Argon2id oraz wyprowadzanie kluczy HKDF-SHA-256.
- **Praktyczne funkcje dla domu i mikrofirmy:** spójne polityki DNS, SafeSearch, dostępu do narzędzi AI i reguł dla twórców działają obok konfigurowalnej tarczy antyfraudowej dla bankowości, kontrolowanego reflektora mDNS oraz proxy drukowania między izolowanymi strefami.
- **Odporność systemu i bezpieczeństwo łańcucha dostaw:** bezdyskową nakładkę Alpine `lbu` zapisuje się atomowo, podpisane aktualizacje OTA obejmują zarówno kod aplikacji, jak i pakiety Pythona oraz Alpine (z możliwością automatycznego wycofania w razie błędu), a kopie zapasowe SSH/S3 poza urządzeniem monitorują terminowość testów odtwarzania. Wydania generują dokumenty SBOM w formacie CycloneDX 1.6 i przechodzą kontrolę podatności CVE przy użyciu narzędzia Grype. Zasady zgłaszania luk opisuje polityka zgodna z CRA ([SECURITY.md](SECURITY.md)).

> **Uczciwy zakres i kompromisy:** GADNET jest projektowany dla segmentu **domowego i SOHO (klasa ~1 GbE na Raspberry Pi 5)**, a nie jako wielogigabitowy sprzętowy firewall klasy korporacyjnej. Płaszczyzna sterowania celowo działa w trybie **jednego procesu roboczego (`workers: 1`)**, aby zagwarantować spójną, atomową inicjalizację sekretów, PKI i stanu oraz poprawne zliczanie limitów żądań. Samo przekazywanie pakietów odbywa się w jądrze Linuxa, a nie w procesie Pythona.

---

## Etap rozwoju i mapa drogowa

- **Bieżąca linia wydań:** **`0.1.86`** (**aktywna beta**, etap przed wydaniem `1.0` — oznaczona jako `Development Status :: 4 - Beta` w pliku [config/pyproject.toml](config/pyproject.toml))
- **Główny stos technologiczny:** Alpine Linux `3.24` (`aarch64`), Python `3.14` (w obrazie routera) / `3.11+` (środowisko deweloperskie), FastAPI `0.137.1`, Pydantic `2.13.4`, Redis 8, czyste `nftables`
- **Publiczne udostępnienie źródeł:** kod źródłowy rdzenia routera jest już teraz dołączany do każdego obrazu i każdej paczki OTA na licencji AGPL-3.0-only (do pobrania spod `/static/licenses/gadnet/core-source.tar.gz`, zob. [SOURCE.md](SOURCE.md)). Te same źródła są publikowane pod adresem <https://github.com/gadnet/gadnet>, po jednym commicie na wydanie.

| Zaimplementowane w serii `0.1.x` | W trakcie testów beta i walidacji sprzętowej | Planowane na mapie drogowej |
|---|---|---|
| Pięciostrefowy firewall oparty na czystym `nftables`, tryby płaski i VLAN 802.1Q, `MAC_IP_PINNING` wspierane sygnaturami DHCP oraz warstwa filtrowania DNS z blokadą obejść (DoT na wyjściu, lokalne DoH/DoQ) | Interoperacyjność trybu IPv6 `routed-pd` (DHCPv6 IA_NA/IA_PD oraz ULA/SLAAC/RDNSS) z różnymi dostawcami internetu, routerami CPE i fizycznymi klientami | Publiczne wydanie źródeł `1.0` oraz zdalny potok CI/CD automatycznie uruchamiający hooki pre-commit, testy pokrycia, generowanie SBOM i podpisywanie wydań ([CONTRIBUTING.md](CONTRIBUTING.md)) |
| Dwuetapowe pierwsze uruchomienie (lokalny konfigurator HDMI GUI i konsolowy) oraz rejestracja administratora za pomocą kluczy passkey WebAuthn/FIDO2 lub certyfikatu | Testy interoperacyjności podpisanych odpowiedzi dla opcji `DNS_FRONT_DNSSEC_VALIDATION` na docelowym sprzęcie | Koordynacja wielorouterowej sieci kratowej (mesh) opartej na WireGuard |
| Pulpit Home Hub i ekspercki panel administracyjny PWA (wersje EN i PL, motyw jasny i ciemny, responsywny układ) | Lokalny asystent tekstowo-głosowy (`Whisper` + `Piper` z jawnym potwierdzeniem każdej zmiany) — funkcja wspomagająca codzienną administrację w fazie beta, oczekująca na pełną walidację obciążenia i uwierzytelniania na sprzęcie; nie stanowi samodzielnej gwarancji bezpieczeństwa | Natywna obsługa opcji 37 CAPPORT w komunikatach RA dla IPv6 (ścieżka z `radvd`) |
| Wewnętrzne PKI (Root/Intermediate CA, CRL/OCSP), serwer EST zgodny z RFC 7030 oraz wstępny zapis urządzeń przez SCEP | Dedykowana konfiguracja zarządzanego VLAN-u dla przełączników oraz pozostałe przypadki brzegowe zarządzania LAN | Faza B modułu bezpiecznej komunikacji postkwantowej (pqc-posture.md) |
| Hybrydowy PQ TLS 1.3 (`X25519MLKEM768` / `SecP256r1MLKEM768`) na nasłuchiwaczach routera oraz aktualizacje OTA podpisywane `SLH-DSA-128s` z mechanizmem rollback (obejmujące także pakiety Pythona i Alpine) | | Podpisywanie dokumentów SBOM narzędziem `cosign` oraz dalsze przygotowanie wdrożeń pilotażowych i sprzętowych |
| Polityki DNS, AI i dostępu do internetu; sparowana aplikacja `GADNET Browser` (bramka `:8446`, TURN `:3478`, reguły twórców, słów kluczowych i tarcza antyfraudowa bankowości); opcjonalny `browser-relay` | | |
| Nienadzorowana detekcja anomalii ML (`IsolationForest`), wykrywanie beaconów C2 w DNS, obserwacja odcisków TLS JA3/JA4 i nazw SNI, widok Traffic Destinations, dziennik audytu z hash-chain oraz narzędzia do obsługi praw podmiotów danych (DSAR) | | |
| Hybrydowa federacja routerów Ed25519 + ML-DSA-65 (floty, paszporty, bieżące listy CRL, proxy Split-TLS) oraz zdalni agenci monitorujący WordPress (`wp-agent`) | | |
| Generowanie SBOM-ów CycloneDX 1.6 oraz kontrola podatności CVE przed publikacją wydania za pomocą Grype | | |

---

## Jak zacząć?

### Wymagania sprzętowe

- **Raspberry Pi 5** (zalecane 4 GB lub 8 GB pamięci RAM)
- **Karta microSD:** zalecana karta o pojemności co najmniej 32 GB klasy A2 (absolutne minimum to 16 GB; obraz o rozmiarze 12 GB automatycznie rozszerza partycję główną przy pierwszym uruchomieniu, a partycja rozruchowa 4 GB mieści nakładki, logi i lokalne kopie zapasowe)
- **Wbudowany port Gigabit Ethernet** (pełni rolę portu WAN)
- **Adapter USB–Ethernet — wymagany** (pełni rolę portu LAN `eth1`, ponieważ pojedynczy wbudowany port nie może jednocześnie obsługiwać WAN i LAN)
- **Opcjonalnie:** przełącznik zarządzany 802.1Q, jeśli planujesz używać trybu VLAN, oraz zewnętrzna karta Wi-Fi zgodna z `mac80211`, jeśli potrzebujesz WPA3-SAE po stronie punktu dostępowego lub kanałów DFS w paśmie 5 GHz (wbudowany układ radiowy RPi5 CYW43455 działa w trybie WPA2 bez obsługi SAE i DFS po stronie AP)

### Wymagania dla komputera budującego obraz

- **System Linux** (Ubuntu 22.04+, Debian 12+ lub Alpine Linux; budowanie obrazu oraz wgrywanie na kartę przez `usbipd` działają również w środowisku WSL pod Windows — szczegóły znajdziesz w [scripts/deployment/README.md](scripts/deployment/README.md))
- Docker uruchamiający kontenery `linux/arm64`. Na komputerze x86 włącz je raz: `docker run --privileged --rm tonistiigi/binfmt --install arm64`
- Uprawnienia administratora (`sudo`), co najmniej 40 GB wolnego miejsca na dysku oraz narzędzia wymienione w [scripts/deployment/README.md](scripts/deployment/README.md)

### Opcja 1: Pobranie gotowego obrazu

Każde [wydanie](https://github.com/gadnet/gadnet/releases) zawiera obraz `gadnet-<wersja>-rpi5.img.xz`, wyłącznie dla **Raspberry Pi 5**. GitHub ogranicza plik do 2 GiB, dlatego większy obraz jest podzielony na części `.part1`, `.part2` i kolejne.

1. **Połącz części** (pomiń, jeśli obraz jest jednym plikiem), w folderze z pobranymi plikami:
   ```bash
   cat gadnet-0.1.86-rpi5.img.xz.part* > gadnet-0.1.86-rpi5.img.xz      # Linux, macOS
   ```
   ```bat
   copy /b gadnet-0.1.86-rpi5.img.xz.part1+gadnet-0.1.86-rpi5.img.xz.part2 gadnet-0.1.86-rpi5.img.xz
   ```
   Drugie polecenie jest dla Wiersza polecenia Windows. Dopisz `.part3`, jeśli taka część istnieje.

2. **Sprawdź pobrane pliki.** `SHA256SUMS` zawiera sumy wszystkich plików, a `SHA256SUMS.slhdsa.sig` potwierdza, że lista pochodzi od GADNET (wymaga OpenSSL 3.5 lub nowszego):
   ```bash
   sha256sum -c --ignore-missing SHA256SUMS
   openssl pkeyutl -verify -pubin -inkey release-public-key-slhdsa.pem \
       -rawin -in SHA256SUMS -sigfile SHA256SUMS.slhdsa.sig
   ```
   Porównaj klucz z plikiem [config/release-public-key-slhdsa.pem](config/release-public-key-slhdsa.pem) i odciskiem na <https://updates.gadnet.pl/keys>. Nie używaj pliku, który nie przeszedł obu testów.

3. **Zapisz obraz na karcie** programem Raspberry Pi Imager (*Użyj innego obrazu*, bez personalizacji systemu) albo balenaEtcher. Zawartość karty zostanie usunięta.

4. Przejdź do kroku 3 w opcji 2: uruchom router i dokończ konfigurację.

> **Zanim na nim polegasz:** to wersja beta. Osoba z klawiaturą i monitorem przy routerze może zalogować się jako `root` bez hasła, dopóki nie ustawisz go poleceniem `passwd`. SSH jest domyślnie wyłączone i nigdy nie wpuszcza konta `root`.

#### Aktualizacje i kod dostępu

`updates.gadnet.pl` udostępnia podpisane aktualizacje i listy blokad zarejestrowanym routerom. W panelu otwórz **Ustawienia → Aktualizacje systemu**, wpisz **kod dostępu** otrzymany od GADNET (napisz na **michal@gadnet.pl**) i wybierz **Połącz z serwerem aktualizacji**. Bez kodu router działa, ale nie dostaje aktualizacji, dopóki rejestracja nie zostanie zatwierdzona ręcznie. Możesz też zapisać na karcie obraz nowszego wydania.

### Opcja 2: Zbudowanie i wgranie obrazu na kartę SD

1. **Sklonuj repozytorium i uruchom skrypt budujący obraz:**
   ```bash
   git clone https://github.com/gadnet/gadnet.git
   cd gadnet
   sudo bash image/build-alpine-image.sh
   ```
   Żaden klucz GADNET nie jest potrzebny. Przy pierwszym uruchomieniu skrypt pobiera modele głosu (około 1,5 GB, sprawdzane sumami SHA-256) i kompiluje lokalne silniki AI, więc zajmuje to od 20 do 60 minut. Bez klucza podpisującego obraz powstaje, ale nie jest podpisany ani publikowany.

   Interaktywny etap wgrywania obsługuje zarówno czystą instalację, jak i aktualizację istniejącej karty GADNET z zachowaniem dotychczasowej konfiguracji.

2. **Ręczne wgranie obrazu (jeśli nie korzystasz z interaktywnego instalatora):**
   ```bash
   gzip -dc scripts/deployment/build/gadnet-alpine-rpi5.img.gz | sudo dd bs=4M of=/dev/sdX status=progress conv=fsync
   ```

3. **Uruchom Raspberry Pi 5** i odczekaj około 10–15 minut, aż system automatycznie zakończy pierwszy etap konfiguracji (możesz też skorzystać z lokalnego konfiguratora HDMI GUI lub konsolowego).

4. **Zakończ konfigurację początkową i otwórz panel:**
   - Połącz się z siecią Setup AP albo przewodową siecią LAN, zainstaluj certyfikat Root CA i utwórz konto administratora.
   - Ekran startowy / portal: `http://gadnet.lan`
   - Panel administracyjny: **`https://admin.gadnet.lan`**

### Opcja 3: Lokalny podgląd pulpitu (bez Raspberry Pi)

```bash
pip install -r requirements-dev.txt
python dev/dashboard-preview/preview_server.py --lang pl   # lub --lang en
```

Otwórz w przeglądarce adres `http://127.0.0.1:8767/admin`. Podgląd renderuje rzeczywisty szablon pulpitu na przykładowych danych demonstracyjnych. Wprowadzanie realnych zmian w sieci oraz podgląd żywego ruchu wymagają uruchomienia na routerze.

### Opcja 4: Lokalny serwer deweloperski i walidacja drzewa źródeł

```bash
pip install -r requirements-dev.txt
bash dev/scripts/start_gadnet.sh
bash dev/scripts/validate-source-tree.sh
```

> **Wymaganie jednego procesu roboczego:** GADNET musi działać z dokładnie **1 procesem roboczym** (`workers: 1` w [config/app.yaml](config/app.yaml) albo flaga `--workers 1`). Uruchomienie wielu procesów prowadzi do błędów wyścigu podczas generowania sekretów, tworzenia certyfikatów, zapisu plików oraz zliczania limitów żądań.

---

## Panel administracyjny

Panel dostępny pod adresem **`https://admin.gadnet.lan`** zawiera prowadzący użytkownika pulpit **Home Hub** (widok domyślny) oraz tryb **ekspercki** podzielony na sześć rozwijanych sekcji nawigacji. Interfejs jest dostępny po polsku i angielsku, oferuje motyw **ciemny** (domyślny) i **jasny**, a także wybór gęstości układu (`comfortable`, `compact`, `dense`). Na ekranach komputerowych pasek boczny można zwinąć do paska ikon, natomiast poniżej szerokości `768 px` otwiera się on jako menu wysuwane. Aplikacja PWA udostępnia stronę awaryjną na wypadek braku połączenia, lecz nie pozwala administrować routerem offline.

Szczegóły logowania opisują poradniki: klucze dostępu administratora (passkeys) oraz instalacja certyfikatu klienta.

### Żywy wskaźnik stanu: Kameleon

W pulpicie **Home Hub** kameleon na bieżąco odzwierciedla stan routera — zmienia kolor razem z kropką statusu i od razu wyjaśnia powód prostym językiem:

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/home-hub-green-dark.png" alt="Zielony kameleon w stanie Wszystko w porządku z opisem kolorów">
      <br><sub><strong>Zielony — Wszystko w porządku</strong> · Sieć działa prawidłowo, brak spraw do decyzji</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/home-hub-turquoise.png" alt="Turkusowy kameleon w stanie Nowe powiadomienie">
      <br><sub><strong>Turkusowy — Nowe powiadomienie</strong> · Informacja warta uwagi</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/home-hub-amber.png" alt="Żółty kameleon w stanie Wymaga uwagi">
      <br><sub><strong>Żółty — Wymaga uwagi</strong> · Urządzenia lub prośby czekające na zatwierdzenie</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/home-hub-red.png" alt="Czerwony kameleon w stanie Zagrożenie lub awaria">
      <br><sub><strong>Czerwony — Zagrożenie lub awaria</strong> · Problem z zaporą lub łączem z podpowiedzią naprawy</sub>
    </td>
  </tr>
</table>

<details>
<summary><strong>Więcej zrzutów ekranu: Ustawienia centralne, porty sieciowe, urządzenia i PKI</strong></summary>

<br>

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/settings-general.png" alt="Ustawienia ogólne z sekcjami System Power i Maintenance and health">
      <br><sub><strong>Ustawienia — Ogólne</strong> · Bezpieczne zasilanie, watchdog, backupy i zdrowie systemu</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/settings-security.png" alt="Ustawienia bezpieczeństwa z dostępem SSH wyłącznie na klucze">
      <br><sub><strong>Ustawienia — Bezpieczeństwo</strong> · Dostęp SSH tylko na klucze, odcisk hosta i limity</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/settings-geoblock.png" alt="Zakładka Geo-blocking z regułami krajów i licznikami pakietów">
      <br><sub><strong>Ustawienia — Blokada krajów</strong> · Kierunkowe blokowanie i liczniki firewalla</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/network-ports.png" alt="Widok portów sieciowych z fizycznym schematem gniazd">
      <br><sub><strong>Porty sieciowe</strong> · Role portów Ethernet, konfiguracja WAN i przełączniki</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/devices.png" alt="Lista urządzeń ze strefami i filtrami statusu">
      <br><sub><strong>Urządzenia</strong> · Inwentarz, właściciele, powiązania MAC/IP i kwarantanna</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/images/screenshots/certificates.png" alt="Zarządzanie certyfikatami Root CA i Intermediate CA">
      <br><sub><strong>Certyfikaty (PKI)</strong> · Wewnętrzne Root/Intermediate CA i monitoring ważności</sub>
    </td>
  </tr>
</table>

</details>

### Nawigacja (6 sekcji)

| Sekcja | Strony |
|---|---|
| **Przegląd (Overview)** | Pulpit (Dashboard), Mapa sieci (Network Map), Ustawienia (Settings), Wtyczki (Plugins) |
| **Sieć (Network)** | Zdalny dostęp i DDNS, Urządzenia, Strefy, Porty sieciowe, Konfiguracja Wi-Fi, Smart home / mDNS, Kamery, Drukowanie |
| **Ochrona (Protection)** | Reguły połączeń, Filtrowanie domen, Dostęp do AI, Dostęp do internetu |
| **Monitorowanie (Monitoring)** | Kierunki ruchu (Traffic Destinations), Detekcja anomalii, Obserwacja SNI, Aktywność i audyt |
| **Ludzie i dostęp (People & Access)** | Użytkownicy, Role, Sesje, Polityki sesji, Poświadczenia (WebAuthn), Wiadomości i alerty, Wdrożenie domowników *(otwiera się w nowej karcie)* |
| **Bezpieczeństwo systemu (System Security)** | Dostęp sieciowy API, Prawa podmiotów danych (DSAR), Certyfikaty, Serwer EST, Tożsamość routera i floty, Status PQC, Odzyskiwanie i depozyt (Recovery & Escrow) |

### Główne źródła interfejsu

| Element | Źródło |
|---|---|
| Szkielet strony i ładowanie zasobów | [base.html](router/api/templates/base.html) |
| Pasek boczny i współdzielone okna dialogowe | [admin_header.html](router/api/templates/partials/admin_header.html) |
| Pulpit główny | [admin_dashboard.html](router/api/templates/admin_dashboard.html), [dashboard_home.html](router/api/templates/partials/dashboard_home.html) |
| Tokeny wyglądu i układ paska bocznego | [design-system.css](router/api/static/css/design-system.css), [admin-header.css](router/api/static/css/admin-header.css) |
| Wygląd pulpitu domowego | [dashboard-home.css](router/api/static/css/dashboard-home.css) |
| Motywy, gęstość i nawigacja | [theme-manager.js](router/api/static/js/theme-manager.js), [density-manager.js](router/api/static/js/density-manager.js), [admin-router.js](router/api/static/js/admin-router.js) |

---

<details>
<summary><strong>Zakres techniczny i znane zastrzeżenia</strong></summary>

- **IEEE 802.1Q VID 0 i VLAN 1:** identyfikator VID 0 służy wyłącznie do tagowania priorytetu i nie stanowi konfigurowalnej sieci VLAN. Na wejściu portu mostka tag ten jest usuwany przed oceną polityk L2/L3 z zachowaniem priorytetu PCP 0–7, a zagnieżdżone tagi są odrzucane jeszcze przed normalizacją. VLAN 1 jest poprawny dla skonfigurowanego, tagowanego portu WAN. W konfiguracji stref GADNET rezerwuje VLAN 1 na potrzeby natywnego zarządzania LAN i przełącznikiem jako politykę produktu. Sama rezerwacja nie izoluje jednak interfejsu zarządzania przełącznika od klientów podłączonych do domyślnych portów VLAN 1 — w tym celu nadal konieczne są dedykowany VLAN zarządzający oraz odpowiednie ograniczenia po stronie switcha.
- **Klasyfikacja urządzeń i aplikowanie zmian stref:** dane z DHCP, nazwy hostów, prefiksy OUI oraz wyniki skanowania pełnią wyłącznie rolę pomocniczą i nigdy same nie nadają uprawnień strefowych. Zatwierdzenie urządzenia bez certyfikatu (na przykład drukarki lub czujnika) na podstawie adresu MAC i miejsca podłączenia nie jest kryptograficznym dowodem jego tożsamości. Niejednoznaczna sygnatura systemu Linux pozostaje oznaczona jako nieznana, zamiast być automatycznie klasyfikowana jako serwer. Zmiany stref zapisują wynik zastosowania w rekordzie urządzenia; komunikat potwierdzający zastosowanie konfiguracji oznacza wyłącznie zakończenie kroków po stronie routera, a nie weryfikację łączności klienta czy izolacji na przełączniku. Przerwane zmiany oparte na adresie MAC są ponawiane przez okresowy uzgadniacz IP z trwałej kolejki (maksymalnie pięć prób z rosnącym opóźnieniem), dopóki dane przypisanie pozostaje aktualne. Odwołanie certyfikatu również trafia do kolejki ponowień w przypadku nieudanego czyszczenia reguł sieciowych, a panel odróżnia samo odwołanie od oczekującego usunięcia reguł. Zmiana adresu IP między strefami nie może zachować stałego uprawnienia z poprzedniej strefy.
- **IPv6:** system obsługuje lokalne adresy ULA, SLAAC, RDNSS oraz dedykowanego klienta DHCPv6 IA_NA/IA_PD po ustawieniu `IPV6_ENABLED=true` i `IPV6_MODE=routed-pd`. Łącza VLAN otrzymują osobne prefiksy `/64`, natomiast łącza płaskie współdzielą jeden prefiks `/64` i zachowują rozdział strefowy na podstawie tożsamości MAC. Podczas renumeracji wszystkie wciąż ważne prefiksy (w tym wygasające — *deprecated*) pozostają w politykach firewalla i DNS, komunikaty RA wycofują prefiksy wygasłe, a DNS korzysta ze stabilnego adresu link-local. Wdrożenia produkcyjne, interoperacyjność z dostawcami ISP i urządzeniami CPE oraz testy na fizycznych klientach wymagają dalszej walidacji.
- **DNSSEC:** walidacja podpisów DNS odbywa się w resolverze nadrzędnym. Lokalna warstwa filtrowania DNS domyślnie nie ustawia flagi `AD`, dlatego nie przekazuje klientom LAN potwierdzenia DNSSEC end-to-end. Włączenie opcji `DNS_FRONT_DNSSEC_VALIDATION` uruchamia dodatkowy walidator w trybie permisywnym, który wymaga jeszcze testów interoperacyjności flag `AD`/`CD`/`DO` oraz podpisanych odpowiedzi na docelowym sprzęcie.
- **CAPPORT i SCEP:** automatyczne wykrywanie portalu CAPPORT jest domyślnie wyłączone do czasu ustawienia `CAPTIVE_PORTAL_API_TRUSTED=true`, które potwierdza, że docelowi klienci ufają certyfikatowi API (na etapie pierwszej konfiguracji wymagana jest dodatkowo opcja `SETUP_DHCP_CAPTIVE_API=true`). Usługa SCEP obsługuje wyłącznie wstępną rejestrację CMS kluczy CSR przechowywanych przez urządzenie za pomocą jednorazowego wyzwania powiązanego z administratorem (transport RSA, żądania CSR oparte na RSA lub EC). Odnowienia, gwarancje sprzętowego przechowywania kluczy ani atestacja sprzętowa nie są obecnie deklarowane.
- **Refleksja NAT:** obsługuje skonfigurowane przekierowania IPv4 oraz jednoznaczne, aktywne mapowania SNAT dla ruchu TCP i UDP na bieżącym łączu WAN, identyfikowane na podstawie zewnętrznego adresu i portu źródłowego. Dynamiczne mapowania są uzgadniane ze zrzutów tabeli `conntrack` (domyślnie raz na sekundę); w razie niejednoznaczności lub błędu odczytu refleksja jest wycofywana.
- **Ograniczenie jednego procesu roboczego:** plik `config/app.yaml` wymusza `workers: 1`. W scenariuszach wymagających większej skali lub obsługi wielu lokalizacji wdraża się oddzielne instancje GADNET, zamiast uruchamiać wiele procesów roboczych na jednej maszynie.

</details>

---

## Struktura repozytorium

Pełną mapę katalogów i ścieżek instalacyjnych na urządzeniu znajdziesz w pliku [STRUCTURE.md](STRUCTURE.md).

| Komponent | Źródło w repozytorium | Przeznaczenie |
|---|---|---|
| Aplikacja routera | [router/api/](router/api/), `router/locale/`, `config/` | Backend FastAPI, szablony HTML, statyczne zasoby PWA, tłumaczenia oraz plik [system.conf](config/system.conf) |
| System routera | [router/system/](router/system/), `scripts/lib/` | Usługi OpenRC, szkielet reguł `nftables`, skrypty pierwszego uruchomienia, szablony DNS oraz biblioteki systemowe |
| Budowanie obrazu SD | [image/build-alpine-image.sh](image/build-alpine-image.sh), `image/build-lib/` | Składa i wgrywa obraz Alpine Linux `aarch64` przeznaczony dla Raspberry Pi 5 |
| Wydania i OTA | [release/ota/build_update_bundle.py](release/ota/build_update_bundle.py), `release/notes/` | Generator podpisanych paczek OTA, narzędzia publikacji oraz opisy zmian w wydaniach |
| Usługi zewnętrzne | *poza tym repozytorium* | `browser-relay`, `code-portal`, `distribution-registry`, `family-dns` i `wp-agent` są rozwijane i wdrażane oddzielnie |
| Rozwój i testy | [dev/](dev/), [tests/](tests/), [pytest.ini](pytest.ini) | Lokalne skrypty uruchomieniowe, podgląd pulpitu oraz testy jednostkowe, polityk, integracyjne i E2E |

## Dokumentacja

| Dokument | Zawartość |
|---|---|
| [STRUCTURE.md](STRUCTURE.md) | Mapa repozytorium i ścieżki instalacyjne na urządzeniu |
| [scripts/deployment/README.md](scripts/deployment/README.md) | Budowa obrazu, wgrywanie na kartę SD, generowanie SBOM i kontrola podatności CVE |
| [dev/README.md](dev/README.md) | Konfiguracja środowiska lokalnego i podglądu pulpitu |
| [docs/runbooks/diagnose-slow-admin-tabs.md](docs/runbooks/diagnose-slow-admin-tabs.md) | Diagnostyka wolno działających zakładek panelu administracyjnego |
| [CHANGELOG.md](CHANGELOG.md) | Chronologiczna historia zmian |
| [requirements.txt](requirements.txt) · [requirements.lock](requirements.lock) · [requirements-dev.txt](requirements-dev.txt) | Przypięte zależności produkcyjne, zablokowane i deweloperskie Pythona |

---

## Bezpieczeństwo i współtworzenie

- **Bezpieczeństwo:** potencjalne podatności prosimy zgłaszać poufnie na adres **security@gadnet.pl** — **nie** należy otwierać publicznych zgłoszeń (issues) na GitHubie dla luk bezpieczeństwa. Zasady skoordynowanego ujawniania zgodne z załącznikiem II(5) rozporządzenia CRA oraz docelowe czasy reakcji opisuje [SECURITY.md](SECURITY.md).
- **Współtworzenie:** w pliku [CONTRIBUTING.md](CONTRIBUTING.md) znajdziesz opis hooków pre-commit, standardów kodu oraz listę zaakceptowanych ryzyk. Typowy proces pracy to: fork repozytorium → utworzenie gałęzi dla zmiany → uruchomienie `bash dev/scripts/validate-source-tree.sh` i odpowiednich testów ([pytest.ini](pytest.ini)) → otwarcie pull requesta.

## Licencja

Rdzeń routera, AURA oraz klienci działający po stronie routera są udostępniane na licencji **[AGPL-3.0-only](LICENSE)**. Obraz routera oraz każda paczka OTA zawierają kod źródłowy odpowiadającej im rewizji rdzenia; można go pobrać z działającego routera pod adresem `/static/licenses/gadnet/core-source.tar.gz`. Szczegóły dotyczące dostępu do źródeł i materiałów wymaganych do zbudowania obrazu znajdują się w pliku [SOURCE.md](SOURCE.md). Szersza publiczna publikacja kodu źródłowego planowana jest na **wersję 1.0**. Użycie komercyjne jest dozwolone na warunkach AGPL; w sprawie alternatywnych licencji OEM lub white-label prosimy o kontakt pod adresem **michal@gadnet.pl**.

Oddzielnie wdrażane usługi serwerowe (`browser-relay`, `code-portal`, `distribution-registry` i serwer aktualizacji) nie wchodzą w skład tego repozytorium i są objęte licencją **FSL-1.1-ALv2**. Każda wersja staje się dostępna na licencji Apache-2.0 po upływie dwóch lat od momentu udostępnienia jej przez licencjodawcę. Portal kodu prezentuje kod routera na licencji dołączonej do danej migawki.

Zobacz również [informację o prawach autorskich](NOTICE) oraz [politykę znaków towarowych GADNET](TRADEMARK.md). Komponenty firm trzecich podlegają własnym licencjom; SBOM-y w formacie CycloneDX inwentaryzują zależności i dostępne metadane licencyjne. Dodatkowe informacje zawierają [noty licencyjne interfejsu WWW](router/api/static/licenses/README.md) oraz [atrybucje zbiorów danych](router/api/data/LICENSES.md).

---

*Dokumentacja sprawdzona względem źródeł repozytorium (`0.1.86`) dnia 2026-12-31. Nie potwierdza to wersji aktualnie wdrożonej na konkretnym routerze.*
