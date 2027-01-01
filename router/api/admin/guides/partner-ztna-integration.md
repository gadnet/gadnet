# GADNET Partner ZTNA — instrukcja wdrożenia i odbioru

Ten dokument służy zespołom banku lub firmy do przygotowania pilota.
Zatwierdzenie środowiska produkcyjnego wymaga odbioru rejestracji partnerskiej,
polityk dostępu i izolacji organizacji.

**Zakres obecnego wydania.** Router GADNET obsługuje zdalny dostęp do zasobów
LAN dla lokalnie sparowanych stanowisk i zapis profili partnerów. Polityka
zapisana w profilu partnerskim ma charakter deklaracji. Certyfikaty i klucze
opisane niżej są wymaganiami odbioru przyszłego dostępu między organizacjami.
Przed uruchomieniem produkcyjnym zespół bezpieczeństwa partnera zatwierdza CA,
algorytmy, urządzenia, unieważnianie i wynik testów. Profil pilota nie stanowi
akceptacji banku.

## Dostęp przez istniejący konektor routera GADNET

1. W `admin.gadnet` otwórz **Urządzenia → Zdalny dostęp do zasobów** i włącz
   dostęp. Router uruchomi wbudowany konektor i zarejestruje go w relayu.
   Sprawdź adres relayu oraz stan połączenia w oknie dostępu.
2. Wybierz **Udostępnij usługę urządzenia**, wskaż aktywne urządzenie LAN,
   usługę i port. Dla HTTPS lub SFTP zweryfikuj odcisk z właścicielem usługi
   przed zapisaniem. Nadaj dostęp wybranym lokalnym kontom.
3. W GADNET Browser ze sparowanym kontem otwórz **Urządzenia LAN** i przygotuj
   dostęp w sieci routera. Poza tą siecią odblokuj zasób za pomocą passkey.

Ta ścieżka korzysta z lokalnego parowania. Samodzielny konektor Linux, zdalne
zaproszenia między organizacjami i odbiór izolacji partnerskiej pozostają do
wdrożenia. Usługa relayu Linux pełni rolę serwera pośredniczącego.

W sekcji **Profile partnerów** w tym samym oknie administrator może dodać,
zmienić lub usunąć profil. Wybierz **Nowy profil partnera**, wpisz nazwę
organizacji i adres relayu WSS, wybierz politykę dostępu i zapisz ustawienia.
Profil zapisuje parametry przyszłego połączenia. Do rejestracji konektora
i nadawania dostępu potrzebna jest odrębna obsługa partnerska.

W sesji administratora użyj `GET /admin/api/browser/remote/partners`,
aby wyświetlić profile, oraz `PUT /admin/api/browser/remote/partners/{uuid}`,
aby zapisać profil pod nowym lub istniejącym identyfikatorem UUID. Do zapisu
i usunięcia przez `DELETE` użyj standardowego nagłówka CSRF panelu.

```json
{
  "name": "Bank — środowisko testowe",
  "relay_url": "wss://relay.example.test/remote/v1",
  "access_policy": "certificate_fido2"
}
```

Wartość `device_passkey` odpowiada polityce podstawowej. Wartość
`certificate_fido2` odpowiada polityce podwyższonej.
Obecny tryb udostępnia sparowanym przeglądarkom wspólne poświadczenie
transportowe kanału. Cofnięcie parowania odbiera dostęp do zasobów.
Rotacja poświadczeń relayu jest osobną operacją dostępną w tym samym oknie.

## Właściciel aplikacji

1. Wskaż środowisko testowe i wyznacz operatora, który zatwierdza osoby i urządzenia,
   odwołuje dostęp i obsługuje incydenty. Jeśli obie organizacje publikują zasoby,
   wypełnij kartę osobno dla każdej strony.
2. Wybierz router GADNET lub serwer Linux dla konektora. Zapewnij konektorowi
   prywatną trasę do określonych adresów i portów aplikacji. Na brzegu sieci
   zezwól na wychodzące TCP 443 do uzgodnionego relayu. Nie przekierowuj portów
   WAN na aplikację ani konektor.
3. Dla HTTPS podaj nazwę DNS, port i CA certyfikatu serwera. Jeśli aplikacja
   używa mTLS, przygotuj certyfikaty klienta oraz przypisanie ich do kont i ról.
   Dla SFTP podaj adres, port i zweryfikowany odcisk klucza hosta. Ogranicz
   konta SFTP do zatwierdzonych katalogów i operacji.
4. Wybierz politykę zasobu. Podstawowa zakłada zatwierdzone urządzenie i passkey.
   Podwyższona wymaga dodatkowo certyfikatu urządzenia od zaakceptowanego CA
   i sprzętowego klucza FIDO2. Podaj sposób walidacji i unieważniania certyfikatów.

## Relay i odbiorcy

- Przy własnym relayu zapewnij publiczną nazwę DNS, TLS, port TCP 443,
  monitoring i aktualizacje. Limity strumieni i zasoby usługi systemd dobierz
  do zmierzonego obciążenia, uwzględniając, że jedna osoba otwiera kilka
  strumieni. Procedurę uruchomienia zawarto poniżej.
- Przygotuj stanowiska Windows z GADNET Browser i listę imiennych odbiorców.
  Dla polityki podwyższonej przygotuj certyfikaty urządzeń i klucze FIDO2.
- Zaplanuj 50 równoczesnych użytkowników na organizację przy dwóch
  równocześnie aktywnych organizacjach. Test obejmuje HTTPS, WebSocket,
  pobieranie i wysyłanie plików przez HTTPS i SFTP oraz stanowisko z
  równocześnie otwartymi zasobami obu organizacji.
- Odbiór wymaga odmowy dostępu z niezatwierdzonego urządzenia, zamknięcia
  aktywnego strumienia w ciągu 60 sekund od cofnięcia dostępu, izolacji obu
  organizacji i braku bezpośredniego połączenia do aplikacji po utracie relayu.
  Zweryfikuj również integralność przesłanych plików.

Audio, wideo i udostępnianie ekranu mają osobny odbiór z zatwierdzonym TURN.

## Certyfikaty, klucze i zaufanie

| Element | Co przygotować i kto weryfikuje |
| --- | --- |
| Publiczny relay WSS | Certyfikat X.509 v3 od publicznie zaufanego CA, z pełnym łańcuchem pośrednim, nazwą relayu w DNS SAN i EKU `serverAuth`. Router i przeglądarka sprawdzają nazwę, łańcuch i ważność. Klucz zostaje na terminatorze TLS operatora relayu. |
| Router używany jako konektor | Obecna rejestracja korzysta z wydanego dla routera certyfikatu tożsamości GADNET i odpowiadającego mu klucza. Operator własnego relayu instaluje oficjalne **publiczne** klucze floty i listę dozwolonych numerów seryjnych. Klucz urządzenia pozostaje na routerze. Dla trybu partnerskiego wymagane jest osobne poświadczenie każdego konektora powiązane z organizacją. |
| Wewnętrzne TLS Browser ↔ router | Istniejący GADNET Browser sprawdza certyfikat routera względem CA przypiętego podczas lokalnego parowania. W pilocie partnerskim pochodzenie zaufanego CA lub odcisku potwierdzić niezależnym kanałem przed rejestracją. |
| Stanowisko w polityce podwyższonej | Osobny certyfikat X.509 v3 dla urządzenia z EKU `clientAuth`, `Key Usage: digitalSignature` i uzgodnionym, stabilnym identyfikatorem w SAN. Wystawia go dedykowane CA lub wydzielony profil PKI organizacji. Weryfikator sprawdza posiadanie klucza, łańcuch, ważność, status unieważnienia i powiązanie z zatwierdzoną organizacją, urządzeniem i kontem. |
| Tożsamość osoby | WebAuthn z wymaganą weryfikacją użytkownika. Dla polityki podwyższonej zarejestrować zaakceptowany sprzętowy klucz FIDO2 i potwierdzić jego typ podczas rejestracji według polityki atestacji partnera. Sprawdzać RP ID, origin i jednorazowe wyzwanie. Przygotować osobno zarejestrowany klucz zapasowy lub procedurę odzyskania tożsamości. |
| Prywatna aplikacja HTTPS i opcjonalne mTLS | Aplikacja przedstawia osobny certyfikat `serverAuth` z DNS SAN aplikacji. Jeśli wymagane jest aplikacyjne mTLS, certyfikat klienta z `clientAuth` wystawia CA akceptowane przez aplikację. Bank lub firma mapuje certyfikat na konto albo urządzenie i egzekwuje role. Przy certyfikacie urządzenia aplikacja odrębnie uwierzytelnia pracownika, jeśli uprawnienia dotyczą osoby. |
| SFTP | Administrator potwierdza odcisk SHA-256 klucza hosta niezależnym kanałem i przypina go do zasobu. Przykładowy profil używa Ed25519, o ile pozwala na to polityka partnera. Dla użytkowników stosować indywidualne konta i klucze SSH, gdy obsługuje je używany klient. Serwer egzekwuje zakres katalogów i operacji. |

- **Profil kryptograficzny do uzgodnienia.** TLS 1.3 na obu odcinkach ZTNA.
  Dla nowych certyfikatów proponowany profil to ECDSA P-256 i SHA-256,
  po potwierdzeniu kompatybilności z CA, przeglądarką i urządzeniem. Dla
  infrastruktury wymagającej RSA uzgodnić z partnerem RSA 3072 i sprawdzić
  rzeczywisty handshake. Obecny klucz aplikacji dla dowodu DPoP używa P-256.
  Wyłączyć TLS 0-RTT dla żądań uwierzytelniania i zmian stanu.
- **Klucze prywatne.** Generować na urządzeniu, które będzie ich używać.
  Dla certyfikatu stanowiska preferować nieeksportowalny klucz w TPM lub PIV.
  Dla terminatora infrastruktury stosować HSM, jeśli wymaga tego partner.
  Potwierdzić obsługę konkretnego TPM, PIV lub HSM w systemie i kliencie przed
  odbiorem. FIDO2 i PIV to odrębne funkcje, które mogą być dostępne na tym
  samym tokenie. Przekazywać wyłącznie CSR, certyfikaty i publiczne klucze
  zaufania przez uzgodniony kanał. Nie kopiować kluczy prywatnych do relayu,
  poczty, zgłoszeń ani eksportu konfiguracji.
- **Rotacja i odcięcie.** Uzgodnić maksymalny okres ważności, źródło CRL
  albo OCSP, alarmy przed wygaśnięciem i zachowanie przy braku świeżych
  danych o unieważnieniu. Dla polityki podwyższonej brak takich danych ma
  blokować nową autoryzację. Przetestować wymianę CA i certyfikatów oraz
  odebranie dostępu urządzeniu i użytkownikowi. W obecnym trybie po utracie
  urządzenia odwołać jego parowanie i osobno rozważyć rotację poświadczeń
  kanału. Rotacja wymaga ponownego przygotowania dostępu przez sparowane
  stanowiska.

[Profil X.509 i CRL — RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html) ·
[Zalecenia TLS — RFC 9325](https://www.rfc-editor.org/rfc/rfc9325.html) ·
[WebAuthn — W3C](https://www.w3.org/TR/webauthn-3/)

## Instalacja własnego relayu dla pilota z routerem GADNET

1. Przygotuj kontrolowaną maszynę Debian z systemd, nginx, Pythonem 3 z
   `venv` i curl. Opublikuj DNS i TCP 443 dla relayu. Ustaw certyfikat
   relayu w osobnym vhoście HTTPS nginx. Backend ma słuchać wyłącznie na
   `127.0.0.1:8082`. Zachowaj kopię konfiguracji nginx przed zmianą.
2. Pobierz od operatora GADNET artefakt usługi relayu z zaufanego wydania,
   zatwierdzone publiczne klucze floty i numery seryjne routerów pilota.
   Artefakt odpowiada katalogowi `services/browser-relay` i zawiera
   `install.sh`, kod usługi, `requirements.lock`, jednostkę systemd i
   konfigurację nginx. Zweryfikuj integralność kopii przed instalacją.
3. Umieść publiczne klucze floty PEM w katalogu
   `/etc/gadnet-browser-relay/fleet-keys`. Katalog i klucze muszą być
   odczytywalne przez usługę, z zapisem wyłącznie dla operatora systemu.
   Przed publiczną aktywacją przygotuj
   `/etc/gadnet-browser-relay/serials.txt`, po jednym zatwierdzonym serialu
   w wierszu. W nadpisaniu jednostki systemd zachowaj pełny polecany
   `ExecStart` z zainstalowanej jednostki, usuń z niego
   `--serials-optional` i zachowaj argument `--serials`. Dzięki temu brak
   pliku blokuje nowe rejestracje. Sama atestacja floty nie zastępuje
   listy urządzeń zatwierdzonych do pilota.
4. Z zaufanego katalogu artefaktu uruchom instalator według sekcji
   **Polecenia dla operatora**.
   W bloku `server` właściwego vhosta HTTPS dodaj
   `include /etc/nginx/gadnet-browser-relay-location.conf;`. Ustaw
   `ssl_verify_client optional_no_ca;` na dedykowanym vhoście istniejącego
   relayu. Nginx poprosi o certyfikat klienta i sprawdzi dowód posiadania
   klucza. Decyzję o zaufaniu do routera podejmie backend na podstawie
   atestacji i listy seryjnej. Backend musi pozostać na loopback, ponieważ
   ufa nagłówkom, które nadpisuje nginx. Wymuszenie klientowi certyfikatu
   na całym vhoście blokowałoby także przeglądarki korzystające z WSS.
   Przed otwarciem portu 443 zastosuj nadpisanie jednostki systemd, sprawdź
   konfigurację nginx i potwierdź stan usługi poleceniami poniżej.
5. W ustawieniach routera podaj `wss://NAZWA-RELAYU/remote/v1`. Włącz dostęp
   zdalny, sprawdź status rejestracji i wykonaj lokalne przygotowanie
   GADNET Browser. Publiczna ścieżka `/remote/v1/register` służy rejestracji
   routera przez mTLS. Zweryfikuj odmowę dla niezatwierdzonego urządzenia.
6. Opcjonalne limity wpisz w `/etc/gadnet-browser-relay/capacity.env`.
   Domyślnie `GADNET_RELAY_MAX_CHANNELS=256`,
   `GADNET_RELAY_MAX_STREAMS=256`,
   `GADNET_RELAY_MAX_STREAMS_PER_CHANNEL=32` i
   `GADNET_RELAY_POOL_HEADROOM=64`. Zmiana wymaga restartu relayu, który
   zamyka aktywne strumienie. Zaplanuj zapas deskryptorów, pamięci i CPU.
   W dzienniku monitoruj odmowy rejestracji, limity i zakończenia strumieni.

## Polecenia dla operatora

Polecenia wykonuj na serwerze Debian przeznaczonym na relay. Najpierw uzyskaj
zatwierdzony artefakt GADNET, przygotuj katalog roboczy i skopiuj do niego
publiczne klucze floty w formacie PEM oraz plik `serials.txt` z listą
routerów pilota. Poniżej przyjęto katalog `/srv/gadnet-relay-release`.

```sh
cd /srv/gadnet-relay-release
sudo install -d -m 0755 /etc/gadnet-browser-relay/fleet-keys
sudo install -m 0644 fleet-keys/*.pem \
  /etc/gadnet-browser-relay/fleet-keys/
sudo install -m 0644 serials.txt \
  /etc/gadnet-browser-relay/serials.txt
sudo sh install.sh
```

W bloku `server` dedykowanego vhosta HTTPS wklej poniższe dyrektywy.
Certyfikat serwera i odpowiadający mu klucz skonfiguruj zgodnie z polityką PKI.

```nginx
ssl_protocols TLSv1.3;
ssl_verify_client optional_no_ca;
include /etc/nginx/gadnet-browser-relay-location.conf;
```

Otwórz `sudo systemctl edit gadnet-browser-relay` i wklej poniższą konfigurację.
Przy aktualizacji usługi porównaj ścieżki i argumenty z wersją zainstalowanej
jednostki. To nadpisanie wymaga pliku z listą dozwolonych routerów.

```ini
[Service]
ExecStart=
ExecStart=/opt/gadnet-browser-relay/venv/bin/python server.py \
  --channels /etc/gadnet-browser-relay/channels.json \
  --state /var/lib/gadnet-browser-relay/registrations.sqlite \
  --fleet-keys /etc/gadnet-browser-relay/fleet-keys \
  --serials /etc/gadnet-browser-relay/serials.txt \
  --event-pepper /etc/gadnet-browser-relay/event-pepper
```

Zastosuj konfigurację i sprawdź usługę lokalnie.

```sh
sudo systemctl daemon-reload
sudo systemctl restart gadnet-browser-relay
sudo nginx -t && sudo systemctl reload nginx
systemctl is-active gadnet-browser-relay
curl --fail --silent --show-error http://127.0.0.1:8082/health
sudo journalctl -u gadnet-browser-relay -n 50 --no-pager
```

Z komputera administracyjnego sprawdź certyfikat WSS przed wpisaniem adresu
relayu w GADNET. Zastąp przykładową nazwę nazwą z certyfikatu.

```sh
RELAY_HOST=relay.example.test
openssl s_client -connect "$RELAY_HOST:443" \
  -servername "$RELAY_HOST" -verify_hostname "$RELAY_HOST" \
  -verify_return_error -tls1_3 </dev/null
```

Oczekiwany wynik to `Verify return code: 0 (ok)`. Adres wpisywany
w GADNET ma postać `wss://relay.example.test/remote/v1`.

## Checklista odbioru

- [ ] Wskazano właściciela aplikacji, operatora relayu i kontakt do zespołu PKI.
- [ ] Zapisano nazwę DNS, dozwolone porty, wystawców CA, SAN, EKU, terminy
  ważności i właścicieli kluczy.
- [ ] Potwierdzono TLS 1.3, prawidłową nazwę DNS i łańcuch zaufania relayu.
- [ ] Relay jest aktywny, a backend odpowiada wyłącznie na loopback.
  Z WAN nie ma bezpośredniej ścieżki do aplikacji ani konektora.
- [ ] Zatwierdzony router rejestruje się. Router spoza listy dostaje odmowę.
- [ ] Sparowany użytkownik uzyskuje dostęp tylko do wskazanego zasobu.
  Niezatwierdzone urządzenie i użytkownik bez zgody dostają odmowę.
- [ ] Przetestowano odmowę dla błędnej nazwy, obcego CA i wygasłego certyfikatu.
  W trybie partnerskim sprawdzono też unieważnienie, wymagany FIDO2 i izolację
  obu organizacji.
- [ ] Sprawdzono działanie po odwołaniu dostępu, zmianie certyfikatu i utracie
  relayu. Wynik obejmuje aktywne sesje i nowe próby połączenia.
- [ ] Zapisano wersje komponentów, wyniki transferu i testu obciążenia,
  odstępstwa oraz akceptację właściciela aplikacji i zespołu bezpieczeństwa.
