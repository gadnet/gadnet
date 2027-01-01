# Struktura repozytorium GADNET

| Katalog | Co tu jest |
|---|---|
| `router/api/` | Aplikacja routera. FastAPI, panel, zasoby statyczne, szablony i dane dostarczane z aplikacją. Kod nadal importuje się jako `api`. Katalog `api/` w głównym katalogu zawiera tylko punkt zgodności dla importów uruchamianych z tego miejsca. |
| `router/locale/` | Źródła i skompilowane katalogi tłumaczeń routera. |
| `router/scripts/service/` | Skrypty restartu routera i nakładania aktualizacji. |
| `router/scripts/maintenance/` | Kopie zapasowe, diagnostyka, zadania LBU, aktualizacja pakietów i utrzymanie usług routera. |
| `router/scripts/network/` | Skrypty obsługi WAN, Wi-Fi, DHCP, IPv6, tuneli VPN i monitorowania połączeń routera. |
| `router/scripts/validation/` | Diagnostyka routera, weryfikacja `system.conf` i kontrole stanu usług przed uruchomieniem oraz po restarcie. |
| `router/system/` | Pierwsze uruchomienie, skrypty i szablony OpenRC (`init.d/`, `conf.d/`), reguły nftables (`nftables/`), hook zapisu konfiguracji Alpine (`lbu-hooks/`), pliki DNS, reguły urządzeń, ustawienia sysctl i lista modułów jądra. |
| `config/` | Domyślna konfiguracja routera, w tym `system.conf`, wymagania pakietów współdzielone z OTA oraz piny firmware. Lokalne certyfikaty, prywatne klucze i dane operatora mogą znajdować się obok śledzonej konfiguracji. |
| `data/` | Lokalne dane aplikacji, w tym modele, pamięci podręczne, kopie zapasowe i dane szyfrowane. Dane katalogowe dostarczane z aplikacją są w `router/api/data/`. |
| `image/` | Punkt wejścia budowy obrazu Raspberry Pi, biblioteki i receptury w `image/build-lib/`, konfiguracja pakietów w `image/config/` oraz narzędzia kompilacji pakietów, obliczania sum firmware i kontroli końców linii w `image/tools/`. |
| `release/` | Generator OTA w `ota/`, podpisywanie i publikacja w `publishing/`, metadane wersji w `notes/` oraz narzędzia do przygotowania i pakowania serwera aktualizacji w `server/`. |
| `services/` | Oddzielnie wdrażane usługi (relay przeglądarki, portal kodu, rejestr dystrybucji, wp-agent). Tylko w repozytorium wewnętrznym. |
| `scripts/` | Biblioteki współdzielone przez instalator i system routera (`lib/`), narzędzia utrzymaniowe (`deployment/`), polecenia robocze (`tools/`) i kontrole CI. |
| `tools/` | Samodzielne narzędzia, w tym Card Updater oraz skrypty aktualizacji offline i odzyskiwania karty SD w `router-recovery/`. |
| `dev/` | Launchery oraz narzędzia środowiska lokalnego w `dev/scripts/` i podglądy interfejsu. |
| `tests/` | Testy jednostkowe, integracyjne, kontraktowe i scenariusze urządzenia. |
| `docs/` | Architektura, instrukcje i FAQ, bezpieczeństwo oraz archiwum dokumentacji. |
| `audit-reports/` | Wyniki skanów i odstępstwa CVE (`waivers/`), których używa budowa obrazu. Raporty audytów są tylko w repozytorium wewnętrznym. |

## Wyniki lokalne

- `artifacts/` przechowuje m.in. SBOM-y, wyniki walidacji i materiały związane z wydaniami. Część plików może być potrzebna do sprawdzenia podpisu lub historii publikacji.
- `scripts/deployment/build/` i `scripts/deployment/.cache/` zawierają wyniki budowy obrazu i jej pamięć podręczną.
- `out/packages/` i `out/exports/` zawierają robocze paczki, podglądy, eksporty oraz wyniki ręcznych uruchomień narzędzi.
- `out/graphify/` zawiera lokalny indeks Graphify, jego raporty i bazę przeglądarki grafu. `out/cache/` zawiera pamięci podręczne pytest, Ruff i mypy.
- `.tmp/` służy do pracy tymczasowej oraz przechowuje niektóre kopie z wdrożeń lub odtwarzania. `logs/` zawiera lokalne logi aplikacji i uruchomień. `output/` jest używany przez lokalne profile i narzędzia przeglądarkowe.

## Ścieżki na urządzeniu

Dotychczasowe polecenia budowy pakietów, obliczania sum firmware i przygotowania serwera z `scripts/deployment/` przekazują argumenty do przeniesionych skryptów. Obraz i OTA instalują skrypty pod dotychczasowymi ścieżkami w `/opt/gadnet/scripts/deployment/`.

Budowa obrazu kopiuje szablony OpenRC także do `/etc/conf.d/`. Pierwsze uruchomienie instaluje hook LBU w `/etc/lbu/pre-package.d/` z kopii dostarczonej w `/opt/gadnet/scripts/deployment/lbu-hooks/`.

Skrypty z głównego poziomu `router/scripts/maintenance/` trafiają do `/opt/gadnet/scripts/deployment/maintenance/` i `/opt/gadnet/scripts/maintenance/`. Pliki z `router/scripts/maintenance/runtime/`, w tym kontrola sesji i narzędzie do odczytu danych Wi-Fi, trafiają bezpośrednio do `/opt/gadnet/scripts/maintenance/`.

Skrypty z `router/scripts/validation/` trafiają do `/opt/gadnet/scripts/deployment/validation/`. Polecenie `scripts/deployment/validation/validate-line-endings.sh` przekazuje wywołanie do narzędzia w `image/tools/`.

Skrypty z `router/scripts/network/` trafiają do `/opt/gadnet/scripts/network/`, skąd uruchamiają je usługi i zadania cykliczne.

Budowniczy `bash image/build-alpine-image.sh` oraz generator `python release/ota/build_update_bundle.py --version <wersja>` korzystają z nowych ścieżek źródłowych. Obraz instaluje aplikację w `/opt/gadnet/api`, tłumaczenia w `/opt/gadnet/locale`, skrypty restartu i aktualizacji w `/opt/gadnet/scripts/service` oraz usługi w `/etc/init.d`. Szablony używane podczas pracy routera trafiają do `/opt/gadnet/scripts/deployment`. OTA zachowuje katalog `api/` oraz nakładki `api/.gadnet-scripts/` i `api/.gadnet-locale/`. Generator czyta wskazaną rewizję Git, domyślnie `HEAD`.

[Instrukcja budowania i wdrożenia](scripts/deployment/README.md) · [README projektu](README.md)
