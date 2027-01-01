# Lokalny podgląd panelu anomalii

Uruchom z katalogu repozytorium:

```powershell
.venv\Scripts\python.exe dev/anomaly-preview/preview_server.py
```

Otwórz http://127.0.0.1:8765/admin/anomaly. Serwer słucha wyłącznie na loopback.
Podgląd renderuje właściwy szablon `api/templates/anomaly.html`, formularz,
arkusze stylów i skrypty strony. Zastępuje otoczenie administracyjne i API
lokalnymi danymi demonstracyjnymi. Nie używa sesji, kluczy ani API routera.
Zmiany w formularzach istnieją tylko w pamięci tego procesu i znikają po jego
restarcie. Przycisk uczenia pokazuje komunikat, że nie uruchamia treningu.

`translations.json` opisuje nowe polskie teksty; produkcyjny katalog gettext
został również zaktualizowany. Widok nie jest pełnym uruchomieniem aplikacji
routera i nie weryfikuje jej logowania, menu głównego ani systemu OpenRC/LBU.

## Weryfikacja 5 listopada 2026

- 189 testów detekcji/API/kolektora przeszło; cztery istniejące testy pominięto.
  Zestaw zgłosił pięć ostrzeżeń dotyczących nieoczekiwanej korutyny AsyncMock
  podczas sprzątania fixture w `tests/conftest.py`.
- Po dodaniu scenariusza utrzymującego się CPU uruchomiono ponownie 10 testów
  dedykowanych poprawkom: wszystkie przeszły. Ten scenariusz potwierdza też
  ponowne uzbrojenie progu po powrocie obciążenia do normy.
- Sprawdzono składnię obu skryptów JS, kompilację zmienionych modułów Python
  oraz `git diff --check` dla zmian.
- W przeglądarce: trzy zakładki, załadowanie parametrów, zmiana i zapis progu
  CPU, odrzucenie zmian, blokada zapisu minimum 5000 próbek przy buforze 2000,
  informacja o nieuruchamianiu treningu w podglądzie.
- Ekran 390 × 844: zdarzenia jako karty, ustawienia w jednej kolumnie;
  dokument nie przekracza szerokości ekranu. Sprawdzono też układ komputerowy.
- Nie wdrażano na router ani nie zmieniano jego konfiguracji. Brak sprzętowego
  potwierdzenia działania nowych ustawień w OpenRC/LBU; potrzebna jest kontrola
  po ewentualnym wdrożeniu. Nie przepisywano historycznych alertów.

## Zmiany w działaniu

Nowe i aktywne połączenia są osobnymi pomiarami. Kolektor liczy aktywne sesje
z bieżącego snapshotu, zamiast traktować przyrost jako stan. Duży upload jest
sygnałem do oceny, CPU/pamięć kategorią wydajności bez izolacji. Powtórzenia
znanej reguły dla tego samego urządzenia i celu aktualizują jeden incydent;
eskalacja nadal przechodzi ocenę egzekwowania. Zdarzenia bez znanej tożsamości
reguły nie są automatycznie scalane. Zdarzenia audytu nie są ponownie podawane
do modelu w każdym cyklu tego samego pięciominutowego okna.

Ustawienia modelu mają walidację i atomowy zapis. Proces web przesyła pełny
zwalidowany zestaw do workera; potwierdzenie zastosowania jest osobnym stanem.
Zmiana interwału przeplanowuje zadanie. Zmiana contamination działa przy kolejnym
udanym treningu, a próg scoringu jest stosowany od razu. Zwiększenie minimum
ponad rozmiar przyjętej bazy ponownie włącza rozgrzewanie. Uczenie, scoring
i zmiany parametrów współdzielą blokadę modelu.

Wnioski o dalszym wykorzystaniu ML i bibliotekach:
`docs/security/anomaly-model-improvements-2026-11-05.md`.

## Zakres stref automatycznego blokowania

Sekcja blokowania ma listę stref z API menedżera stref. `IPS_ENFORCEMENT_ZONES`
zawiera identyfikatory rozdzielone przecinkami: `*` obejmuje wszystkie strefy,
również przyszłe; pusty wybór nie obejmuje żadnych urządzeń. Nowe blokady IPS
z tego panelu sprawdzają aktualne przypisanie urządzenia przed izolacją, także
przy krytycznej ważności. Nieznana strefa lub błąd odczytu nie uruchamia blokady.
Pozostaje ochrona urządzeń administratora. Zmiana zakresu nie zwalnia istniejących
blokad ani nie zastępuje niezależnych polityk firewalla czy blokowania TLS.

Weryfikacja: 64 testy bramy IPS, API i komunikacji z workerem przeszły. W podglądzie
wybrano i zapisano wyłącznie IoT; wybór pozostał po odświeżeniu. To zapis w pamięci
lokalnego serwera demonstracyjnego, bez zmiany routera.
