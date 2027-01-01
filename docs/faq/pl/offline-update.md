title: Aktualizację trzeba zainstalować z karty SD
severity: info
summary: Niektóre wersje wymieniają oprogramowanie, którego router nie może zmienić w trakcie pracy. Instaluje się je z jego karty SD programem GADNET Card Updater, a Twoje ustawienia zostają.

## Dlaczego tej aktualizacji nie da się zainstalować przez sieć?

Większość wersji wymienia tylko programy routera i router instaluje je sam. Co
jakiś czas wersja wymienia też biblioteki, na których te programy działają.
Router nie może ich podmienić w trakcie używania, dlatego panel informuje, że
aktualizację trzeba zainstalować z karty SD.

## Czego potrzebuję?

- Komputera z Windows 10 lub 11, macOS 12 lub nowszym albo Linuksem. Nie
  potrzebuje internetu: router przygotowuje wszystko przed wyłączeniem.
- Czytnika kart microSD (wbudowanego albo małego czytnika na USB).
- Około 2 GB wolnego miejsca na komputerze i około 30 minut.
- Opcjonalnie: drugiej karty microSD o pojemności 16 GB lub większej, żeby
  obecną kartę zostawić nietkniętą jako kopię zapasową.

## Jak to działa?

1. W panelu, w **Ustawienia > Aktualizacje systemu**, naciśnij **Przygotuj do
   instalacji z karty SD**. Router pobierze nowy system, póki ma internet.
2. Z tej samej karty pobierz program na swój komputer (na Windows i Linuksie
   jeden plik z nowym systemem w środku; na macOS dwa pliki do jednego
   folderu) oraz instrukcję z dokładnymi krokami. Potem naciśnij **Zapisz
   ustawienia i wyłącz**.
3. Włóż kartę routera do komputera i uruchom **GADNET Card Updater** (bez
   instalatora). Program skopiuje ustawienia routera do folderu na komputerze,
   sprawdzi podpis nowego systemu, zapisze go na kartę i przywróci ustawienia -
   bez internetu.
4. Włóż kartę z powrotem do routera i włącz go. Pierwsze uruchomienie trwa do
   10 minut, a router sam uruchomi się ponownie jeden raz. Potem wszystko jest
   jak wcześniej: urządzenia, strefy, Wi-Fi, klucze dostępu i certyfikaty.

## Czy to bezpieczne?

- Router pobiera nowy system z serwera aktualizacji GADNET; program przed
  zapisem jeszcze raz sprawdza jego podpis cyfrowy.
- Zapisuje tylko karty wymienne i nigdy nie proponuje dysku, z którego działa
  komputer.
- Każda zapisana część jest odczytywana z karty i porównywana.
- Jeśli router nie zdoła przywrócić ustawień, nie uruchomi się jako nowy, pusty
  router: zostawi skopiowane ustawienia na karcie i zapisze raport w folderze
  `.gadnet-logs` na dysku BOOT karty.

Kopia ustawień na komputerze zawiera klucze routera. Usuń ten folder
(`GADNET-card-updater` w folderze domowym), gdy router znów będzie działać.

## Coś poszło nie tak

- **Program nie widzi karty:** spróbuj innego portu USB lub czytnika; w adapterze
  SD przesuń przełącznik blokady do góry.
- **Komputer proponuje sformatowanie karty:** wybierz Anuluj. Nigdy jej nie formatuj.
- **Router nie wrócił po 15 minutach:** wyłącz go, włóż kartę do komputera
  i otwórz plik `offline-restore-....txt` w folderze `.gadnet-logs` na dysku BOOT.
  Uruchom program ponownie - weźmie ustawienia z karty, którą już zapisał.
- **Aktualizacja przerwała się w trakcie zapisu karty** (wyjęta karta,
  wyłączony komputer) **i program nie pokazuje już Twojego routera:** uruchom
  go ponownie i wybierz router w sekcji *Ustawienia zapisane na tym komputerze* -
  to kopia zrobiona przed zapisem - a potem kartę do zapisania.
- **Program pisze, że nie zawiera nowego systemu:** nie znalazł pakietu. Na
  macOS trzymaj `gadnet-card-updater` i plik `.gadnet-package` w tym samym
  folderze. Bez pakietu program sam pobiera system i komputer potrzebuje wtedy
  internetu (np. hotspotu z telefonu).
