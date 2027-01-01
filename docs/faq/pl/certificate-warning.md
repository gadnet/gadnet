title: Przeglądarka mówi, że połączenie nie jest prywatne
severity: warning
summary: Ten router wystawia własne certyfikaty. Zainstaluj raz jego urząd certyfikacji, a ostrzeżenie zniknie - to nie jest oznaka awarii.

## Dlaczego pojawia się ostrzeżenie

Przeglądarki ufają stałej liście publicznych urzędów certyfikacji. Ten router
ma zamiast tego własny, prywatny urząd - dzięki temu ruch między Twoim
urządzeniem a routerem jest szyfrowany bez udziału kogokolwiek spoza Twojej
sieci.

Twoja przeglądarka nigdy nie widziała tego urzędu, więc robi dokładnie to, co
powinna wobec nieznanego wystawcy: ostrzega. Jednorazowa instalacja certyfikatu
routera mówi urządzeniu, że akurat tutaj ten urząd jest spodziewany.

## Zainstaluj certyfikat

Skorzystaj z przycisków pobierania na dole tej strony:

- **Standardowy (CRT)** dla Windows, Androida i Linuksa.
- **Apple (iOS/macOS)** dla iPhone'a, iPada i Maca - to profil konfiguracyjny,
  a iOS wymaga dodatkowo włączenia pełnego zaufania (Ustawienia, Ogólne,
  To urządzenie, Ustawienia zaufania certyfikatów).

Po instalacji odśwież stronę. Ostrzeżenie powinno zniknąć.

## Czy instalacja jest bezpieczna?

Instalacja urzędu certyfikacji to realna decyzja: pozwala posiadaczowi klucza
prywatnego tego urzędu wystawiać certyfikaty, którym Twoje urządzenie będzie
ufać. Instaluj ten certyfikat tylko wtedy, gdy administrujesz tą siecią albo
ufasz osobie, która nią administruje. Klucz nigdy nie opuszcza routera.

Jeśli jesteś w sieci, której nie rozpoznajesz, nie instaluj go - i nie klikaj
też „kontynuuj mimo to".

## Sprawdź, czy pobrałeś właściwy plik

Każde pobranie niesie nagłówek `X-CA-Fingerprint` z odciskiem SHA-256
certyfikatu. Administrator może odczytać ten sam odcisk w panelu routera;
porównanie obu potwierdza, że po drodze nic nie zostało podmienione. Ma to
największe znaczenie za pierwszym razem, zanim jakiekolwiek zaufanie istnieje.

## Ostrzeżenie nadal się pojawia?

- Część przeglądarek trzyma własny magazyn certyfikatów zamiast systemowego -
  typowym przypadkiem jest Firefox, który wymaga osobnego zaimportowania.
- Android odróżnia urzędy zainstalowane przez użytkownika od systemowych;
  niektóre aplikacje celowo ignorują te pierwsze.
- Jeśli ostrzeżenie wskazuje **inny** adres niż ten, który wpisałeś, zgłoś to
  administratorowi zamiast klikać dalej.
