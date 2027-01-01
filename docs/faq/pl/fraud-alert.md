title: Możesz być właśnie manipulowany
severity: critical
summary: Router zauważył układ zdarzeń typowy dla oszustwa telefonicznego. Jeśli ktoś jest teraz z Tobą na linii, przerwij i przeczytaj to, zanim zrobisz cokolwiek innego.

## Co się przed chwilą stało

Urządzenie w Twojej sieci weszło na stronę oznaczoną przez administratora jako
wrażliwa - zwykle bank, operatora płatności albo serwis urzędowy. Zależnie od
ustawień reguły router mógł też zauważyć, że **w tym samym czasie trwała rozmowa
głosowa lub czat** - na WhatsAppie, Messengerze, Telegramie lub podobnej
aplikacji.

To właśnie ta kombinacja wywołała powiadomienie. Samo wejście na stronę banku
jest zupełnie normalne. Robienie tego, gdy ktoś obcy prowadzi Cię przez kolejne
kroki, to najczęstszy schemat oszustwa „na pracownika banku".

## Dlaczego ten układ jest podejrzany

Rozmowa z oszustem zwykle wygląda tak:

1. Ktoś dzwoni, często z numeru wyglądającego na oficjalny, i mówi, że Twoje
   pieniądze są zagrożone - podejrzany przelew, przejęte konto, „kontrola
   bezpieczeństwa".
2. Buduje presję czasu. Masz działać natychmiast i się nie rozłączać.
3. Prosi, żebyś otworzył stronę lub aplikację banku **nie przerywając rozmowy**.
4. Instruuje, jak zainstalować program do zdalnego pulpitu, prosi o kody z SMS-a
   albo z aplikacji autoryzacyjnej, albo dyktuje przelew „na bezpieczne konto".

Punkty 3 i 4 są tym, czego dotyczy to ostrzeżenie. Prawdziwy bank nigdy o to nie
poprosi.

## Co zrobić teraz

- **Rozłącz się.** Jeśli telefon był prawdziwy, nic nie tracisz - oddzwonisz.
- **Nie instaluj niczego**, o co prosi rozmówca. Programy do zdalnego pulpitu -
  AnyDesk, TeamViewer, RDP, VNC - dają mu pełną kontrolę nad Twoim urządzeniem.
- **Nie podawaj kodów.** Żaden bank, policja ani urząd nigdy nie poprosi o kod
  z SMS-a, kod z aplikacji autoryzacyjnej ani o pełne hasło.
- **Nie przelewaj pieniędzy na „bezpieczne konto".** To konto należy do oszusta.
- **Zadzwoń do banku na numer z karty** albo ze strony, którą sam wpisałeś -
  nigdy na numer podany przez rozmówcę.

Jeśli przelew już się zaczął, zadzwoń do banku natychmiast i powiedz, że możesz
być właśnie ofiarą oszustwa. Liczy się szybkość, nie pewność.

## Co zrobił router

Oprócz tego powiadomienia reguła mogła tymczasowo zablokować powiązane
komunikatory oraz porty używane przez programy do zdalnego pulpitu - na krótki
czas ustawiony przez administratora. To celowe: odbiera rozmówcy dwie rzeczy,
których najbardziej potrzebuje, dopóki jeszcze trzyma Cię na linii. Zwykłe
przeglądanie internetu działa normalnie, a blokada zdejmuje się sama.

## Czego router nie zrobił

Nie słuchał Twojej rozmowy, nie czytał wiadomości ani nie widział tego, co
wpisujesz. Dopasował tylko dwie rzeczy: odpytywaną nazwę domeny oraz kształt
ruchu sieciowego wokół niej. Nie ma pojęcia, kto dzwonił ani co zostało
powiedziane.

## Jeśli to fałszywy alarm

Tak też się zdarza - mogłeś po prostu rozmawiać z kimś bliskim, sprawdzając saldo.
Nic nikomu nie zostało zgłoszone i nie musisz nic robić. Jeśli powtarza się to na
tyle często, że przeszkadza, poproś administratora o zawężenie reguły.
