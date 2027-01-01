#!/usr/bin/env python3

from __future__ import annotations

import re
import sys
from pathlib import Path

WORD_MAP: dict[str, str] = {
    "urzadzenie": "urządzenie",
    "urzadzenia": "urządzenia",
    "urzadzen": "urządzeń",
    "urzadzeniach": "urządzeniach",
    "urzadzeniem": "urządzeniem",
    "urzadzeniom": "urządzeniom",
    "urzadzeniu": "urządzeniu",
    "urzadzeniami": "urządzeniami",
    "Przejdz": "Przejdź",
    "przejdz": "przejdź",
    "glowny": "główny",
    "glowna": "główna",
    "glowne": "główne",
    "glownej": "głównej",
    "Strona": "Strona",
    "tresci": "treści",
    "tresc": "treść",
    "Prosze": "Proszę",
    "prosze": "proszę",
    "proszi": "prosi",
    "wlaczyc": "włączyć",
    "Wlaczony": "Włączony",
    "wlaczony": "włączony",
    "Wlaczona": "Włączona",
    "wlaczona": "włączona",
    "Wlaczyc": "Włączyć",
    "Wylaczony": "Wyłączony",
    "wylaczony": "wyłączony",
    "Wylaczona": "Wyłączona",
    "wylaczona": "wyłączona",
    "dzialania": "działania",
    "dzialanie": "działanie",
    "przegladarki": "przeglądarki",
    "przegladarka": "przeglądarka",
    "Przegladaj": "Przeglądaj",
    "przegladaj": "przeglądaj",
    "Przejrzyj": "Przejrzyj",
    "polaczen": "połączeń",
    "polaczenie": "połączenie",
    "polaczenia": "połączenia",
    "polaczeniach": "połączeniach",
    "Polaczono": "Połączono",
    "polaczony": "połączony",
    "rozlaczy": "rozłączy",
    "rozlaczony": "rozłączony",
    "strefe": "strefę",
    "siec": "sieć",
    "sieci": "sieci",
    "Powod": "Powód",
    "powod": "powód",
    "Ostrzezenie": "Ostrzeżenie",
    "ostrzezenie": "ostrzeżenie",
    "aktywnosc": "aktywność",
    "aktywnosci": "aktywności",
    "szczegoly": "szczegóły",
    "szczegol": "szczegół",
    "szczegolowe": "szczegółowe",
    "Zarzadzaj": "Zarządzaj",
    "zarzadzaj": "zarządzaj",
    "Zarzadzanie": "Zarządzanie",
    "zarzadzanie": "zarządzanie",
    "Menedzer": "Menedżer",
    "odswiez": "odśwież",
    "Odswiez": "Odśwież",
    "odswiezaj": "odświeżaj",
    "odswiezania": "odświeżania",
    "odswiezanie": "odświeżanie",
    "Interwal": "Interwał",
    "interwal": "interwał",
    "interwale": "interwale",
    "Uzytkownik": "Użytkownik",
    "uzytkownik": "użytkownik",
    "uzytkownika": "użytkownika",
    "uzytkownikow": "użytkowników",
    "Uzytkownicy": "Użytkownicy",
    "uzytkownicy": "użytkownicy",
    "uzytkownikami": "użytkownikami",
    "uzyte": "użyte",
    "Uzyte": "Użyte",
    "uzyj": "użyj",
    "Uzyj": "Użyj",
    "Utworz": "Utwórz",
    "utworz": "utwórz",
    "utworzona": "utworzona",
    "utworzone": "utworzone",
    "Utworzyc": "Utworzyć",
    "Potwierdz": "Potwierdź",
    "potwierdz": "potwierdź",
    "Odrzuc": "Odrzuć",
    "odrzuc": "odrzuć",
    "Usun": "Usuń",
    "usun": "usuń",
    "usunac": "usunąć",
    "Usunieta": "Usunięta",
    "usunieta": "usunięta",
    "Goscie": "Goście",
    "goscie": "goście",
    "Goscinny": "Gościnny",
    "goscinny": "gościnny",
    "Ladowanie": "Ładowanie",
    "ladowanie": "ładowanie",
    "laczenie": "łączenie",
    "laczy": "łączy",
    "rozpoczac": "rozpocząć",
    "bezpieczenstwa": "bezpieczeństwa",
    "bezpieczenstwo": "bezpieczeństwo",
    "bezpieczenstwie": "bezpieczeństwie",
    "bezpieczen": "bezpieczeń",
    "regul": "reguł",
    "reguly": "reguły",
    "regule": "regułę",
    "Reguly": "Reguły",
    "dostep": "dostęp",
    "Dostep": "Dostęp",
    "dostepu": "dostępu",
    "dostepne": "dostępne",
    "dostepnych": "dostępnych",
    "niedostepny": "niedostępny",
    "dostepnej": "dostępnej",
    "nieautoryzowany": "nieautoryzowany",
    "Nieznane": "Nieznane",
    "nieznane": "nieznane",
    "Nieznany": "Nieznany",
    "nieznany": "nieznany",
    "Nieaktywne": "Nieaktywne",
    "nieaktywne": "nieaktywne",
    "ktorymi": "którymi",
    "ktory": "który",
    "ktora": "która",
    "ktore": "które",
    "ktorej": "której",
    "poczatek": "początek",
    "poczatku": "początku",
    "koniec": "koniec",
    "pozniej": "później",
    "mozna": "można",
    "moze": "może",
    "Moze": "Może",
    "mozesz": "możesz",
    "Kontrola": "Kontrola",
    "Kontrole": "Kontrole",
    "Pozwol": "Pozwól",
    "pozwol": "pozwól",
    "miedzy": "między",
    "dzierzawy": "dzierżawy",
    "Nieskonczone": "Nieskończone",
    "nieskonczone": "nieskończone",
    "Jakosc": "Jakość",
    "jakosc": "jakość",
    "przepustowosci": "przepustowości",
    "wyswietlania": "wyświetlania",
    "wyswietlana": "wyświetlana",
    "Pokaz": "Pokaż",
    "pokaz": "pokaż",
    "Wyglad": "Wygląd",
    "wyglad": "wygląd",
    "Maly": "Mały",
    "maly": "mały",
    "Sredni": "Średni",
    "sredni": "średni",
    "Duzy": "Duży",
    "duzy": "duży",
    "Male": "Małe",
    "male": "małe",
    "Grubosc": "Grubość",
    "grubosc": "grubość",
    "Przywroc": "Przywróć",
    "przywroc": "przywróć",
    "domyslne": "domyślne",
    "Zapora": "Zapora",
    "zapora": "zapora",
    "Skroty": "Skróty",
    "skroty": "skróty",
    "Skroc": "Skróć",
    "Przesun": "Przesuń",
    "przesun": "przesuń",
    "Przybliz": "Przybliż",
    "przybliz": "przybliż",
    "Oddal": "Oddal",
    "wyczysc": "wyczyść",
    "Wyczysc": "Wyczyść",
    "polecen": "poleceń",
    "polecenia": "polecenia",
    "bialej": "białej",
    "Bialej": "Białej",
    "bialego": "białego",
    "narzedzia": "narzędzia",
    "narzedzi": "narzędzi",
    "Nastepny": "Następny",
    "nastepny": "następny",
    "Nastepna": "Następna",
    "nastepna": "następna",
    "miesiecy": "miesięcy",
    "miesiac": "miesiąc",
    "chwila": "chwilą",
    "Blad": "Błąd",
    "blad": "błąd",
    "Bledy": "Błędy",
    "bledy": "błędy",
    "nieprawidlowy": "nieprawidłowy",
    "Nieprawidlowy": "Nieprawidłowy",
    "Nieprawidlowa": "Nieprawidłowa",
    "nieprawidlowa": "nieprawidłowa",
    "nieprawidlowe": "nieprawidłowe",
    "Wartosc": "Wartość",
    "wartosc": "wartość",
    "krotka": "krótka",
    "dluga": "długa",
    "pomyslnie": "pomyślnie",
    "powiodla": "powiodła",
    "Hasla": "Hasła",
    "hasla": "hasła",
    "pasuja": "pasują",
    "uprawnien": "uprawnień",
    "uprawnienia": "uprawnienia",
    "wygasla": "wygasła",
    "wygasly": "wygasły",
    "Wygasniety": "Wygaśnięty",
    "wygasniety": "wygaśnięty",
    "wygasniecia": "wygaśnięcia",
    "zalogowac": "zalogować",
    "Zalogowanych": "Zalogowanych",
    "wyzwalajace": "wyzwalające",
    "wyzwalajacych": "wyzwalających",
    "Wyzwalacze": "Wyzwalacze",
    "wyzwalajaca": "wyzwalająca",
    "aktywuja": "aktywują",
    "Niebezpieczne": "Niebezpieczne",
    "niebezpieczne": "niebezpieczne",
    "zakonczona": "zakończona",
    "zakonczone": "zakończone",
    "komunikowac": "komunikować",
    "kryptowalutowych": "kryptowalutowych",
    "wymagajacych": "wymagających",
    "wymagane": "wymagane",
    "adresem": "adresem",
    "adresy": "adresy",
    "wyswietlanej": "wyświetlanej",
    "Zrodlowy": "Źródłowy",
    "zrodlowy": "źródłowy",
    "zrodlowa": "źródłowa",
    "zrodlo": "źródło",
    "wybranym": "wybranym",
    "wybrać": "wybrać",
    "Oczekujace": "Oczekujące",
    "oczekujace": "oczekujące",
    "autoryzacje": "autoryzację",
    "autoryzacji": "autoryzacji",
    "VLANy": "VLAN-y",
    "unikalny": "unikalny",
    "unikalna": "unikalna",
    "myslnik": "myślnik",
    "podkreslenie": "podkreślenie",
    "zaczynac": "zaczynać",
    "Stale": "Stałe",
    "stale": "stałe",
    "Pelne": "Pełne",
    "pelne": "pełne",
    "Pelny": "Pełny",
    "pelny": "pełny",
    "Pelna": "Pełna",
    "pelna": "pełna",
    "Naruszenie": "Naruszenie",
    "czasu": "czasu",
    "doświadczenie": "doświadczenie",
    "zrob": "zrób",
    "Zrob": "Zrób",
    "wynikow": "wyników",
    "elementow": "elementów",
    "Rosnaco": "Rosnąco",
    "rosnaco": "rosnąco",
    "Malejaco": "Malejąco",
    "malejaco": "malejąco",
    "udostepniania": "udostępniania",
    "Podsiec": "Podsieć",
    "podsiec": "podsieć",
    "protokoly": "protokoły",
    "protokolow": "protokołów",
    "Autoryzuj": "Autoryzuj",
    "uslugi": "usługi",
    "uslug": "usług",
    "zawartosci": "zawartości",
    "architektura": "architekturą",
    "wystapil": "wystąpił",
    "zagrozenie": "zagrożenie",
    "zagrozen": "zagrożeń",
    "czekac": "czekać",
    "uwierzytelniajace": "uwierzytelniające",
    "uwierzytelniajacy": "uwierzytelniający",
    "uwierzytelniajaca": "uwierzytelniająca",
    "poswiadczenie": "poświadczenie",
    "poswiadczenia": "poświadczenia",
    "poswiadczen": "poświadczeń",
    "znakow": "znaków",
    "slowo": "słowo",
    "slowa": "słowa",
    "slow": "słów",
    "pol": "pól",
    "miec": "mieć",
    "nieprawidlowych": "nieprawidłowych",
    "prawidlowy": "prawidłowy",
    "prawidlowa": "prawidłowa",
    "prawidlowe": "prawidłowe",
    "prawidlowej": "prawidłowej",
    "powrot": "powrót",
    "fraze": "frazę",
    "slowna": "słowną",
    "kolejnosci": "kolejności",
    "przeslano": "przesłano",
    "ciagu": "ciągu",
}

_ICU_KEYWORDS = frozenset(
    {
        "plural",
        "select",
        "selectordinal",
        "offset",
        "zero",
        "one",
        "two",
        "few",
        "many",
        "other",
        "male",
        "female",
    }
)

_WORD_MAP_LOWER: dict[str, str] = {
    k.lower(): v for k, v in WORD_MAP.items() if k.lower() not in _ICU_KEYWORDS
}
_keys_sorted = sorted(_WORD_MAP_LOWER.keys(), key=len, reverse=True)
_pattern = re.compile(
    r"\b(" + "|".join(re.escape(k) for k in _keys_sorted) + r")\b",
    re.IGNORECASE,
)


def _restore_word(match: re.Match[str]) -> str:
    src = match.group(0)
    replacement = _WORD_MAP_LOWER.get(src.lower(), src)
    if src.isupper() and len(src) > 1:
        return replacement.upper()
    if src[:1].isupper():
        return replacement[:1].upper() + replacement[1:]
    return replacement[:1].lower() + replacement[1:]


def restore(line: str) -> str:
    return _pattern.sub(_restore_word, line)


def process_po(path: Path) -> tuple[int, int]:
    text = path.read_text(encoding="utf-8")
    new_lines: list[str] = []
    changed = 0

    for raw in text.splitlines(keepends=True):
        stripped = raw.lstrip()
        if stripped.startswith("msgstr ") or (
            stripped.startswith('"')
            and _in_msgstr_block(new_lines)
        ):
            rewritten = restore(raw)
            if rewritten != raw:
                changed += 1
            new_lines.append(rewritten)
        else:
            new_lines.append(raw)

    out = "".join(new_lines)
    path.write_text(out, encoding="utf-8", newline="\n")
    diac = sum(out.count(ch) for ch in "ąćęłńóśźżĄĆĘŁŃÓŚŹŻ")
    return changed, diac


def _in_msgstr_block(prev_lines: list[str]) -> bool:
    for line in reversed(prev_lines):
        s = line.strip()
        if not s:
            return False
        if s.startswith("msgstr "):
            return True
        if s.startswith("msgid "):
            return False
        if s.startswith('"'):
            continue
        return False
    return False


def main() -> int:
    po_path = Path("router/locale/pl/LC_MESSAGES/messages.po")
    if not po_path.exists():
        print(f"missing: {po_path}", file=sys.stderr)
        return 2

    changed, diac = process_po(po_path)
    print(f"lines rewritten: {changed}")
    print(f"diacritic count after: {diac}")
    if diac < 200:
        print("FAIL: diacritic count below threshold — restore is incomplete")
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
