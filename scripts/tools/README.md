# Narzędzia deweloperskie - gadnet.pl

Zestaw narzędzi pomocniczych dla developerów i administratorów.

## Przegląd

Ten katalog zawiera narzędzia używane manualnie podczas developmentu, audytu i troubleshootingu projektu GADNET. W przeciwieństwie do pre-commit hooks, te narzędzia nie są uruchamiane automatycznie.

## Dostępne narzędzia

### clean_workspace.py

Sprząta starsze lokalne pliki wydań i pliki z pamięci podręcznych po 7 dniach.
Starsze wydania usuwa po sprawdzeniu sumy SHA-256 nowszego artefaktu.
Zachowuje katalogi robocze Git i pliki potrzebne do wznowienia publikacji.

```bash
python3 scripts/tools/clean_workspace.py          # podgląd
python3 scripts/tools/clean_workspace.py --apply  # sprzątanie
```

Udana kompilacja obrazu uruchamia sprzątanie automatycznie.
Ustaw `GADNET_WORKSPACE_CLEANUP=0`, aby pominąć je dla danej kompilacji.
Archiwum wysyłki jest usuwane po potwierdzeniu publikacji.

### 🌍 i18n_extract.py

**Cel:** Ekstrakcja tekstów do tłumaczenia z kodu Python

**Użycie:**
```bash
# Ekstrakcja wszystkich stringów oznaczonych do tłumaczenia
python scripts/tools/i18n_extract.py
```

**Co robi:**
- Używa `pybabel extract` do wyciągania stringów
- Znajduje wszystkie wywołania `_()`, `gettext()`, `ngettext()` oraz
  `N_()` (marker bez tłumaczenia - katalog ustawień w settings_schema.py)
- Tworzy/aktualizuje `router/locale/messages.pot` (szablon tłumaczeń)
- Używa konfiguracji z `babel.cfg`

**Kiedy używać:**
- Po dodaniu nowych tekstów do interfejsu
- Przed rozpoczęciem procesu tłumaczenia
- W ramach workflow i18n

**Dokumentacja:**
Zobacz [api/i18n/README.md](../../router/api/i18n/README.md) dla pełnego workflow tłumaczeń.

**Przykład workflow:**
```bash
# 1. Ekstrakcja stringów
python scripts/tools/i18n_extract.py

# 2. Aktualizacja plików .po
pybabel update -i router/locale/messages.pot -d router/locale -l pl

# 3. Edycja tłumaczeń
vim router/locale/pl/LC_MESSAGES/messages.po

# 4. Kompilacja
pybabel compile -d router/locale
```

---

### 📦 analyze_dependencies.py

**Cel:** Audyt zależności projektu

**Użycie:**
```bash
python scripts/tools/analyze_dependencies.py
```

**Co robi:**
- Skanuje wszystkie pliki Python w projekcie
- Ekstrahuje wszystkie importy
- Porównuje z `requirements.txt`
- Identyfikuje:
  - **Brakujące pakiety** - używane w kodzie, ale nie w requirements.txt
  - **Nieużywane pakiety** - w requirements.txt, ale nie używane w kodzie
  - **Wbudowane moduły** - stdlib Pythona
  - **Lokalne moduły** - moduły projektu

**Kiedy używać:**
- Przed deploymentem (weryfikacja zależności)
- Po dodaniu nowych bibliotek
- Podczas audytu bezpieczeństwa
- Przy czyszczeniu nieużywanych zależności

**Przykładowy output:**
```
=== DEPENDENCY ANALYSIS REPORT ===

📋 USED IN CODE:
  - fastapi (external)
  - pydantic (external)
  - redis (external)
  - sys (builtin)
  - api.core.auth (local)

❌ MISSING IN requirements.txt:
  - some-new-package (używane w api/routes/new.py)

⚠️ UNUSED IN CODE:
  - old-package==1.2.3 (można usunąć)

✅ All critical dependencies satisfied!
```

---

### 🔍 verify_imports.py

**Cel:** Weryfikacja wszystkich importów przed deploymentem

**Użycie:**
```bash
python scripts/tools/verify_imports.py
```

**Co robi:**
- Testuje importy bibliotek standardowych Python
- Weryfikuje frameworki (FastAPI, Pydantic, Uvicorn)
- Sprawdza security libraries (PyJWT, Argon2, cryptography)
- Testuje biblioteki sieciowe i ML (sklearn, numpy)
- Sprawdza moduły aplikacji GADNET
- Wykrywa platformę (Raspberry Pi 5)
- Generuje raport gotowości

**Kiedy używać:**
- Przed deploymentem na Raspberry Pi
- Po update zależności
- Przy setupie nowego środowiska
- Do debugowania problemów z importami

**Przykładowy output:**
```
=== IMPORT VERIFICATION ===

✅ Standard Library:
   sys, os, pathlib, asyncio

✅ Frameworks:
   fastapi, uvicorn, pydantic

✅ Security:
   jwt, argon2, cryptography

⚠️ Platform Detection:
   Running on: Raspberry Pi 5 (aarch64)

❌ MISSING:
   - some-package not installed

RESULT: 45/47 imports successful (95.7%)
Ready for deployment: NO
```

---

### 🔐 fix-env-permissions.sh

**Cel:** Naprawa uprawnień pliku .env na Raspberry Pi

**Użycie:**
```bash
sudo ./scripts/tools/fix-env-permissions.sh
```

**Co robi:**
- Tworzy użytkownika i grupę `gadnet` (jeśli nie istnieją)
- Ustawia uprawnienia dla `/etc/gadnet/config.env` (root:gadnet, 640)
- Tworzy symlink `/opt/gadnet/.env` → `/etc/gadnet/config.env`
- Weryfikuje możliwość odczytu przez użytkownika gadnet
- Naprawia typowe problemy z uprawnieniami

**Kiedy używać:**
- Gdy aplikacja nie może odczytać .env
- Po fresh install na Raspberry Pi
- Przy błędach "Permission denied" dla config.env
- W procedurach troubleshooting

**Przykładowy output:**
```
=== Fixing .env permissions ===

✅ User 'gadnet' exists
✅ Group 'gadnet' exists
✅ /etc/gadnet/config.env permissions: 640 (root:gadnet)
✅ Symlink created: /opt/gadnet/.env → /etc/gadnet/config.env
✅ User 'gadnet' can read config.env

All permissions fixed successfully!
```

**Typowe problemy rozwiązywane przez ten skrypt:**
```
# Problem 1: Aplikacja nie może odczytać .env
ERROR: PermissionError: [Errno 13] Permission denied: '/etc/gadnet/config.env'
Rozwiązanie: sudo ./scripts/tools/fix-env-permissions.sh

# Problem 2: Użytkownik gadnet nie istnieje
ERROR: User 'gadnet' not found
Rozwiązanie: Ten skrypt utworzy użytkownika automatycznie

# Problem 3: Brak symlinka
ERROR: FileNotFoundError: '/opt/gadnet/.env'
Rozwiązanie: Ten skrypt utworzy symlink
```

---

## Przewodnik użycia

### Dla developerów

**Workflow tłumaczeń:**
```bash
# 1. Dodaj nowe teksty w kodzie z _()
error_msg = _("User not found")

# 2. Wyekstrahuj do .pot
python scripts/tools/i18n_extract.py

# 3. Zaktualizuj tłumaczenia
pybabel update -i router/locale/messages.pot -d router/locale -l pl

# 4. Przetłumacz i skompiluj
vim router/locale/pl/LC_MESSAGES/messages.po
pybabel compile -d router/locale
```

**Audyt zależności:**
```bash
# Przed deploymentem - sprawdź zależności
python scripts/tools/analyze_dependencies.py

# Jeśli są brakujące pakiety, dodaj do requirements.txt
echo "new-package==1.0.0" >> requirements.txt

# Jeśli są nieużywane, usuń z requirements.txt
```

**Weryfikacja przed deploymentem:**
```bash
# Sprawdź czy wszystko się importuje
python scripts/tools/verify_imports.py

# Jeśli są błędy, zainstaluj brakujące pakiety
pip install missing-package
```

### Dla administratorów

**Setup po instalacji:**
```bash
# 1. Napraw uprawnienia .env
sudo ./scripts/tools/fix-env-permissions.sh

# 2. Zweryfikuj importy
python scripts/tools/verify_imports.py

# 3. Jeśli OK, uruchom aplikację
sudo rc-service gadnet start
```

**Troubleshooting:**
```bash
# Problem z uprawnieniami .env
sudo ./scripts/tools/fix-env-permissions.sh

# Problem z importami
python scripts/tools/verify_imports.py
# Zainstaluj brakujące pakiety z output
```

---

## Integracja z workflow

### CI/CD Pipeline (przykład)

```yaml
# .github/workflows/deploy.yml
steps:
  - name: Verify dependencies
    run: python scripts/tools/analyze_dependencies.py

  - name: Verify imports
    run: python scripts/tools/verify_imports.py

  - name: Extract i18n strings
    run: python scripts/tools/i18n_extract.py

  - name: Check for missing translations
    run: git diff --exit-code router/locale/messages.pot
```

### Pre-deployment Checklist

```bash
#!/bin/bash
# pre-deploy.sh

echo "Running pre-deployment checks..."

# 1. Dependency audit
echo "1. Checking dependencies..."
python scripts/tools/analyze_dependencies.py || exit 1

# 2. Import verification
echo "2. Verifying imports..."
python scripts/tools/verify_imports.py || exit 1

# 3. i18n check
echo "3. Checking translations..."
python scripts/tools/i18n_extract.py
git diff --quiet router/locale/messages.pot || {
    echo "⚠️  Warning: Untranslated strings detected"
}

echo "✅ All checks passed! Ready to deploy."
```

---

## Best Practices

### ✅ DO

- Uruchamiaj `analyze_dependencies.py` przed każdym deploymentem
- Używaj `verify_imports.py` w CI/CD pipeline
- Regularnie aktualizuj tłumaczenia z `i18n_extract.py`
- Commituj zmiany w `requirements.txt` po dodaniu zależności
- Używaj `fix-env-permissions.sh` w dokumentacji troubleshooting

### ❌ DON'T

- Nie commituj `.env` do repozytorium
- Nie uruchamiaj `fix-env-permissions.sh` bez sudo
- Nie ignoruj warningu z `analyze_dependencies.py`
- Nie deployuj gdy `verify_imports.py` wykrywa błędy
- Nie modyfikuj `messages.pot` ręcznie (użyj i18n_extract.py)

---

## Rozwiązywanie problemów

### Narzędzie nie działa

**Problem:** `ModuleNotFoundError` podczas uruchamiania narzędzia

**Rozwiązanie:**
```bash
# Upewnij się że jesteś w głównym katalogu projektu
cd /path/to/gadnet

# Zainstaluj zależności
pip install -r requirements.txt

# Uruchom ponownie
python scripts/tools/analyze_dependencies.py
```

### Permission Denied

**Problem:** Brak uprawnień do uruchomienia skryptu

**Rozwiązanie:**
```bash
# Dla skryptów .sh
chmod +x scripts/tools/fix-env-permissions.sh

# Dla skryptów Python nie potrzeba chmod
python scripts/tools/i18n_extract.py
```

### Nieaktualne wyniki

**Problem:** Narzędzie pokazuje stare dane

**Rozwiązanie:**
```bash
# Usuń cache Pythona
find . -type d -name __pycache__ -exec rm -rf {} +
find . -type f -name "*.pyc" -delete

# Uruchom ponownie
python scripts/tools/verify_imports.py
```

---

## Rozwój narzędzi

### Dodawanie nowego narzędzia

1. **Utwórz plik w `scripts/tools/`:**
   ```python
   #!/usr/bin/env python3
   """My new tool."""

   def main():
       print("Tool running...")
       # Your logic here

   if __name__ == "__main__":
       main()
   ```

2. **Dodaj dokumentację w tym README:**
   ```markdown
   ### 🔧 my_new_tool.py

   **Cel:** Description

   **Użycie:**
   ```bash
   python scripts/tools/my_new_tool.py
   ```
   ```

3. **Dodaj do pre-deployment checklist (jeśli potrzebne)**

---

## Dodatkowe zasoby

- [i18n Documentation](../../router/api/i18n/README.md)
- [Pre-commit Hooks](../hooks/README.md)
- [Network Tools](../../router/scripts/network/README.md)
- [Main Scripts README](../README.md)

---

**Ostatnia aktualizacja:** 2025-11-23
**Wersja:** 2.0 (po reorganizacji struktury)
