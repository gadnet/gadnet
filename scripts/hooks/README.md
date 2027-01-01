# Pre-commit Hooks - gadnet.pl

Automatyczne walidacje kodu uruchamiane przed każdym git commit.

## Przegląd

Pre-commit hooks zapewniają jakość kodu poprzez automatyczne sprawdzanie:
- Zapobieganie cyklicznym importom
- Walidację migracji bazy danych
- Sprawdzanie poprawności endpointów FastAPI

**Wszystkie hooki są zintegrowane z `.pre-commit-config.yaml`**

## Dostępne hooki

### 🔴 KRYTYCZNY: check_config_imports.py

**Cel:** Zapobiega cyklicznym importom konfiguracji

**Co sprawdza:**
- Blokuje niebezpieczne importy na poziomie modułu: `from .config import config`
- Wymusza użycie leniwego ładowania: `from .config import get_config`
- Zapobiega błędom RuntimeError podczas startu aplikacji

**Konfiguracja w .pre-commit-config.yaml:**
```yaml
- id: prevent-config-circular-import
  name: Prevent Circular Config Imports
  entry: python scripts/hooks/check_config_imports.py
  language: system
  files: ^api/.*\.py$
  pass_filenames: true
```

**Przykład błędu:**
```python
# ❌ ZŁE - zablokowane przez hook
from ..core.config import config

# ✅ DOBRE - dozwolone
from ..core.config import get_config
```

**Dlaczego to jest krytyczne:**
Import `config` na poziomie modułu powoduje, że konfiguracją jest ładowana natychmiast podczas importu, co prowadzi do cyklicznych zależności i błędów typu:
```
ImportError: cannot import name 'config' from partially initialized module
```

---

### 🟡 WAŻNY: validate_db_migrations.py

**Cel:** Walidacja migracji bazy danych przed commitem

**Co sprawdza:**
- Konwencje nazewnictwa plików migracji
- Wykrywa konflikty/duplikaty migracji
- Weryfikuje zależności między migracjami
- Sprawdza obecność metod rollback/downgrade
- Wykrywa potencjalne problemy ze schematem

**Konfiguracja w .pre-commit-config.yaml:**
```yaml
- id: db-migration-check
  name: Database Migration Validation
  entry: python scripts/hooks/validate_db_migrations.py
  language: system
  files: ^api/.*migration.*\.py$
  require_serial: true
```

**Przykłady walidacji:**

1. **Konwencja nazewnictwa**
   ```
   ✅ 001_initial_schema.py
   ✅ 002_add_users_table.py
   ❌ migration.py (brak numeru)
   ❌ add-users-table.py (myślniki zamiast underscores)
   ```

2. **Duplikaty**
   ```
   ❌ 003_add_column.py
   ❌ 003_remove_column.py
   (Konflikt numerów!)
   ```

3. **Metody rollback**
   ```python
   # ✅ DOBRE - ma upgrade i downgrade
   def upgrade():
       op.add_column('users', sa.Column('email'))

   def downgrade():
       op.drop_column('users', 'email')
   ```

---

### 🟡 WAŻNY: validate_fastapi_routes.py

**Cel:** Walidacja endpointów FastAPI

**Co sprawdza:**
- Wykrywa duplikaty tras (route conflicts)
- Sprawdza obecność docstringów w handlerach
- Weryfikuje konwencje nazewnictwa funkcji (snake_case)
- Parsuje AST plików Python i ekstrahuje dekoratory @router

**Konfiguracja w .pre-commit-config.yaml:**
```yaml
- id: fastapi-route-validation
  name: FastAPI Route Security Validation
  entry: python scripts/hooks/validate_fastapi_routes.py
  language: system
  files: ^api/.*\.py$
  require_serial: true
```

**Przykłady walidacji:**

1. **Duplikaty tras**
   ```python
   # ❌ ZŁE - konflikt tras
   @router.get("/api/users")
   async def get_users(): ...

   @router.get("/api/users")
   async def list_users(): ...
   ```

2. **Nazewnictwo funkcji**
   ```python
   # ❌ ZŁE - camelCase
   @router.get("/api/users")
   async def getUsers(): ...

   # ✅ DOBRE - snake_case
   @router.get("/api/users")
   async def get_users(): ...
   ```

3. **Dokumentacja**
   ```python
   # ❌ ZŁE - brak docstringa
   @router.post("/api/users")
   async def create_user(user: UserCreate):
       return user

   # ✅ DOBRE - z docstringiem
   @router.post("/api/users")
   async def create_user(user: UserCreate):
       """Create a new user account."""
       return user
   ```

---

## Instalacja i użycie

### Instalacja hooks

```bash
# Zainstaluj pre-commit (jednorazowo)
pip install pre-commit

# Zainstaluj hooks w repozytorium (jednorazowo)
pre-commit install
```

### Użycie

**Automatyczne (domyślne):**
Hooks uruchamiają się automatycznie przy każdym `git commit`.

```bash
git add .
git commit -m "Add new feature"
# Hooks uruchomią się automatycznie
```

**Manualne uruchomienie:**

```bash
# Uruchom na wszystkich plikach
pre-commit run --all-files

# Uruchom konkretny hook
pre-commit run prevent-config-circular-import --all-files
pre-commit run db-migration-check --all-files
pre-commit run fastapi-route-validation --all-files

# Uruchom tylko na zmienionych plikach
pre-commit run
```

### Omijanie hooks (nie zalecane!)

```bash
# Pomiń wszystkie hooks (tylko w nagłych przypadkach!)
git commit --no-verify -m "Emergency fix"
```

**⚠️ UWAGA:** Omijanie hooks może wprowadzić błędy do kodu. Używaj tylko w absolutnie niezbędnych przypadkach!

---

## Rozwiązywanie problemów

### Hook nie uruchamia się

**Problem:** Pre-commit hook nie wykrywa błędów

**Rozwiązanie:**
```bash
# Sprawdź instalację hooks
pre-commit install --install-hooks

# Zaktualizuj konfigurację
pre-commit clean
pre-commit install --install-hooks

# Uruchom manualnie aby sprawdzić
pre-commit run --all-files
```

### Hook blokuje poprawny kod

**Problem:** Hook zgłasza fałszywe alarmy

**Rozwiązanie:**
1. Sprawdź dokładnie komunikat błędu
2. Upewnij się że kod rzeczywiście spełnia wymagania
3. Jeśli to bug w hooku, zgłoś issue

### Performance (hooks działają wolno)

**Problem:** Hooks spowalniają commity

**Rozwiązanie:**
```bash
# Uruchom tylko na zmienionych plikach (domyślne)
git commit

# Zamiast na wszystkich plikach
pre-commit run --all-files  # Wolne!
```

---

## Rozwój i testowanie hooks

### Testowanie zmian w hookach

```bash
# Edytuj hook
vim scripts/hooks/check_config_imports.py

# Przetestuj na konkretnym pliku
python scripts/hooks/check_config_imports.py api/core/auth.py

# Przetestuj przez pre-commit
pre-commit run prevent-config-circular-import --all-files
```

### Dodawanie nowego hooka

1. **Stwórz skrypt w `scripts/hooks/`:**
   ```python
   #!/usr/bin/env python3
   """My new validation hook."""
   import sys

   def main():
       # Your validation logic
       pass

   if __name__ == "__main__":
       sys.exit(main())
   ```

2. **Dodaj do `.pre-commit-config.yaml`:**
   ```yaml
   - id: my-new-hook
     name: My New Validation
     entry: python scripts/hooks/my_new_hook.py
     language: system
     files: ^api/.*\.py$
   ```

3. **Zainstaluj i przetestuj:**
   ```bash
   pre-commit install --install-hooks
   pre-commit run my-new-hook --all-files
   ```

---

## Best practices

### ✅ DO

- Uruchamiaj `pre-commit run --all-files` po większych zmianach
- Commituj małymi częściami aby hooks działały szybciej
- Czytaj komunikaty błędów z hooków - są pomocne!
- Aktualizuj hooks regularnie: `pre-commit autoupdate`

### ❌ DON'T

- Nie używaj `--no-verify` bez dobrego powodu
- Nie ignoruj błędów z hooków
- Nie modyfikuj plików w `.pre-commit-config.yaml` bez testowania
- Nie commituj jeśli hooks zgłaszają błędy

---

## Przydatne komendy

```bash
# Status hooków
pre-commit --version

# Lista dostępnych hooków
grep "id:" .pre-commit-config.yaml

# Aktualizacja hooków do najnowszych wersji
pre-commit autoupdate

# Czyszczenie cache hooków
pre-commit clean

# Odinstalowanie hooków
pre-commit uninstall

# Debug mode
pre-commit run --verbose --all-files
```

---

## Dodatkowe zasoby

- [Pre-commit framework docs](https://pre-commit.com/)
- [.pre-commit-config.yaml](../../.pre-commit-config.yaml) - Pełna konfiguracja
- [Zgłoś problem](https://github.com/gadnet/gadnet/issues)

---

**Ostatnia aktualizacja:** 2025-11-23
**Wersja:** 2.0 (po reorganizacji struktury)
