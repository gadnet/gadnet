# Internationalization (i18n) System for gadnet.pl

## Overview

This directory contains the internationalization (i18n) system for gadnet.pl Zero Trust Router. The system supports multiple languages and automatic language detection.

## Architecture

- **translator.py** - Core translation functions using gettext
- **middleware** - FastAPI middleware for automatic language detection

## Supported Languages

- **en** (English) - Default language
- **pl** (Polski) - Polish translation

## Directory Structure

```
api/i18n/
├── __init__.py          # Package exports
├── translator.py        # Translation engine
└── README.md           # This file

locale/                  # Translation files
├── en/
│   └── LC_MESSAGES/
│       ├── messages.po  # English source strings
│       └── messages.mo  # Compiled catalog
└── pl/
    └── LC_MESSAGES/
        ├── messages.po  # Polish translations
        └── messages.mo  # Compiled catalog
```

## Usage

### In Code

```python
from api.i18n import _, gettext, ngettext, format_message

# Simple translation
error_msg = _("User not found")

# Translation with explicit function name
success_msg = gettext("Operation completed successfully")

# Plural forms
msg = ngettext("1 file deleted", "{n} files deleted", count)

# Formatted translation
greeting = format_message("Hello {name}!", name="John")
```

### In FastAPI Routes

```python
from fastapi import APIRouter
from api.i18n import _

router = APIRouter()

@router.get("/api/status")
async def get_status():
    return {
        "message": _("System is operational"),
        "status": "ok"
    }
```

### Language Selection

There is exactly one UI language per router: `UI_LANGUAGE` in
`config/system.conf` (`en` or `pl`, default `en`), editable from the admin
settings page. The browser's `Accept-Language`, cookies and `?lang=` are
ignored on purpose - every surface (port-80 captive portal, the 8443 wizard,
admin.gadnet, push labels from the worker) must render the same language, and
only a process-wide setting reaches the port-80 thread and the worker.

`get_current_language()` returns that value. `set_language()` exists only so
tests can override it for one context.

## Workflow for Developers

### 1. Extract Translatable Strings

Extract all strings marked for translation:

```bash
# Extract strings from Python code
pybabel extract -F babel.cfg -k _ -k gettext -k ngettext:1,2 -k N_ -o router/locale/messages.pot router/api/

# Or use the provided script
python scripts/tools/i18n_extract.py
```

### 2. Update Translation Files

```bash
# Update Polish translation file
pybabel update -i router/locale/messages.pot -d router/locale -l pl

# Or create new language
pybabel init -i router/locale/messages.pot -d router/locale -l de
```

### 3. Translate Strings

Edit `router/locale/pl/LC_MESSAGES/messages.po`:

```po
msgid "User not found"
msgstr "Użytkownik nie został znaleziony"

msgid "Hello {name}!"
msgstr "Witaj {name}!"
```

### 4. Compile Translations

```bash
# Compile all translations
pybabel compile -d router/locale

# Or use the provided script
python scripts/i18n_compile.py
```

### 5. Test

```bash
# Run i18n tests
pytest tests/test_i18n.py -v
```

## Best Practices

### DO ✅

```python
# Use translation function
error = _("Invalid password")

# Use format strings for variables
msg = _("Welcome {name}").format(name=username)

# Use ngettext for plurals
files = ngettext("1 file", "{n} files", count)

# Keep strings simple and clear
status = _("Connection successful")
```

### DON'T ❌

```python
# Don't concatenate strings
msg = _("Welcome") + " " + username  # ❌ Bad

# Don't use f-strings with translations
msg = _(f"Welcome {username}")  # ❌ Bad - can't extract

# Don't translate technical terms
error = _("HTTP")  # ❌ Bad - keep technical terms

# Don't use complex formatting in strings
msg = _("User: {} Status: {}".format(user, status))  # ❌ Bad
```

## Configuration

### babel.cfg

Configures which files to extract strings from:

```ini
[python: **.py]
encoding = utf-8

[jinja2: **/templates/**.html]
encoding = utf-8
```

### Application Initialization

```python
from api.i18n import init_i18n

# Initialize i18n system at startup
init_i18n()
```

## Testing

```python
import pytest
from api.i18n import set_language, _

def test_polish_translation():
    set_language('pl')
    assert _("User not found") == "Użytkownik nie został znaleziony"

def test_english_fallback():
    set_language('en')
    assert _("User not found") == "User not found"
```

## Adding New Languages

1. Initialize new language catalog:
   ```bash
   pybabel init -i router/locale/messages.pot -d router/locale -l de
   ```

2. Add language to `AVAILABLE_LANGUAGES` in `translator.py`:
   ```python
   AVAILABLE_LANGUAGES = ['en', 'pl', 'de']
   ```

3. Translate strings in `router/locale/de/LC_MESSAGES/messages.po`

4. Compile translations:
   ```bash
   pybabel compile -d router/locale
   ```

## Troubleshooting

### Translation not showing

1. Check if translation file exists: `router/locale/pl/LC_MESSAGES/messages.mo`
2. Verify translation is compiled: `pybabel compile -d router/locale`
3. Check if string is marked for translation: Use `_()` function
4. Verify language is set correctly: `get_current_language()`

### Extract not finding strings

1. Check `babel.cfg` configuration
2. Verify using `_()` or `gettext()` functions
3. Ensure not using f-strings with translations

### Page shows the wrong language

1. Check `UI_LANGUAGE` in `/etc/gadnet/system.conf`
2. After changing it, restart `gadnet` so the worker processes follow

## Resources

- [GNU gettext documentation](https://www.gnu.org/software/gettext/)
- [Babel documentation](https://babel.pocoo.org/)
- [Python i18n best practices](https://phrase.com/blog/posts/i18n-advantages-babel-python/)
