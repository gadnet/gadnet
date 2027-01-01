from __future__ import annotations

import re
from pathlib import Path

import pytest

TPL = Path("router/api/templates")

CLEANED = [
    "dns_filter.html",
    "admin_certificates.html",
    "setup_page.html",
    "admin_dashboard.html",
    "active_sessions.html",
    "push_protection.html",
    "smart_home.html",
    "network_map.html",
]

TRANSLATABLE_ATTRS = ("placeholder", "title", "aria-label")

TEXT = re.compile(r">\s*([A-Za-z][A-Za-z0-9 ,.'’!?/&()+:%-]{2,})\s*<")
ATTR = re.compile(
    r"\b(" + "|".join(TRANSLATABLE_ATTRS) + r')="([^"{}]*[A-Za-z][^"{}]*)"'
)

ALLOWED = {"px", "ms", "id", "ok"}


def _mask_non_markup(src: str) -> str:
    for pattern in (
        r"<script\b.*?</script>",
        r"<style\b.*?</style>",
        r"{#.*?#}",
    ):
        src = re.sub(
            pattern, lambda m: "\n" * m.group(0).count("\n"), src, flags=re.DOTALL
        )
    return src


def _unwrapped(src: str) -> list[tuple[int, str]]:
    masked = _mask_non_markup(src)
    hits: list[tuple[int, str]] = []

    for match in TEXT.finditer(masked):
        chunk = match.group(1).strip()
        if chunk.lower() in ALLOWED:
            continue
        context = masked[max(0, match.start() - 140) : match.end()]
        if "_(" in context or "{{" in context or "{%" in context:
            continue
        hits.append((masked[: match.start()].count("\n") + 1, chunk))

    for match in ATTR.finditer(masked):
        value = match.group(2).strip()
        if not value or value.lower() in ALLOWED:
            continue
        hits.append((masked[: match.start()].count("\n") + 1, match.group(0)))

    return hits


@pytest.mark.parametrize("name", CLEANED)
def test_template_has_no_unwrapped_user_text(name: str) -> None:
    path = TPL / name
    if not path.exists():
        pytest.skip(f"{name} missing")

    hits = _unwrapped(path.read_text(encoding="utf-8"))

    detail = "\n".join(f"  line {line}: {text}" for line, text in hits[:20])
    assert not hits, f"untranslatable strings in {name}:\n{detail}"


def test_no_runtime_i18n_mechanism_is_assumed() -> None:
    i18n_js = Path("router/api/static/js/i18n.js")
    if not i18n_js.exists():
        pytest.skip("i18n.js missing")
    assert "data-i18n" not in i18n_js.read_text(encoding="utf-8")


def test_polish_catalog_translates_the_swept_strings() -> None:
    import gettext

    try:
        translations = gettext.translation(
            "messages", localedir="router/locale", languages=["pl"]
        )
    except FileNotFoundError:  # pragma: no cover
        pytest.skip("compiled pl catalog missing")

    samples = {
        "Blacklist": "Czarna lista",
        "All Types": "Wszystkie typy",
        "Bulk Import": "Import zbiorczy",
        "Search domains": "Szukaj domen",
        "Terminate Selected": "Zakończ wybrane",
        "Restore CA from Backup": "Przywróć CA z kopii zapasowej",
        "Overview": "Przegląd",
        "What the cards below show": "Co pokazują karty poniżej",
        "Select a card to jump to it.": "Wybierz kartę, aby do niej przejść.",
        "Router health": "Stan routera",
        "Website filtering (DNS)": "Filtrowanie stron (DNS)",
    }
    for source, expected in samples.items():
        assert translations.gettext(source) == expected, source

    assert translations.gettext("RSA 2048") == "RSA 2048"
