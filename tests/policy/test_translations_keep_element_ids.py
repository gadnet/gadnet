from __future__ import annotations

import gettext
import re
from pathlib import Path

import pytest

LOCALE = Path("router/locale")
ID_ATTR = re.compile(r'\bid="([^"]*)"')


def _catalogs() -> list[str]:
    return sorted(
        p.parent.parent.name for p in LOCALE.glob("*/LC_MESSAGES/messages.mo")
    )


@pytest.mark.parametrize("lang", _catalogs())
def test_every_translated_element_id_survives(lang: str) -> None:
    with open(LOCALE / lang / "LC_MESSAGES" / "messages.mo", "rb") as fh:
        catalog = gettext.GNUTranslations(fh)

    bad = []
    for msgid, msgstr in catalog._catalog.items():  # noqa: SLF001
        if not isinstance(msgid, str) or not msgstr or 'id="' not in msgid:
            continue
        want = sorted(ID_ATTR.findall(msgid))
        got = sorted(ID_ATTR.findall(msgstr))
        if want != got or '\\"' in msgstr:
            bad.append(f"{want} -> {got}: {msgstr[:90]!r}")

    assert not bad, f"{lang}: translations that lose element ids:\n  " + "\n  ".join(
        bad[:20]
    )


def test_the_wizard_username_line_keeps_its_id() -> None:
    translations = gettext.translation(
        "messages", localedir="router/locale", languages=["pl"]
    )
    source = '<strong>Username:</strong> <span id="cert-username">admin</span>'
    rendered = translations.gettext(source)
    assert rendered != source, "msgid drifted - PL fell back to EN"
    assert '<span id="cert-username">' in rendered, rendered
