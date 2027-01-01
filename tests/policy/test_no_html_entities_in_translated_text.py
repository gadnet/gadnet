from __future__ import annotations

import gettext
import re
from pathlib import Path

import pytest

TPL = Path("router/api/templates")
POT = Path("router/locale/messages.pot")

TYPOGRAPHIC = re.compile(
    r"&(?:mdash|ndash|rarr|larr|harr|hellip|nbsp|copy|reg|trade|laquo|raquo"
    r"|ldquo|rdquo|lsquo|rsquo|times|middot|deg|bull);"
    r"|&#\d+;|&#x[0-9a-fA-F]+;"
)

STRUCTURAL = re.compile(r"&(?:amp|lt|gt|quot|apos);")

CALL = re.compile(r"""_\(\s*('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")""")

SAFE = re.compile(r"\|\s*safe")


def _mask_comments(src: str) -> str:
    return re.sub(
        r"{#.*?#}", lambda m: "\n" * m.group(0).count("\n"), src, flags=re.DOTALL
    )


def _offenders(src: str) -> list[tuple[int, str]]:
    masked = _mask_comments(src)
    hits: list[tuple[int, str]] = []

    for match in CALL.finditer(masked):
        literal = match.group(1)
        line = masked[: match.start()].count("\n") + 1

        rest = masked[match.end() : masked.find("\n", match.end())]
        nxt = rest.find("_(")
        is_safe = bool(SAFE.search(rest[:nxt] if nxt != -1 else rest))

        for entity in TYPOGRAPHIC.findall(literal):
            hits.append((line, f"{entity} -> use the character itself"))
        if not is_safe:
            for entity in STRUCTURAL.findall(literal):
                hits.append((line, f"{entity} in a string rendered without | safe"))

    return hits


def _templates() -> list[Path]:
    return sorted(TPL.rglob("*.html"))


def test_templates_exist() -> None:
    assert _templates(), "no templates found - is the test running from repo root?"


@pytest.mark.parametrize(
    "path", _templates(), ids=lambda p: str(p.relative_to(TPL)).replace("\\", "/")
)
def test_no_html_entity_inside_a_translated_string(path: Path) -> None:
    hits = _offenders(path.read_text(encoding="utf-8"))
    detail = "\n".join(f"  line {line}: {what}" for line, what in hits[:20])
    assert not hits, f"HTML entity inside _() in {path}:\n{detail}"


def test_extracted_catalog_carries_no_typographic_entity() -> None:
    if not POT.exists():
        pytest.skip("messages.pot missing - run pybabel extract")

    bad = [
        (i + 1, line.strip())
        for i, line in enumerate(POT.read_text(encoding="utf-8").splitlines())
        if line.startswith(('msgid "', '"')) and TYPOGRAPHIC.search(line)
    ]
    detail = "\n".join(f"  line {line}: {text[:100]}" for line, text in bad[:20])
    assert not bad, f"typographic entity in a msgid:\n{detail}"


def test_polish_renders_a_real_em_dash() -> None:
    try:
        translations = gettext.translation(
            "messages", localedir="router/locale", languages=["pl"]
        )
    except FileNotFoundError:  # pragma: no cover
        pytest.skip("compiled pl catalog missing")

    source = "If this page closes — or you opened it from a Windows network login popup"
    translated = translations.gettext(source)

    assert translated != source, "msgid drifted from the catalog - PL fell back to EN"
    assert "—" in translated, translated
    assert "&mdash;" not in translated, translated
