from __future__ import annotations

import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_FAQ_ROOT = _ROOT / "docs" / "faq"
_INSTALL_SH = _ROOT / "image" / "build-lib" / "gadnet-install.sh"

_SLUG_SOURCES = {
    "router/api/detection/fraud_analyzer.py": "_DEFAULT_FRAUD_TOPIC",
    "router/api/updates/checker.py": "_UPDATE_TOPIC",
}

_VALID_SEVERITIES = {"info", "warning", "critical"}


def _referenced_slugs() -> dict[str, str]:
    found: dict[str, str] = {}
    for relative, name in _SLUG_SOURCES.items():
        path = _ROOT / relative
        assert path.exists(), f"{relative} is missing"
        match = re.search(
            rf'^{re.escape(name)}\s*=\s*"([a-z0-9][a-z0-9-]*)"',
            path.read_text(encoding="utf-8"),
            re.MULTILINE,
        )
        assert match, f"{name} not found in {relative}"
        found[match.group(1)] = relative
    return found


def _locale_dirs() -> list[Path]:
    return sorted(p for p in _FAQ_ROOT.iterdir() if p.is_dir())


def test_faq_content_directory_exists():
    assert _FAQ_ROOT.is_dir(), "docs/faq/ is missing"
    assert _locale_dirs(), "docs/faq/ has no language subdirectories"


@pytest.mark.parametrize("slug,source", sorted(_referenced_slugs().items()))
def test_referenced_topic_exists_in_english(slug, source):
    assert (
        _FAQ_ROOT / "en" / f"{slug}.md"
    ).is_file(), f"{source} links to topic {slug!r} with no docs/faq/en/{slug}.md"


def test_locales_ship_the_same_topics():
    per_locale = {d.name: {p.stem for p in d.glob("*.md")} for d in _locale_dirs()}
    english = per_locale.get("en", set())
    for locale, slugs in per_locale.items():
        if locale == "en":
            continue
        missing = english - slugs
        assert not missing, f"locale {locale} is missing topics: {sorted(missing)}"


def test_every_topic_declares_usable_front_matter():
    for locale_dir in _locale_dirs():
        for path in sorted(locale_dir.glob("*.md")):
            head = path.read_text(encoding="utf-8").split("\n\n", 1)[0]
            meta = dict(line.split(":", 1) for line in head.splitlines() if ":" in line)
            meta = {k.strip().lower(): v.strip() for k, v in meta.items()}
            rel = path.relative_to(_ROOT)
            assert meta.get("title"), f"{rel} has no 'title:' front-matter"
            severity = meta.get("severity", "")
            assert (
                severity in _VALID_SEVERITIES
            ), f"{rel} has severity {severity!r}, expected one of {_VALID_SEVERITIES}"


def test_install_script_copies_the_faq_into_the_image():
    assert _INSTALL_SH.exists(), "gadnet-install.sh is missing"
    text = _INSTALL_SH.read_text(encoding="utf-8")
    assert "docs/faq" in text, (
        "gadnet-install.sh does not copy docs/faq - the FAQ renders in dev and "
        "404s on the device, exactly as the runbook viewer once did"
    )
