from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT / "scripts" / "tools"))

from i18n_export_js import SETUP_SOURCES  # noqa: E402

_CALL = re.compile(
    r"""(?:(?<![\w$])_|(?<![\w$])t|\.t)\(\s*['"]([A-Za-z][\w-]*(?:\.[\w-]+)+)['"]\s*([,)])"""
)
_JS = [p for p in SETUP_SOURCES if p.endswith(".js") and (_ROOT / p).exists()]
_SETUP_PL = json.loads(
    (_ROOT / "router/api/static/data/i18n/pl/setup.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("rel", _JS)
def test_every_setup_translation_has_an_english_fallback(rel: str) -> None:
    src = (_ROOT / rel).read_text(encoding="utf-8")
    missing = [
        key
        for m in _CALL.finditer(src)
        for key in [m.group(1)]
        if m.group(2) == ")" or not src[m.end() :].lstrip().startswith(("'", '"', "`"))
    ]
    assert (
        not missing
    ), f"{rel}: translator calls without an English fallback: {missing}"


@pytest.mark.parametrize("rel", _JS)
def test_every_setup_key_has_a_polish_entry(rel: str) -> None:
    src = (_ROOT / rel).read_text(encoding="utf-8")
    keys = {m.group(1) for m in _CALL.finditer(src)}
    missing = sorted(k for k in keys if not _SETUP_PL.get(k))
    assert not missing, f"{rel}: keys without Polish in setup.json: {missing}"
