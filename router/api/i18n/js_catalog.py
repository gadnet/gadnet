from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from .translator import DEFAULT_LANGUAGE, get_current_language

_DATA_DIR = Path(__file__).resolve().parent.parent / "static" / "data" / "i18n"


@lru_cache(maxsize=8)
def _load_setup_catalog(language: str) -> dict[str, str]:
    try:
        data = json.loads((_DATA_DIR / language / "setup.json").read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in data.items() if isinstance(v, str)}


def setup_i18n_catalog() -> dict[str, str]:
    language = get_current_language()
    if language == DEFAULT_LANGUAGE:
        return {}
    return _load_setup_catalog(language)
