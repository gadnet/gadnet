from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_EN = _ROOT / "router/api" / "static" / "js" / "i18n.js"
_PL = _ROOT / "router/api" / "static" / "data" / "i18n" / "pl" / "messages.json"

_MODULES = [
    _ROOT / "router/api" / "static" / "js" / "network-map.js",
    _ROOT / "router/api" / "static" / "js" / "network-map-app.js",
    _ROOT / "router/api" / "static" / "js" / "connection-builder.js",
    _ROOT / "router/api" / "static" / "js" / "device-editor.js",
    _ROOT / "router/api" / "static" / "js" / "network-map-reachability.js",
]

_CALL = re.compile(r"\bt\(\s*'([A-Za-z0-9_.]+)'")
_REACH_LITERAL = re.compile(r"'(networkMap\.reach\.[A-Za-z0-9_.]+)'")
_ENTRY = re.compile(r"'([A-Za-z0-9_.]+)'\s*:")


@pytest.fixture(scope="module")
def used_keys() -> set[str]:
    keys: set[str] = set()
    for path in _MODULES:
        if not path.exists():
            pytest.skip(f"{path.name} missing")
        text = path.read_text(encoding="utf-8")
        keys |= set(_CALL.findall(text))
        keys |= set(_REACH_LITERAL.findall(text))
    assert keys, "no t() calls found - the regex or the modules moved"
    return keys


@pytest.fixture(scope="module")
def english() -> set[str]:
    return set(_ENTRY.findall(_EN.read_text(encoding="utf-8")))


@pytest.fixture(scope="module")
def polish() -> set[str]:
    return set(json.loads(_PL.read_text(encoding="utf-8")))


def test_every_key_exists_in_english(used_keys: set[str], english: set[str]) -> None:
    missing = sorted(used_keys - english)
    assert not missing, (
        "t() calls with no English entry - these render as the raw key on "
        f"screen: {missing}"
    )


def test_every_key_exists_in_polish(used_keys: set[str], polish: set[str]) -> None:
    missing = sorted(used_keys - polish)
    assert not missing, f"t() calls with no Polish entry: {missing}"


def test_the_scan_still_sees_a_realistic_number_of_keys(used_keys: set[str]) -> None:
    assert len(used_keys) > 50, (
        f"only {len(used_keys)} keys found across {len(_MODULES)} modules - "
        "the t() call pattern probably changed"
    )
