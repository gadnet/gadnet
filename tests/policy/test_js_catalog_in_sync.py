from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_EXPORTER = _ROOT / "scripts" / "tools" / "i18n_export_js.py"
_PL = _ROOT / "router/api" / "static" / "data" / "i18n" / "pl"


def test_generated_catalogues_are_fresh() -> None:
    result = subprocess.run(
        [sys.executable, str(_EXPORTER), "--check"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        cwd=_ROOT,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_catalog_js_carries_the_same_data_as_messages_json() -> None:
    messages = json.loads((_PL / "messages.json").read_text(encoding="utf-8"))
    js = (_PL / "catalog.js").read_text(encoding="utf-8")
    prefix = "window.__GADNET_I18N_CATALOG__ = "
    body = js[js.index(prefix) + len(prefix) :].rstrip().rstrip(";")
    assert json.loads(body) == messages


def test_setup_subset_is_a_subset() -> None:
    messages = json.loads((_PL / "messages.json").read_text(encoding="utf-8"))
    setup = json.loads((_PL / "setup.json").read_text(encoding="utf-8"))
    assert all(messages.get(k) == v for k, v in setup.items())
