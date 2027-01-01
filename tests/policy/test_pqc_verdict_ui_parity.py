from __future__ import annotations

import ast
import json
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_PQC_STATUS = _ROOT / "router/api" / "admin" / "routes" / "pqc_status.py"
_DASHBOARD_JS = _ROOT / "router/api" / "static" / "js" / "admin-dashboard.js"
_I18N_JS = _ROOT / "router/api" / "static" / "js" / "i18n.js"
_PL_CATALOGUE = (
    _ROOT / "router/api" / "static" / "data" / "i18n" / "pl" / "messages.json"
)

_CLIENT_ONLY_VERDICTS = {"PENDING", "UNKNOWN"}


def _server_verdicts() -> set[str]:
    tree = ast.parse(_PQC_STATUS.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_compute_verdict":
            annotation = node.returns
            assert annotation is not None, "_compute_verdict lost its return type"
            return {
                elt.value
                for elt in ast.walk(annotation)
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
            }
    raise AssertionError("_compute_verdict not found in api/admin/routes/pqc_status.py")


def _client_verdict_states() -> dict[str, str]:
    source = _DASHBOARD_JS.read_text(encoding="utf-8")
    match = re.search(r"const vState = \{(.*?)\}\[verdict\]", source, re.DOTALL)
    assert match, "vState map not found in admin-dashboard.js renderCryptoSummary()"
    return dict(re.findall(r"([A-Z_]+):\s*'([a-z]+)'", match.group(1)))


def test_every_server_verdict_has_a_badge_state():
    missing = _server_verdicts() - set(_client_verdict_states())
    assert not missing, (
        f"PQC verdicts {sorted(missing)} are returned by _compute_verdict but "
        "absent from the vState map in admin-dashboard.js - they render as the "
        "same grey 'unknown' badge as INACTIVE."
    )


def test_ready_but_idle_verdicts_do_not_share_inactive_styling():
    states = _client_verdict_states()
    assert states["INACTIVE"] == "unknown"
    assert states["PRISTINE"] != states["INACTIVE"]
    assert states["AWAITING_CLIENTS"] != states["INACTIVE"]
    assert states["AWAITING_CLIENTS"] == "ok"


def test_every_verdict_has_an_english_and_polish_label():
    en_source = _I18N_JS.read_text(encoding="utf-8")
    pl_catalogue = json.loads(_PL_CATALOGUE.read_text(encoding="utf-8"))

    for verdict in _server_verdicts() | _CLIENT_ONLY_VERDICTS:
        key = f"dashboard.crypto.verdict.{verdict.lower()}"
        assert f"'{key}'" in en_source, f"{key} missing from api/static/js/i18n.js"
        assert key in pl_catalogue, f"{key} missing from the Polish catalogue"
        assert pl_catalogue[key].strip(), f"{key} has an empty Polish translation"
