from __future__ import annotations

import ast
import json
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_HEALTH_PY = _ROOT / "router/api" / "monitoring" / "dashboard_health.py"
_DASHBOARD_JS = _ROOT / "router/api" / "static" / "js" / "admin-dashboard.js"
_I18N_JS = _ROOT / "router/api" / "static" / "js" / "i18n.js"
_PL_CATALOGUE = (
    _ROOT / "router/api" / "static" / "data" / "i18n" / "pl" / "messages.json"
)

_PARAM_RE = re.compile(r"\{(\w+)\}")


def _server_reasons() -> set[str]:
    tree = ast.parse(_HEALTH_PY.read_text(encoding="utf-8"))
    reasons: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for kw in node.keywords:
            if (
                kw.arg == "reason"
                and isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, str)
            ):
                reasons.add(kw.value.value)
    assert reasons, "no reason= literals found in dashboard_health.py"
    return reasons


def _server_check_keys() -> list[str]:
    tree = ast.parse(_HEALTH_PY.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "check_names" for t in node.targets
        ):
            return [
                elt.value
                for elt in node.value.elts  # type: ignore[attr-defined]
                if isinstance(elt, ast.Constant)
            ]
    raise AssertionError("check_names not found in dashboard_health.py")


def _client_check_order() -> list[str]:
    source = _DASHBOARD_JS.read_text(encoding="utf-8")
    match = re.search(r"const HEALTH_CHECK_ORDER = \[(.*?)\];", source, re.DOTALL)
    assert match, "HEALTH_CHECK_ORDER not found in admin-dashboard.js"
    return re.findall(r"'([a-z_]+)'", match.group(1))


def _en_catalogue() -> dict[str, str]:
    source = _I18N_JS.read_text(encoding="utf-8")
    entries: dict[str, str] = {}
    for m in re.finditer(
        r"^\s*'((?:health|nextAction)\.[\w.]+)':\s*(?:'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\"),",
        source,
        re.MULTILINE,
    ):
        entries[m.group(1)] = m.group(2) if m.group(2) is not None else m.group(3)
    assert entries, "no health.* keys found in i18n.js defaults"
    return entries


def _pl_catalogue() -> dict[str, str]:
    data = json.loads(_PL_CATALOGUE.read_text(encoding="utf-8"))
    return {k: v for k, v in data.items() if not k.startswith("_comment")}


def test_client_check_order_matches_server_check_set():
    assert set(_client_check_order()) == set(_server_check_keys())


def test_every_check_has_a_label_in_both_catalogues():
    en, pl = _en_catalogue(), _pl_catalogue()
    for key in _server_check_keys():
        assert f"health.check.{key}" in en, f"i18n.js lacks health.check.{key}"
        assert f"health.check.{key}" in pl, f"pl/messages.json lacks health.check.{key}"


def test_every_server_reason_has_reason_and_fix_copy():
    en, pl = _en_catalogue(), _pl_catalogue()
    for reason in sorted(_server_reasons()):
        for prefix in ("health.reason.", "health.fix."):
            key = prefix + reason
            assert key in en, f"i18n.js lacks {key}"
            assert key in pl, f"pl/messages.json lacks {key}"
            assert en[key].strip() and pl[key].strip(), f"{key} is empty"


def test_no_dead_reason_copy():
    reasons = _server_reasons()
    for name, cat in (("i18n.js", _en_catalogue()), ("pl", _pl_catalogue())):
        dead = {
            k
            for k in cat
            if k.startswith(("health.reason.", "health.fix."))
            and k.split(".", 2)[2] not in reasons
        }
        assert not dead, f"{name} carries copy for unknown reasons: {sorted(dead)}"


def test_param_placeholders_match_between_locales():
    en, pl = _en_catalogue(), _pl_catalogue()
    for key, en_text in en.items():
        if key not in pl:
            continue
        assert set(_PARAM_RE.findall(en_text)) == set(
            _PARAM_RE.findall(pl[key])
        ), f"{key}: placeholders differ between English and Polish"


def test_next_action_reason_sentence_exists_in_both_catalogues():
    en, pl = _en_catalogue(), _pl_catalogue()
    assert "nextAction.failingCheck1Reason" in en
    assert "nextAction.failingCheck1Reason" in pl
