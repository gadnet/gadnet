from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_JS = _REPO / "router/api" / "static" / "js"
_SHARED_AUTH = _JS / "shared-auth.js"
_ANOMALY = _JS / "anomaly-page.js"
_SNI = _JS / "admin-sni-mode.js"


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def _base_method_body(src: str, signature: str) -> str:
    after = src.split(signature, 1)[1]
    return after.split("\n    static ", 1)[0].split("\n    showSessionExpiredModal", 1)[
        0
    ]


def test_base_show_login_form_redirects_not_logs():
    src = _read(_SHARED_AUTH)
    body = _base_method_body(src, "showLoginForm() {")
    assert (
        "_redirectToLoginOnce(" in body
    ), "base showLoginForm must redirect to login, not just log"


def test_base_session_expired_modal_redirects():
    src = _read(_SHARED_AUTH)
    body = src.split("showSessionExpiredModal() {", 1)[1].split("\n    static", 1)[0]
    assert "_redirectToLoginOnce(" in body


def test_redirect_helper_targets_auth_login_with_loop_guard():
    src = _read(_SHARED_AUTH)
    helper = src.split("static _redirectToLoginOnce(reason) {", 1)[1].split(
        "\n    }", 1
    )[0]
    assert "/auth/login" in helper
    assert "/auth/login" in helper and "startsWith('/auth/login')" in helper
    assert "redirect" in helper


def test_anomaly_getjson_uses_apiclient():
    src = _read(_ANOMALY)
    body = src.split("async function getJSON(", 1)[1].split(
        "async function postJSON", 1
    )[0]
    assert (
        "window.APIClient.get(" in body
    ), "anomaly getJSON must route through APIClient so 401 hits the refresh/redirect chain"


def test_sni_mode_loads_use_apiclient():
    src = _read(_SNI)
    assert (
        src.count("window.APIClient.get(") >= 2
    ), "sni-mode loadStatus + refreshObservations must route through APIClient"
    assert "apiErr.status === 409" in src or "apiErr.status === 400" in src


@pytest.mark.parametrize("path", [_SHARED_AUTH, _ANOMALY, _SNI])
def test_changed_js_parses(path: Path):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    result = subprocess.run(
        [node, "--check", str(path)], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
