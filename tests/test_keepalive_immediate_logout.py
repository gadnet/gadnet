from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_JS = _REPO / "router/api" / "static" / "js" / "shared-auth.js"


def _js() -> str:
    return _JS.read_text(encoding="utf-8")


def test_keepalive_unauthorized_dispatches_to_immediate_handler():
    src = _js()
    assert "await this._onKeepaliveUnauthorized();" in src


def test_handler_defined_and_shows_modal_on_dead_session():
    src = _js()
    assert "async _onKeepaliveUnauthorized()" in src
    handler = src.split("async _onKeepaliveUnauthorized()", 1)[1].split(
        "async _probeCurrentSession()", 1
    )[0]
    assert "this.showSessionExpiredModal();" in handler
    assert "_tryCertSessionBootstrap" in handler
    assert "if (certAlive)" in handler


def test_handler_does_not_wait_for_three_strikes():
    src = _js()
    handler = src.split("async _onKeepaliveUnauthorized()", 1)[1].split(
        "async _probeCurrentSession()", 1
    )[0]
    assert "refreshFailCount >= 3" not in handler


def test_shared_auth_js_parses():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    result = subprocess.run(
        [node, "--check", str(_JS)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def test_rejected_refresh_checks_the_actual_session():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    result = subprocess.run(
        [node, str(_REPO / "tests/js/shared_auth_keepalive_session_harness.js")],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
