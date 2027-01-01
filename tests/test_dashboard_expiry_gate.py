from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_AUTH = _REPO / "router/api" / "static" / "js" / "auth.js"
_DASH_INIT = _REPO / "router/api" / "static" / "js" / "admin-dashboard-init.js"


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def test_checkauth_retries_on_indeterminate():
    src = _read(_AUTH)
    body = src.split("async checkAuth(", 1)[1].split("\n    }", 1)[0]
    assert "if (result === 'indeterminate')" in body
    assert "_attempt < 2" in body
    assert "return this.checkAuth(_attempt + 1)" in body


def test_checkauth_signature_takes_attempt_counter():
    src = _read(_AUTH)
    assert "async checkAuth(_attempt = 0)" in src


def test_dashboard_bootstrap_bails_when_not_authenticated():
    src = _read(_DASH_INIT)
    assert "const authed = await GadnetAuth.init();" in src
    gate = src.split("const authed = await GadnetAuth.init();", 1)[1]
    bail = gate.split("await GadnetAdmin.init()", 1)[0]
    assert "if (!authed)" in bail
    assert "return;" in bail


@pytest.mark.parametrize("path", [_AUTH, _DASH_INIT])
def test_changed_js_parses(path: Path):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    result = subprocess.run(
        [node, "--check", str(path)], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
