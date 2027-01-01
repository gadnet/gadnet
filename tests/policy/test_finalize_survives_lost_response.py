from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _ROOT / "router/api" / "static" / "js" / "setup-certificate.js"
_HARNESS = Path(__file__).resolve().parent / "finalize_lost_response_harness.js"
_HANDOVER = "/registration/certificate/service-restarting"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the wizard script"
)


def _run(case: str) -> dict:
    result = subprocess.run(
        ["node", str(_HARNESS), str(_SCRIPT), case],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, f"harness failed: {result.stderr[:800]}"
    out = json.loads(result.stdout.strip().splitlines()[-1])
    assert "loadError" not in out and "error" not in out, out
    assert out["threw"] is None, out["threw"]
    return out


def test_lost_response_with_a_real_restart_ends_on_the_handover_page():
    out = _run("response-lost-restart-happens")
    assert out["redirectedTo"].endswith(_HANDOVER), out
    assert not out["manualBoxShown"], out
    assert out["finalizePosts"] == 1, out
    assert any(
        "Checking whether the router has restarted" in t for t in out["statusTexts"]
    ), out
    assert not any("Setup could not be completed" in t for t in out["statusTexts"]), out


def test_a_post_that_never_reached_the_router_is_still_an_error():
    out = _run("post-never-sent")
    assert not out["redirectedTo"].endswith(_HANDOVER), out
    assert out["manualBoxShown"], out
    assert out["statusTexts"][-1].startswith("Setup could not be completed"), out
    assert out["elapsedMs"] >= 20000, out


def test_a_slow_but_successful_answer_is_not_aborted():
    out = _run("slow-ok")
    assert out["redirectedTo"].endswith(_HANDOVER), out
    assert not out["manualBoxShown"], out
    assert out["finalizePosts"] == 1, out


def test_duplicate_branch_answer_goes_to_the_handover_page():
    out = _run("duplicate-reports-restarting")
    assert out["redirectedTo"].endswith(_HANDOVER), out
    assert not out["manualBoxShown"], out


def test_dead_health_pollers_are_gone():
    src = _SCRIPT.read_text(encoding="utf-8")
    assert "pollHealthCheck" not in src
    assert "_pollHealthPhase" not in src
    assert "confirmRestartAfterLostResponse" in src
