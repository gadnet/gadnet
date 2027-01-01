from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _ROOT / "router/api" / "static" / "js" / "setup-certificate.js"
_HARNESS = Path(__file__).resolve().parent / "generate_retry_harness.js"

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


def test_six_second_outage_ends_on_the_download_step():
    out = _run("outage-6s")
    assert out["downloadStepShown"], out
    assert out["errors"] == [], out
    assert out["generateAttempts"] >= 2, out


def test_thirty_second_outage_still_succeeds():
    out = _run("outage-30s")
    assert out["downloadStepShown"], out
    assert out["errors"] == [], out


def test_the_wait_is_shown_as_a_wait():
    out = _run("outage-6s")
    texts = out["statusTexts"]
    assert texts and texts[0].startswith("Generating your certificate"), texts
    retry_texts = [t for t in texts if "reconnecting" in t.lower()]
    assert retry_texts, texts
    assert retry_texts[0].endswith("(1/20)"), retry_texts
    assert texts[-1] == "Certificate ready.", texts
    assert not out["pinFormShown"], "the form must be out of the way while waiting"


def test_a_network_that_never_returns_stops_within_two_minutes():
    out = _run("outage-forever")
    assert not out["downloadStepShown"], out
    assert out["generateAttempts"] == 20, out
    assert out["elapsedMs"] < 120_000, out
    assert any("Certificate generation failed" in e for e in out["errors"]), out
    assert out["pinFormShown"] and not out["progressShown"], out


def test_the_p12_packer_is_loaded_before_generate():
    out = _run("forge-before-generate")
    assert out["order"][:2] == ["ensureForge", "generate"], out["order"]
    assert out["downloadStepShown"], out


def test_no_certificate_is_issued_when_the_packer_cannot_load():
    out = _run("forge-unreachable")
    assert out["generateAttempts"] == 0, out
    assert out["pinFormShown"] and not out["downloadStepShown"], out
    assert any("certificate packer" in e for e in out["errors"]), out["errors"]
