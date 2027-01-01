from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_HARNESS = _ROOT / "tests" / "js" / "hardware_security_harness.js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the detector"
)


@pytest.fixture(scope="module")
def cases() -> dict:
    result = subprocess.run(
        ["node", str(_HARNESS), str(_ROOT)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        encoding="utf-8",
    )
    assert result.returncode == 0, f"harness failed: {result.stderr[:500]}"
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    for name, case in payload["cases"].items():
        assert "error" not in case, f"{name}: {case['error']}"
    return payload["cases"]


def test_android_with_platform_authenticator_gets_the_passkey(cases: dict) -> None:
    assert cases["android_passkey"]["platform"] == "android"
    assert cases["android_passkey"]["recommended"] == "passkey"


def test_android_without_platform_authenticator_keeps_the_certificate(
    cases: dict,
) -> None:
    assert cases["android_no_passkey"]["recommended"] == "p12_certificate"


@pytest.mark.parametrize("name", ["iphone_passkey", "iphone_brave_passkey"])
def test_iphone_with_platform_authenticator_gets_the_passkey(
    cases: dict, name: str
) -> None:
    assert cases[name]["platform"] == "ios"
    assert cases[name]["recommended"] == "passkey"


def test_iphone_never_lands_on_the_admin_only_scep_step(cases: dict) -> None:
    for name, case in cases.items():
        if case["platform"] == "ios":
            assert case["recommended"] != "scep_certificate", name
    assert cases["iphone_no_passkey"]["recommended"] == "software_certificate"


def test_windows_is_unchanged(cases: dict) -> None:
    assert cases["windows_hello"]["recommended"] == "tpm_webauthn"
