#!/usr/bin/env python3

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_MODULE = _ROOT / "router/api" / "static" / "js" / "shared-auth.js"
_HARNESS = _ROOT / "tests" / "js" / "shared_auth_step_up_harness.js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute shared-auth.js"
)


@pytest.fixture(scope="module")
def cases() -> dict:
    if not _MODULE.exists():
        pytest.skip("api/static/js/shared-auth.js missing")
    result = subprocess.run(
        ["node", str(_HARNESS), str(_MODULE)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, f"harness failed: {result.stderr[:500]}"
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    assert "loadError" not in payload, payload.get("loadError")
    return payload["cases"]


def test_step_up_401_does_not_expire_the_session(cases: dict) -> None:
    step_up = cases["stepUp"]
    assert step_up["sessionExpiredCalls"] == 0, (
        "a step-up 401 wiped the session; the admin would see a login modal "
        "instead of a re-verify prompt"
    )
    assert not step_up["refreshAttempted"], (
        "refreshing the token cannot satisfy a WebAuthn step-up, so the "
        "request must not be spent on /auth/refresh"
    )


def test_step_up_401_is_recognisable_to_the_caller(cases: dict) -> None:
    step_up = cases["stepUp"]
    assert step_up["threw"] is True
    assert step_up["code"] == "STEP_UP_REQUIRED"
    assert step_up["status"] == 401
    assert "WebAuthn" in step_up["message"]
    assert step_up["returnTo"] == "/admin/network"


def test_ordinary_401_still_expires_the_session(cases: dict) -> None:
    plain = cases["plain401"]
    assert plain["threw"] is True
    assert plain["refreshAttempted"] is True, "a plain 401 must still try refresh"
    assert plain["sessionExpiredCalls"] == 1
    assert plain["code"] == "SESSION_EXPIRED"


def test_non_401_errors_are_untouched(cases: dict) -> None:
    other = cases["validationError"]
    assert other["threw"] is True
    assert other["status"] == 422
    assert other["sessionExpiredCalls"] == 0
