from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_PAGE_JS = _ROOT / "router/api" / "static" / "js" / "security-optin.js"
_HARNESS = Path(__file__).resolve().parent / "security_optin_harness.js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the opt-in page"
)


def _run(case: str) -> dict:
    if not _PAGE_JS.exists():
        pytest.fail(f"missing {_PAGE_JS}")
    proc = subprocess.run(
        ["node", str(_HARNESS), str(_PAGE_JS), case],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, f"harness failed: {proc.stderr}"
    result = json.loads(proc.stdout.strip().splitlines()[-1])
    assert "loadError" not in result, result
    assert "error" not in result, result
    return result


def test_quiet_prompt_shows_address_bar_instructions_not_a_denial():
    result = _run("quiet_then_allow")
    after_click = result["afterClick"]

    assert after_click["helpVisible"] is True, (
        "the browser hid the prompt and the page said nothing -- the user has no "
        "way to learn the request is waiting in the address bar"
    )
    assert "denied" not in after_click["statusText"].lower()
    assert "blocked" not in after_click["statusText"].lower()


def test_quiet_prompt_keeps_the_button_busy_while_waiting():
    assert _run("quiet_then_allow")["afterClick"]["buttonDisabled"] is True


def test_quiet_prompt_does_not_subscribe_before_permission_is_granted():
    assert _run("quiet_then_allow")["afterClick"]["subscribePosts"] == 0


def test_granting_from_the_address_bar_completes_without_a_second_click():
    result = _run("quiet_then_allow")

    assert result["subscribePosts"] == 1, (
        "the page must resume on the permission change; requiring another click "
        "on Enable is the reported defect"
    )
    assert result["helpVisible"] is False, "instructions must clear once answered"
    assert result["buttonDisabled"] is True
    assert "success" in result["statusText"].lower() or "enabled" in (
        result["statusText"].lower()
    )


def test_quiet_prompt_is_reported_server_side():
    assert "permission_default" in _run("quiet_then_allow")["diagStages"]


def test_blocking_from_the_address_bar_gives_an_actionable_message():
    result = _run("quiet_then_block")

    assert result["subscribePosts"] == 0
    assert result["helpVisible"] is False
    assert result["buttonDisabled"] is False, "user must be able to retry"
    assert "address bar" in result["statusText"].lower()


def test_outright_denial_names_the_browser_and_reports_its_own_stage():
    result = _run("denied")

    assert result["subscribePosts"] == 0
    assert "permission_denied" in result["diagStages"]
    assert "Edge" in result["statusText"]
    assert result["buttonDisabled"] is False


def test_existing_subscription_is_shown_as_active_on_load():
    result = _run("already_subscribed")

    assert result["buttonDisabled"] is True
    assert result["buttonText"] != "Enable System Notifications"
    assert "enabled" in result["statusText"].lower()

    assert (
        result["browserSubscribeCalls"] == 0
    ), "merely opening the page must not create a second browser subscription"


def test_existing_subscription_is_reposted_to_renew_its_record():
    result = _run("already_subscribed")

    assert result["subscribePosts"] == 1, (
        "the existing subscription was not re-posted, so its server record still "
        "expires silently"
    )


def test_granted_permission_still_subscribes_exactly_once():
    result = _run("granted")

    assert result["subscribePosts"] == 1
    assert result["helpVisible"] is False
    assert result["diagStages"] == []
