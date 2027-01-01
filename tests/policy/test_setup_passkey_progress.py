from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _ROOT / "router/api" / "static" / "js" / "setup-certificate.js"
_TEMPLATE = _ROOT / "router/api" / "templates" / "setup_certificate.html"
_HARNESS = Path(__file__).resolve().parent / "passkey_flow_harness.js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the wizard script"
)

_CACHE: dict[str, dict] = {}


def _run(case: str) -> dict:
    if case not in _CACHE:
        if not _SCRIPT.exists():
            pytest.skip("api/static/js/setup-certificate.js missing")
        result = subprocess.run(
            ["node", str(_HARNESS), str(_SCRIPT), case],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert result.returncode == 0, f"harness failed: {result.stderr[:800]}"
        payload = json.loads(result.stdout.strip().splitlines()[-1])
        assert "loadError" not in payload, payload.get("loadError")
        assert "error" not in payload, payload.get("error")
        _CACHE[case] = payload
    return _CACHE[case]


def _writes(payload: dict, element_id: str) -> list[str]:
    return payload.get("textWrites", {}).get(element_id, [])


@pytest.fixture(scope="module")
def success() -> dict:
    return _run("success")


@pytest.fixture(scope="module")
def verify_failed() -> dict:
    return _run("success-verify-failed")


def test_the_operator_is_told_what_the_passkey_step_is_doing(success) -> None:
    phases = _writes(success, "passkey-status-text")
    assert phases, (
        "nothing was written to the passkey progress line — the whole window "
        "between 'passkey saved' and the Verify step is silent again"
    )
    assert phases == [
        "tpl:data-msg-account",
        "tpl:data-msg-checking",
    ], f"expected the account and verification phases in order, got {phases}"


def test_the_phases_come_from_the_template_not_the_script(success) -> None:
    for element_id in ("passkey-status-text", "passkey-next-text"):
        written = _writes(success, element_id)
        assert written, f"{element_id} was never written to"
        for value in written:
            assert value.startswith("tpl:data-msg-"), (
                f"{element_id} was given the literal {value!r} instead of a "
                "server-translated phrase from setup_certificate.html"
            )


def test_the_next_steps_are_named(success) -> None:
    assert _writes(success, "passkey-next-text") == [
        "tpl:data-msg-next"
    ], "the operator is never told what follows the passkey step"


def test_the_stepper_does_not_skip_verify(success) -> None:
    assert success["stepperLabel"] == "Step 4 of 6", (
        "the stepper should reach Verify (4) while the wizard verifies; "
        f"it reported {success['stepperLabel']!r}"
    )


def test_a_success_with_no_vlan_transition_leaves_a_usable_screen(success) -> None:
    assert "step-verify" in success["visibleSteps"], (
        "the wizard exposed the Continue button inside a hidden step — the "
        "operator sees 'verified' and has nothing to click"
    )


def test_a_failed_verification_leaves_a_usable_screen(verify_failed) -> None:
    assert (
        "step-verify" in verify_failed["visibleSteps"]
    ), "Retry Verification was un-hidden inside a hidden step"


def test_a_passkey_owner_is_not_told_to_check_a_certificate(verify_failed) -> None:
    assert _writes(verify_failed, "verify-error-msg") == [
        "tpl:data-msg-failed-passkey"
    ], (
        "the passkey failure must use the passkey wording, not the certificate "
        "one; both live in setup_certificate.html"
    )


def test_every_phase_the_script_asks_for_exists_in_the_template() -> None:
    template = _TEMPLATE.read_text(encoding="utf-8")
    for key in ("saved", "account", "checking", "network"):
        assert (
            f'data-msg-{key}="' in template
        ), f"setup-certificate.js asks for data-msg-{key}; it is not rendered"
    for key in ("preparing", "ready", "waiting"):
        assert (
            f'data-msg-{key}="' in template
        ), f"the finalize status asks for data-msg-{key}; it is not rendered"
    for key in (
        "verified-passkey",
        "verified-cert",
        "failed-passkey",
        "failed-cert",
        "title-passkey",
    ):
        assert (
            f'data-msg-{key}="' in template
        ), f"the verify step asks for data-msg-{key}; it is not rendered"


def test_the_services_ready_gate_is_actually_called() -> None:
    source = _SCRIPT.read_text(encoding="utf-8")
    finalize = source.split("async function startFinalizingSetup(", 1)
    assert len(finalize) == 2, "startFinalizingSetup not found"
    body = finalize[1].split("\n    async function ", 1)[0]
    assert "waitForSetupReady(" in body, (
        "startFinalizingSetup restarts the router without waiting for Stage 2 "
        "to finish building; the zones_failed Retry button stays unreachable"
    )
