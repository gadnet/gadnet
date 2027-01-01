from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _ROOT / "router/api" / "static" / "js" / "setup-certificate.js"
_HARNESS = Path(__file__).resolve().parent / "passkey_flow_harness.js"

_needs_node = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the wizard script"
)


def _run(case: str) -> dict:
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
    assert "loadError" not in payload, f"script failed to load: {payload['loadError']}"
    assert "error" not in payload, payload.get("error")
    return payload


def _urls(payload: dict) -> list[str]:
    return [f["url"].rsplit("/", 1)[-1] for f in payload["fetches"]]


@_needs_node
def test_a_rejected_ceremony_is_reported_to_the_router():
    payload = _run("create-rejected")

    assert _urls(payload) == ["register-options", "client-error"], (
        "a WebAuthn rejection must reach the router - without this POST the "
        "device log shows a 200 on options and then nothing, which is exactly "
        "the shape of the 2026-09-06 incident"
    )

    report = payload["fetches"][-1]["body"]
    assert report["error_name"] == "NotAllowedError"
    assert report["phase"] == "create"
    assert (
        report["setup_id"] and report["session_token"]
    ), "the report is gated by the setup session, so it must carry one"


@_needs_node
def test_a_failed_report_never_breaks_the_flow():
    payload = _run("report-endpoint-down")

    assert (
        payload["threw"] is None
    ), f"the handler let {payload['threw']} escape when the report failed"
    assert _urls(payload) == ["register-options", "client-error"]


@_needs_node
def test_the_report_carries_timing_capabilities_and_platform():
    payload = _run("create-rejected")
    report = payload["fetches"][-1]["body"]

    assert isinstance(report["elapsed_ms"], int) and report["elapsed_ms"] >= 0
    assert report["client_capabilities"]["relatedOrigins"] is True
    assert report["client_capabilities"]["userVerifyingPlatformAuthenticator"] is True
    assert (
        "extensionPrf" not in report["client_capabilities"]
    ), "only the flags the router acts on travel; the report is unauthenticated"
    assert report["platform"] == "Android 12.0.0"


@_needs_node
def test_the_report_still_fires_on_a_browser_without_the_capabilities_api():
    payload = _run("no-capabilities-api")

    assert _urls(payload) == ["register-options", "client-error"]
    report = payload["fetches"][-1]["body"]
    assert "client_capabilities" not in report
    assert report["error_name"] == "NotAllowedError"


@_needs_node
def test_a_browser_without_related_origins_is_refused_before_the_ceremony():
    payload = _run("ror-unsupported")

    assert (
        payload["createCalls"] == []
    ), "create() ran on a browser that cannot honour the RP ID"
    assert _urls(payload) == ["register-options", "client-error"]
    report = payload["fetches"][-1]["body"]
    assert report["phase"] == "preflight"
    assert report["error_name"] == "RelatedOriginsUnsupported"
    assert "elapsed_ms" not in report, "no ceremony ran, so there is no ceremony time"
    assert payload["threw"] is None


@_needs_node
def test_a_browser_with_related_origins_runs_the_single_label_ceremony():
    payload = _run("ror-supported")

    assert len(payload["createCalls"]) == 1
    assert payload["createCalls"][0]["rp"]["id"] == "gadnet"
    report = payload["fetches"][-1]["body"]
    assert report["phase"] == "create"


@_needs_node
def test_exclude_credentials_and_hints_reach_the_authenticator():
    payload = _run("create-rejected")
    options = payload["createCalls"][0]

    excluded = options["excludeCredentials"]
    assert excluded, (
        "the server builds excludeCredentials; dropping it client-side makes "
        "the InvalidStateError branch unreachable and lets a re-provisioned "
        "device silently mint a second passkey for the same RP"
    )
    assert excluded[0]["id"]["kind"] == "ArrayBuffer", (
        "excludeCredentials[].id must be decoded from base64url, not passed "
        f"through as a string: {excluded[0]['id']}"
    )
    assert excluded[0]["transports"] == ["internal", "hybrid"]
    assert options["hints"] == ["client-device"]

    assert options["challenge"]["kind"] == "ArrayBuffer"
    assert options["userId"]["kind"] == "ArrayBuffer"
    assert options["rp"]["id"] == "gadnet.local"


@_needs_node
def test_the_passkey_step_binds_its_buttons_once():
    payload = _run("double-bind")
    counts = payload["listenerCounts"]

    assert (
        counts.get("btn-passkey-direct:click") == 1
    ), f"re-entering the passkey step re-bound the button: {counts}"
    assert counts.get("btn-use-cert-direct:click") == 1
    assert counts.get("btn-scan-phone-direct:click") == 1


def _request(ip: str = "192.168.1.76"):
    request = MagicMock()
    request.client.host = ip
    request.headers = {}
    return request


def _valid_session():
    result = MagicMock()
    result.is_valid = True
    result.setup_data = {"admin_username": "admin"}
    return result


def _invalid_session():
    result = MagicMock()
    result.is_valid = False
    result.error_message = "expired"
    result.setup_data = None
    return result


@pytest.mark.asyncio
async def test_a_valid_report_is_audited():
    from api.registration.certificate import webauthn_routes as routes

    body = routes.DirectPasskeyClientErrorRequest(
        setup_id="Ramcu_j18E300IN0XEhKjw",
        session_token="ExampleToken_0123456789_0123456789_01234567",
        phase="create",
        error_name="NotAllowedError",
        error_message="The operation either timed out or was not allowed.",
    )

    setup_ap = MagicMock()
    setup_ap.is_admin_configured = AsyncMock(return_value=False)

    with (
        patch("api.network.setup_ap_manager", setup_ap),
        patch.object(routes, "get_client_ip", return_value="192.168.1.76"),
        patch.object(
            routes.session_validator,
            "validate_for_webauthn",
            AsyncMock(return_value=_valid_session()),
        ),
        patch.object(
            routes.audit_logger, "log_security_event", AsyncMock()
        ) as audit_call,
    ):
        response = await routes.direct_passkey_client_error(_request(), body)

    assert response.status_code == 204
    audit_call.assert_awaited_once()
    kwargs = audit_call.await_args.kwargs
    assert kwargs["event_type"] == "setup_passkey_client_failure"
    assert kwargs["details"]["error_name"] == "NotAllowedError"
    assert kwargs["details"]["success"] is False
    assert kwargs["ip_address"] == "192.168.1.76"


@pytest.mark.asyncio
async def test_the_diagnostic_fields_reach_the_audit_event():
    from api.registration.certificate import webauthn_routes as routes

    body = routes.DirectPasskeyClientErrorRequest(
        setup_id="Ramcu_j18E300IN0XEhKjw",
        session_token="ExampleToken_0123456789_0123456789_01234567",
        error_name="NotAllowedError",
        elapsed_ms=26_000,
        client_capabilities={"relatedOrigins": True, "hybridTransport": False},
        platform="Android 12.0.0",
    )

    setup_ap = MagicMock()
    setup_ap.is_admin_configured = AsyncMock(return_value=False)

    with (
        patch("api.network.setup_ap_manager", setup_ap),
        patch.object(routes, "get_client_ip", return_value="192.168.1.84"),
        patch.object(
            routes.session_validator,
            "validate_for_webauthn",
            AsyncMock(return_value=_valid_session()),
        ),
        patch.object(
            routes.audit_logger, "log_security_event", AsyncMock()
        ) as audit_call,
    ):
        await routes.direct_passkey_client_error(_request("192.168.1.84"), body)

    details = audit_call.await_args.kwargs["details"]
    assert details["elapsed_ms"] == 26_000
    assert details["client_capabilities"] == {
        "relatedOrigins": True,
        "hybridTransport": False,
    }
    assert details["platform"] == "Android 12.0.0"


def test_old_clients_still_validate_without_the_diagnostic_fields():
    from api.registration.certificate import webauthn_routes as routes

    body = routes.DirectPasskeyClientErrorRequest(
        setup_id="Ramcu_j18E300IN0XEhKjw",
        session_token="ExampleToken_0123456789_0123456789_01234567",
        error_name="NotAllowedError",
    )

    assert body.elapsed_ms is None
    assert body.client_capabilities is None
    assert body.platform is None


@pytest.mark.asyncio
@pytest.mark.parametrize("blocker", ["admin-configured", "bad-session"])
async def test_an_unauthorised_report_is_dropped_without_auditing(blocker):
    from api.registration.certificate import webauthn_routes as routes

    body = routes.DirectPasskeyClientErrorRequest(
        setup_id="Ramcu_j18E300IN0XEhKjw",
        session_token="ExampleToken_0123456789_0123456789_01234567",
        error_name="NotAllowedError",
    )

    setup_ap = MagicMock()
    setup_ap.is_admin_configured = AsyncMock(
        return_value=(blocker == "admin-configured")
    )
    session = _valid_session() if blocker == "admin-configured" else _invalid_session()

    with (
        patch("api.network.setup_ap_manager", setup_ap),
        patch.object(routes, "get_client_ip", return_value="192.168.1.76"),
        patch.object(
            routes.session_validator,
            "validate_for_webauthn",
            AsyncMock(return_value=session),
        ),
        patch.object(
            routes.audit_logger, "log_security_event", AsyncMock()
        ) as audit_call,
    ):
        response = await routes.direct_passkey_client_error(_request(), body)

    assert response.status_code == 204
    audit_call.assert_not_awaited()


@pytest.mark.asyncio
async def test_reporting_never_propagates_its_own_failure():
    from api.registration.certificate import webauthn_routes as routes

    body = routes.DirectPasskeyClientErrorRequest(
        setup_id="Ramcu_j18E300IN0XEhKjw",
        session_token="ExampleToken_0123456789_0123456789_01234567",
    )

    setup_ap = MagicMock()
    setup_ap.is_admin_configured = AsyncMock(return_value=False)

    with (
        patch("api.network.setup_ap_manager", setup_ap),
        patch.object(routes, "get_client_ip", return_value="192.168.1.76"),
        patch.object(
            routes.session_validator,
            "validate_for_webauthn",
            AsyncMock(return_value=_valid_session()),
        ),
        patch.object(
            routes.audit_logger,
            "log_security_event",
            AsyncMock(side_effect=RuntimeError("redis down")),
        ),
    ):
        response = await routes.direct_passkey_client_error(_request(), body)

    assert response.status_code == 204


@pytest.mark.parametrize(
    "field,value",
    [
        ("error_name", "x" * 65),
        ("error_message", "x" * 257),
        ("phase", "x" * 33),
        ("error_name", "not a name"),
        ("elapsed_ms", 600_001),
        ("elapsed_ms", -1),
        ("platform", "x" * 65),
        ("platform", "Android <script>"),
        ("client_capabilities", {f"k{i}": True for i in range(9)}),
        ("client_capabilities", {"relatedOrigins": "yes"}),
        ("client_capabilities", {"related origins": True}),
        ("client_capabilities", {"x" * 49: True}),
    ],
)
def test_oversized_or_malformed_fields_are_refused(field, value):
    from pydantic import ValidationError

    from api.registration.certificate import webauthn_routes as routes

    payload = {
        "setup_id": "Ramcu_j18E300IN0XEhKjw",
        "session_token": "ExampleToken_0123456789_0123456789_01234567",
        field: value,
    }
    with pytest.raises(ValidationError):
        routes.DirectPasskeyClientErrorRequest(**payload)


def test_both_webauthn_permissions_policy_features_are_declared():
    from api.infrastructure.middleware.security_headers import (
        SecurityHeadersMiddleware,
    )

    policy = SecurityHeadersMiddleware()._build_permissions_policy()

    assert "publickey-credentials-create=(self)" in policy
    assert "publickey-credentials-get=(self)" in policy


def test_the_registration_challenge_outlives_the_registration_ceremony():
    from api.core.config import get_config

    security = get_config().security
    effective = security.webauthn_registration_timeout_effective

    assert effective >= 300, (
        "first-boot admins routinely enrol Windows Hello inside the ceremony; "
        f"{effective}s does not cover that"
    )
    assert effective == (
        security.WEBAUTHN_REGISTRATION_TIMEOUT or security.WEBAUTHN_CHALLENGE_TIMEOUT
    )
