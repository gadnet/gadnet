from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

_TOKEN = "ExampleToken_0123456789_0123456789_01234567"


def _request(ip: str = "192.168.1.72"):
    request = MagicMock()
    request.client.host = ip
    request.headers = {}
    return request


def _db(records: dict[str, dict | None]):
    async def get(key: str):
        return records.get(key)

    db = MagicMock()
    db.get = AsyncMock(side_effect=get)
    db.set = AsyncMock()
    db.delete = AsyncMock()
    return db


@pytest.mark.asyncio
async def test_a_report_for_an_issued_certificate_is_audited():
    from api.registration.certificate import verification_routes as routes

    body = routes.ExportClientErrorRequest(
        device_uuid="934ffc79-1111-2222-3333-444444444444",
        verification_token=_TOKEN,
        stage="pkcs12",
        error_name="Error",
        error_message="Cannot read public key. OID is not RSA.",
        user_agent="Mozilla/5.0 (Linux; Android 10; K) Chrome/152.0.0.0 Mobile",
    )
    db = _db(
        {
            f"cert_verification:{_TOKEN}": {
                "device_uuid": body.device_uuid,
                "username": "admin",
                "verified": False,
            }
        }
    )

    with (
        patch.object(routes, "db", db),
        patch.object(routes, "get_client_ip", return_value="192.168.1.72"),
        patch.object(
            routes.audit_logger, "log_security_event", AsyncMock()
        ) as audit_call,
    ):
        response = await routes.export_client_error(_request(), body)

    assert response.status_code == 204
    audit_call.assert_awaited_once()
    kwargs = audit_call.await_args.kwargs
    assert kwargs["event_type"] == "admin_p12_export_failure"
    assert kwargs["username"] == "admin"
    assert kwargs["ip_address"] == "192.168.1.72"
    assert kwargs["details"]["success"] is False
    assert kwargs["details"]["stage"] == "pkcs12"
    assert (
        kwargs["details"]["error_message"] == "Cannot read public key. OID is not RSA."
    )
    db.set.assert_not_awaited()
    db.delete.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_mobile_session_report_is_audited():
    from api.registration.certificate import verification_routes as routes

    body = routes.ExportClientErrorRequest(
        device_uuid="device-uuid",
        mobile_setup_id="mobile-setup-harness",
        error_message="harness: forced PKCS#12 failure",
    )
    db = _db(
        {
            "mobile_setup:mobile-setup-harness": {
                "device_uuid": "device-uuid",
                "admin_username": "admin",
            }
        }
    )

    with (
        patch.object(routes, "db", db),
        patch.object(routes, "get_client_ip", return_value="192.168.1.72"),
        patch.object(
            routes.audit_logger, "log_security_event", AsyncMock()
        ) as audit_call,
    ):
        response = await routes.export_client_error(_request(), body)

    assert response.status_code == 204
    audit_call.assert_awaited_once()
    assert audit_call.await_args.kwargs["username"] == "admin"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "blocker", ["unknown-token", "device-mismatch", "no-credential", "unknown-mobile"]
)
async def test_an_unauthorised_report_is_dropped_without_auditing(blocker):
    from api.registration.certificate import verification_routes as routes

    records: dict[str, dict | None] = {}
    kwargs: dict = {"device_uuid": "device-uuid"}
    if blocker == "unknown-token":
        kwargs["verification_token"] = _TOKEN
    elif blocker == "device-mismatch":
        kwargs["verification_token"] = _TOKEN
        records[f"cert_verification:{_TOKEN}"] = {
            "device_uuid": "someone-else",
            "username": "admin",
        }
    elif blocker == "unknown-mobile":
        kwargs["mobile_setup_id"] = "mobile-setup-harness"
    body = routes.ExportClientErrorRequest(**kwargs)

    with (
        patch.object(routes, "db", _db(records)),
        patch.object(routes, "get_client_ip", return_value="192.168.1.72"),
        patch.object(
            routes.audit_logger, "log_security_event", AsyncMock()
        ) as audit_call,
    ):
        response = await routes.export_client_error(_request(), body)

    assert response.status_code == 204
    audit_call.assert_not_awaited()


@pytest.mark.asyncio
async def test_reporting_never_propagates_its_own_failure():
    from api.registration.certificate import verification_routes as routes

    body = routes.ExportClientErrorRequest(
        device_uuid="device-uuid", verification_token=_TOKEN
    )
    db = _db({f"cert_verification:{_TOKEN}": {"device_uuid": "device-uuid"}})

    with (
        patch.object(routes, "db", db),
        patch.object(routes, "get_client_ip", return_value="192.168.1.72"),
        patch.object(
            routes.audit_logger,
            "log_security_event",
            AsyncMock(side_effect=RuntimeError("redis down")),
        ),
    ):
        response = await routes.export_client_error(_request(), body)

    assert response.status_code == 204


def test_request_bounds_reject_oversized_or_malformed_fields():
    from pydantic import ValidationError

    from api.registration.certificate.schemas import ExportClientErrorRequest

    with pytest.raises(ValidationError):
        ExportClientErrorRequest(device_uuid="d", error_message="x" * 501)
    with pytest.raises(ValidationError):
        ExportClientErrorRequest(device_uuid="d", stage="not allowed!")
    with pytest.raises(ValidationError):
        ExportClientErrorRequest(device_uuid="d", mobile_setup_id="bad id")
    with pytest.raises(ValidationError):
        ExportClientErrorRequest(device_uuid="d", verification_token="short")
