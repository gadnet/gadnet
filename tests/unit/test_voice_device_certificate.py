from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, call

import pytest

from api.admin.voice import device_certificate
from api.admin.voice.command_intent import quick_plan_request
from api.certificates import internal_ca

_MAC = "02:00:00:00:00:09"
_KEY = f"mac_cert_binding:{_MAC}"


@pytest.mark.parametrize(
    ("binding", "current", "revoked", "crl", "ledger_status", "days", "expected"),
    [
        (None, None, None, None, None, None, "unbound"),
        ("webauthn:private", None, None, None, None, None, "webauthn"),
        ("123", "123", None, None, "active", 2, "registered"),
        ("123", "123", None, None, "active", -2, "expired"),
        ("123", "123", None, None, "expired", 2, None),
        ("123", "123", None, None, "revoked", None, "revoked"),
        ("123", "123", {"revoked": True}, None, "active", 2, "revoked"),
        ("123", "123", None, {"reason": "private"}, "active", 2, "revoked"),
        ("123", "234", None, None, "active", 2, None),
        ("123", "123", None, None, "active", None, None),
    ],
)
async def test_certificate_answer_reads_live_binding_and_projects_only_status(
    monkeypatch, binding, current, revoked, crl, ledger_status, days, expected
):
    def row(serial):
        return {"certificate_serial": serial, "username": "private"} if serial else None

    redis = AsyncMock(side_effect=[[row(binding)], [row(current), revoked, crl]])
    monkeypatch.setattr(device_certificate.config, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(device_certificate.config, "IS_WINDOWS", False)
    monkeypatch.setattr(
        device_certificate, "get_db", lambda: SimpleNamespace(mget_primary=redis)
    )
    expiry = (
        (datetime.now(UTC) + timedelta(days=days)).isoformat()
        if days is not None
        else None
    )
    ledger = AsyncMock(
        return_value={
            "certificate_type": "client",
            "status": ledger_status,
            "expiry_date": expiry,
            "certificate_pem": "private PEM",
        }
    )
    monkeypatch.setattr(
        internal_ca,
        "get_internal_ca_manager",
        lambda: SimpleNamespace(get_certificate_by_serial=ledger),
    )

    reply = await device_certificate.describe_device_certificate("Laptop", _MAC, "pl")

    assert reply["success"] == (expected is not None)
    assert reply.get("data", {}).get("state") == expected
    assert "private" not in str(reply)
    assert set(reply.get("data", {})) <= {"basis", "state", "expires_at"}
    if expected in {"registered", "expired"}:
        assert reply["data"]["expires_at"] == expiry
    if binding == "123":
        assert redis.await_args_list == [
            call([_KEY]),
            call([_KEY, "cert_revoked:123", "crl_entry:123"]),
        ]
        ledger.assert_awaited_once_with(123, strict=True)
    else:
        redis.assert_awaited_once_with([_KEY])
        ledger.assert_not_awaited()


async def test_redis_failure_does_not_report_unbound_device(monkeypatch):
    read = AsyncMock(side_effect=RuntimeError("private path"))
    monkeypatch.setattr(
        device_certificate,
        "get_db",
        lambda: SimpleNamespace(mget_primary=read, mget_confirmed_records=read),
    )
    reply = await device_certificate.describe_device_certificate("Laptop", _MAC, "en")
    assert reply == {
        "success": False,
        "message": "Laptop. A current client certificate record is unavailable.",
    }
    read.assert_awaited_once_with([_KEY])


@pytest.mark.parametrize(
    "prompt",
    [
        "Kiedy wygasa certyfikat LAPTOP?",
        "Czy urządzenie LAPTOP ma certyfikat klienta?",
        "When does the client certificate for LAPTOP expire?",
        "Does device LAPTOP have a valid client certificate?",
    ],
)
def test_certificate_intents_select_named_device(prompt):
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target, command.device_view) == (
        "get_device",
        "LAPTOP",
        "certificate",
    )


def test_https_certificate_expiry_keeps_its_own_scope():
    command = quick_plan_request("Kiedy wygasają certyfikaty HTTPS?", "admin")
    assert command.operation == "get_certificate_expiry"


@pytest.mark.parametrize(
    "prompt",
    [
        "Kiedy wygasają certyfikaty CA?",
        "Do kiedy jest ważny główny certyfikat CA?",
        "Kiedy wygasa Intermediate CA?",
        "Check CA certificate expiry",
        "When does the intermediate CA certificate expire?",
    ],
)
def test_ca_expiry_selects_the_router_signing_certificate_reader(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_ca_certificate_expiry"
    assert command.target is None
