from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from tests.unit.auth.test_transition_token_persistence import (
    native_store as native_store,  # noqa: PLC0414
)

from api.auth import endpoints
from api.certificates.network.ip_binding import CertificateIPBinding


@pytest.fixture
def publication(monkeypatch, tmp_path):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    now = datetime.now(UTC)
    receipt = CertificateIPBinding(
        certificate_serial="credential",
        device_uuid="credential",
        username="alice",
        user_uuid="account",
        ip_address="192.168.5.8",
        zone="admin",
        firewall_rule_id="forward",
        expires_at=now + timedelta(hours=8),
        two_fa_verified=True,
        two_fa_method="webauthn",
        two_fa_verified_at=now,
    )
    manager = SimpleNamespace(
        get_owned_binding=AsyncMock(return_value=None),
        bind=AsyncMock(return_value=receipt),
    )
    return manager, receipt


async def publish(manager, uuid="account"):
    out = {"cert_serial": "credential"}
    await endpoints._publish_current_passkey_grant(
        SimpleNamespace(username="alice", uuid=uuid),
        manager,
        "credential",
        "192.168.5.8",
        out,
    )
    return out


@pytest.mark.parametrize(
    "receipt", [None, False, True, 1, {}, {"ok": True}, "confirmed"]
)
async def test_unsupported_new_binding_receipt_does_not_queue(publication, receipt):
    manager, valid = publication
    manager.bind.return_value = receipt
    assert await publish(manager) == {}
    manager.bind.assert_awaited_once()


@pytest.mark.parametrize(
    "field,value",
    [
        ("firewall_rule_id", "  "),
        ("firewall_rule_id", True),
        ("firewall_rule_id", 1),
        ("firewall_rule_id", {}),
        ("two_fa_verified_at", "invalid"),
        ("expires_at", "invalid"),
        ("two_fa_verified_at", datetime(2099, 1, 1, tzinfo=UTC)),
        ("certificate_serial", "other"),
        ("device_uuid", "other"),
        ("device_uuid", None),
        ("username", "other"),
        ("user_uuid", "other"),
        ("user_uuid", None),
        ("ip_address", "192.168.5.9"),
        ("ip_address", "invalid"),
        ("zone", "trusted"),
        ("firewall_rule_id", None),
        ("firewall_rule_id", ""),
        ("two_fa_verified", False),
        ("two_fa_method", "pin"),
        ("two_fa_verified_at", None),
        ("two_fa_verified_at", datetime(2020, 1, 1)),
        ("expires_at", None),
        ("expires_at", datetime(2020, 1, 1)),
        ("expires_at", datetime(2020, 1, 1, tzinfo=UTC)),
    ],
)
async def test_mismatched_new_binding_receipt_does_not_queue(publication, field, value):
    manager, valid = publication
    manager.bind.return_value = valid.model_copy(update={field: value})
    assert await publish(manager) == {}


@pytest.mark.parametrize("uuid", [None, "account"])
async def test_matching_new_binding_receipt_keeps_deferred_target(publication, uuid):
    manager, valid = publication
    manager.bind.return_value = valid.model_copy(update={"user_uuid": uuid})
    assert await publish(manager, uuid) == {"cert_serial": "credential"}


@pytest.mark.parametrize("firewall_id", [None, ""])
async def test_native_publication_without_firewall_receipt_does_not_queue(
    native_store, monkeypatch, firewall_id
):
    from api.certificates.network import ip_binding
    from api.core import database

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    monkeypatch.setattr(database, "db", native_store)
    manager = ip_binding.CertificateIPBindingManager()
    firewall = AsyncMock(return_value=firewall_id)
    monkeypatch.setattr(manager, "_create_firewall_rule", firewall)
    assert await publish(manager) == {}
    firewall.assert_awaited_once()
    for key in (
        "cert_ip_binding:device:credential",
        "cert_ip_binding:credential",
        "cert_device_uuid:credential",
        "device_uuid_cert:credential",
        "ip_cert_binding:192.168.5.8",
    ):
        assert await native_store.confirm_durable_value(key, None) is True
