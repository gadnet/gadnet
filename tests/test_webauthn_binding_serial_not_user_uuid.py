from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from tests.passkey_binding_fakes import confirmed_passkey_binding


def _run(coro):
    return asyncio.run(coro)


def _make_user():
    return SimpleNamespace(
        uuid="e3d7cc03-a2bf-4861-8ce9-896158764206",
        username="admin",
        registered_devices=[],
    )


def _patches(endpoints, fake_mgr, fake_db, fake_wa):
    return (
        patch("api.certificates.network.cert_ip_binding_manager", fake_mgr),
        patch("api.core.database.db", fake_db),
        patch.object(endpoints, "webauthn_manager", fake_wa),
    )


def test_binding_uses_credential_id_not_user_uuid_when_ip_has_no_device():
    from api.auth import endpoints

    user = _make_user()
    fake_mgr = AsyncMock()
    fake_mgr.get_owned_binding.return_value = None
    fake_mgr.bind.side_effect = confirmed_passkey_binding
    fake_mgr.get_identifiers_for_ip.return_value = {"device_uuid": None}
    fake_db = AsyncMock()
    fake_db.get.return_value = None
    fake_wa = AsyncMock()
    fake_wa.get_user_credentials.return_value = [
        SimpleNamespace(credential_id="cred-abc-123")
    ]

    p1, p2, p3 = _patches(endpoints, fake_mgr, fake_db, fake_wa)
    with p1, p2, p3:
        result = _run(endpoints._assign_current_webauthn_zone(user, "192.168.1.76"))

    assert result is None
    fake_mgr.bind.assert_awaited_once()
    kwargs = fake_mgr.bind.await_args.kwargs
    assert kwargs["certificate_serial"] == "cred-abc-123"
    assert kwargs["certificate_serial"] != user.uuid
    assert kwargs["device_uuid"] == "cred-abc-123"


def test_binding_reuses_existing_device_uuid_on_ip():
    from api.auth import endpoints

    user = _make_user()
    fake_mgr = AsyncMock()
    fake_mgr.get_owned_binding.return_value = None
    fake_mgr.bind.side_effect = confirmed_passkey_binding
    fake_mgr.get_identifiers_for_ip.return_value = {"device_uuid": "bQhUhCAJ"}
    fake_db = AsyncMock()
    fake_db.get.return_value = None
    fake_wa = AsyncMock()

    p1, p2, p3 = _patches(endpoints, fake_mgr, fake_db, fake_wa)
    with p1, p2, p3:
        _run(endpoints._assign_current_webauthn_zone(user, "192.168.1.76"))

    kwargs = fake_mgr.bind.await_args.kwargs
    assert kwargs["certificate_serial"] == "bQhUhCAJ"
    assert kwargs["certificate_serial"] != user.uuid
    fake_wa.get_user_credentials.assert_not_awaited()


def test_no_credential_skips_binding_rather_than_poisoning():
    from api.auth import endpoints

    user = _make_user()
    fake_mgr = AsyncMock()
    fake_mgr.get_owned_binding.return_value = None
    fake_mgr.bind.side_effect = confirmed_passkey_binding
    fake_mgr.get_identifiers_for_ip.return_value = {"device_uuid": None}
    fake_db = AsyncMock()
    fake_db.get.return_value = None
    fake_wa = AsyncMock()
    fake_wa.get_user_credentials.return_value = []

    p1, p2, p3 = _patches(endpoints, fake_mgr, fake_db, fake_wa)
    with p1, p2, p3:
        result = _run(endpoints._assign_current_webauthn_zone(user, "192.168.1.76"))

    assert result is None
    fake_mgr.bind.assert_not_awaited()
