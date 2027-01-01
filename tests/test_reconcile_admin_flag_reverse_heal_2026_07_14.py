#!/usr/bin/env python3

from unittest.mock import AsyncMock, MagicMock, patch

import pytest


@pytest.fixture
def manager():
    from api.network.wireless.setup_ap import SetupAPManager

    with patch("shutil.which", return_value="/usr/bin/doas"):
        yield SetupAPManager()


def _mock_db(store, keys):
    def _get(key, *args, **kwargs):
        return store.get(key)

    m = MagicMock()
    m.get = AsyncMock(side_effect=_get)
    m.keys = AsyncMock(return_value=keys)
    m.delete = AsyncMock(return_value=True)
    m.delete_user_with_indexes = AsyncMock(return_value=True)
    return m


@pytest.mark.asyncio
async def test_reasserts_flag_when_lost_but_admin_exists(manager):
    store = {
        "system:admin_configured": None,
        "users:u1": {"roles": ["admin"], "uuid": "u1", "username": "root"},
        "user_webauthn_creds:u1": [{"id": "cred-abc"}],
    }
    manager._mark_admin_flag = AsyncMock(return_value=True)

    with patch(
        "api.network.wireless.setup_ap.db", new=_mock_db(store, ["users:u1"])
    ), patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        new=AsyncMock(),
    ):
        result = await manager.reconcile_admin_flag()

    assert result == "reasserted"
    manager._mark_admin_flag.assert_awaited_once()
    assert manager._mark_admin_flag.await_args.args[0] == "root"


@pytest.mark.asyncio
async def test_noop_when_stage1_and_no_admin(manager):
    store = {"system:admin_configured": None}
    manager._mark_admin_flag = AsyncMock(return_value=True)

    with patch("api.network.wireless.setup_ap.db", new=_mock_db(store, [])):
        result = await manager.reconcile_admin_flag()

    assert result == ""
    manager._mark_admin_flag.assert_not_called()


@pytest.mark.asyncio
async def test_noop_when_flag_legit(manager):
    store = {
        "system:admin_configured": {"configured": True},
        "users:u1": {"roles": ["admin"], "uuid": "u1", "username": "root"},
        "user_webauthn_creds:u1": [{"id": "cred-abc"}],
    }
    manager._mark_admin_flag = AsyncMock(return_value=True)

    with patch("api.network.wireless.setup_ap.db", new=_mock_db(store, ["users:u1"])):
        result = await manager.reconcile_admin_flag()

    assert result == ""
    manager._mark_admin_flag.assert_not_called()


@pytest.mark.asyncio
async def test_clears_flag_when_no_usable_admin(manager):
    store = {
        "system:admin_configured": {"configured": True},
        "users:u1": {"roles": ["admin"], "uuid": "u1", "username": "ghost"},
    }
    mock_db = _mock_db(store, ["users:u1"])

    with patch("api.network.wireless.setup_ap.db", new=mock_db), patch(
        "api.startup.first_boot.clear_first_boot_marker",
        new=AsyncMock(return_value=True),
    ), patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        new=AsyncMock(),
    ):
        result = await manager.reconcile_admin_flag()

    assert result == "cleared"
    mock_db.delete.assert_awaited()


_CERT_ADMIN = {
    "roles": ["admin"],
    "uuid": "u1",
    "username": "admin",
    "auth_method": "certificate",
    "certificate_serial": "S1",
    "two_fa_method": "pin",
}


@pytest.mark.asyncio
async def test_noop_when_flag_legit_certificate_admin(manager):
    store = {
        "system:admin_configured": {"configured": True},
        "users:u1": dict(_CERT_ADMIN),
        "cert_pin:S1": {"pin_hash": "x", "username": "admin"},
    }
    mock_db = _mock_db(store, ["users:u1"])
    manager._mark_admin_flag = AsyncMock(return_value=True)

    with patch("api.network.wireless.setup_ap.db", new=mock_db):
        result = await manager.reconcile_admin_flag()

    assert result == ""
    mock_db.delete_user_with_indexes.assert_not_awaited()
    mock_db.delete.assert_not_awaited()
    manager._mark_admin_flag.assert_not_called()


@pytest.mark.asyncio
async def test_reasserts_flag_for_certificate_admin(manager):
    store = {
        "system:admin_configured": None,
        "users:u1": dict(_CERT_ADMIN),
        "cert_pin:S1": {"pin_hash": "x", "username": "admin"},
    }
    manager._mark_admin_flag = AsyncMock(return_value=True)

    with patch(
        "api.network.wireless.setup_ap.db", new=_mock_db(store, ["users:u1"])
    ), patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        new=AsyncMock(),
    ):
        result = await manager.reconcile_admin_flag()

    assert result == "reasserted"
    assert manager._mark_admin_flag.await_args.args[0] == "admin"


@pytest.mark.asyncio
async def test_clears_when_certificate_admin_has_no_pin_record(manager):
    store = {
        "system:admin_configured": {"configured": True},
        "users:u1": dict(_CERT_ADMIN),
    }
    mock_db = _mock_db(store, ["users:u1"])

    with patch("api.network.wireless.setup_ap.db", new=mock_db), patch(
        "api.startup.first_boot.clear_first_boot_marker",
        new=AsyncMock(return_value=True),
    ), patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        new=AsyncMock(),
    ) as audit:
        result = await manager.reconcile_admin_flag()

    assert result == "cleared"
    mock_db.delete_user_with_indexes.assert_awaited_once_with("u1")
    details = audit.await_args.kwargs["details"]
    assert details["auth_method"] == "certificate"
    assert details["certificate_serial_present"] is True
    assert details["authenticator_kinds_checked"] == ["passkey", "certificate"]


@pytest.mark.asyncio
async def test_tpm_hybrid_counts_as_certificate_admin(manager):
    store = {
        "system:admin_configured": {"configured": True},
        "users:u1": {
            "roles": ["admin"],
            "uuid": "u1",
            "username": "admin",
            "auth_method": "webauthn",
            "certificate_serial": "S1",
            "two_fa_method": "pin",
        },
        "cert_pin:S1": {"pin_hash": "x"},
    }
    mock_db = _mock_db(store, ["users:u1"])

    with patch("api.network.wireless.setup_ap.db", new=mock_db):
        result = await manager.reconcile_admin_flag()

    assert result == ""
    mock_db.delete_user_with_indexes.assert_not_awaited()
