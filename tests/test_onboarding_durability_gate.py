#!/usr/bin/env python3

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

pytestmark = pytest.mark.asyncio


@pytest.fixture(autouse=True)
def _init_db_proxy():
    from api.core.database import get_db, set_db

    try:
        set_db(get_db())
    except Exception:
        pass


def _setup_manager():
    from api.admin.setup import SetupManager

    return SetupManager()


async def test_gate_raises_when_user_row_missing():
    sm = _setup_manager()
    with (
        patch("api.admin.setup.db") as mdb,
        patch("api.admin.setup.audit_logger") as maudit,
    ):
        mdb.get_user_safe = AsyncMock(return_value=None)
        maudit.log_security_event = AsyncMock()

        with pytest.raises(RuntimeError):
            await sm._verify_admin_authenticator_or_raise("admin")

        maudit.log_security_event.assert_awaited()


async def test_gate_raises_when_user_has_no_uuid():
    sm = _setup_manager()
    with (
        patch("api.admin.setup.db") as mdb,
        patch("api.admin.setup.audit_logger") as maudit,
    ):
        mdb.get_user_safe = AsyncMock(return_value={"username": "admin"})
        maudit.log_security_event = AsyncMock()

        with pytest.raises(RuntimeError):
            await sm._verify_admin_authenticator_or_raise("admin")


async def test_gate_raises_when_no_authenticator_retrievable():
    sm = _setup_manager()
    with (
        patch("api.admin.setup.db") as mdb,
        patch("api.admin.setup.audit_logger") as maudit,
        patch("api.auth.webauthn.WebAuthnManager") as mwm,
    ):
        mdb.get_user_safe = AsyncMock(
            return_value={"uuid": "u1", "auth_method": "webauthn"}
        )
        mdb.get = AsyncMock(return_value=None)
        mwm.return_value.get_user_credentials = AsyncMock(return_value=[])
        maudit.log_security_event = AsyncMock()

        with pytest.raises(RuntimeError):
            await sm._verify_admin_authenticator_or_raise("admin")

        maudit.log_security_event.assert_awaited()


async def test_gate_passes_with_retrievable_passkey():
    sm = _setup_manager()
    with (
        patch("api.admin.setup.db") as mdb,
        patch("api.auth.webauthn.WebAuthnManager") as mwm,
    ):
        mdb.get_user_safe = AsyncMock(
            return_value={"uuid": "u1", "auth_method": "webauthn"}
        )
        mdb.get = AsyncMock(return_value=None)
        mwm.return_value.get_user_credentials = AsyncMock(
            return_value=[MagicMock()]
        )

        await sm._verify_admin_authenticator_or_raise("admin")


async def test_gate_passes_with_certificate_2fa():
    sm = _setup_manager()
    with (
        patch("api.admin.setup.db") as mdb,
        patch("api.auth.webauthn.WebAuthnManager") as mwm,
    ):
        mdb.get_user_safe = AsyncMock(
            return_value={
                "uuid": "u1",
                "auth_method": "certificate",
                "certificate_serial": "S1",
            }
        )

        async def _get(key):
            return {"pin_hash": "x"} if key == "cert_pin:S1" else None

        mdb.get = AsyncMock(side_effect=_get)
        mwm.return_value.get_user_credentials = AsyncMock(return_value=[])

        await sm._verify_admin_authenticator_or_raise("admin")


async def test_finalize_propagates_gate_failure_and_does_not_flip_flag():
    sm = _setup_manager()
    with (
        patch.object(
            sm,
            "_verify_admin_authenticator_or_raise",
            AsyncMock(side_effect=RuntimeError("no usable authenticator")),
        ),
        patch("api.network.setup_ap_manager") as map_,
        patch("api.admin.setup.db") as mdb,
    ):
        map_._mark_admin_flag = AsyncMock(return_value=True)
        map_.setup_ap_mode = "bridged"
        map_.is_client_on_setup_ap = MagicMock(return_value=False)
        mdb.set = AsyncMock(return_value=True)

        with pytest.raises(RuntimeError):
            await sm.complete_initial_admin_setup("admin", client_ip="192.168.1.5")

        map_._mark_admin_flag.assert_not_awaited()
