from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi.responses import JSONResponse
from tests.passkey_binding_fakes import confirmed_passkey_binding

CRED = "6g-hu-jW9KJc_Y1AVXQ46g"


def _user():
    return SimpleNamespace(uuid="u-1", username="admin", registered_devices=[])


def _run_assignment(reserved, client_ip):
    from api.auth import endpoints

    mgr = AsyncMock()
    mgr.get_owned_binding.return_value = None
    mgr.bind.side_effect = confirmed_passkey_binding
    mgr.get_identifiers_for_ip.return_value = {"device_uuid": None}
    mgr.get_reserved_static_ip.return_value = reserved
    fake_db = AsyncMock()
    fake_db.get.return_value = None
    wa = AsyncMock()
    wa.get_user_credentials.return_value = [SimpleNamespace(credential_id=CRED)]
    out: dict = {}
    with (
        patch("api.certificates.network.cert_ip_binding_manager", mgr),
        patch("api.core.database.db", fake_db),
        patch.object(endpoints, "webauthn_manager", wa),
    ):
        asyncio.run(
            endpoints._assign_current_webauthn_zone(
                _user(), client_ip, provisioning_out=out
            )
        )
    mgr.bind.assert_awaited_once()
    mgr.get_reserved_static_ip.assert_awaited_with(CRED)
    return out


def test_sign_in_off_the_reservation_requests_provisioning():
    out = _run_assignment("192.168.1.7", "192.168.1.234")
    assert out == {
        "device_uuid": CRED,
        "cert_serial": CRED,
        "username": "admin",
        "client_ip": "192.168.1.234",
        "user_uuid": "u-1",
    }


def test_sign_in_from_the_reserved_address_requests_nothing():
    assert _run_assignment("192.168.1.7", "192.168.1.7") == {}


def test_no_reservation_requests_nothing():
    assert _run_assignment(None, "192.168.1.234") == {}


def test_second_device_uses_the_verified_key_and_gets_its_own_provisioning():
    from api.auth import endpoints

    mgr = AsyncMock()
    mgr.get_owned_binding.return_value = None
    mgr.bind.side_effect = confirmed_passkey_binding
    mgr.get_identifiers_for_ip.return_value = {}
    mgr.get_reserved_static_ip.return_value = None
    wa = AsyncMock()
    wa.get_user_credentials.return_value = [
        SimpleNamespace(credential_id="first-device"),
        SimpleNamespace(credential_id="second-device"),
    ]
    user = _user()
    user.registered_devices = ["first-device"]
    out = {}
    fake_db = AsyncMock()
    with (
        patch("api.certificates.network.cert_ip_binding_manager", mgr),
        patch("api.core.database.db", fake_db),
        patch.object(endpoints, "webauthn_manager", wa),
    ):
        asyncio.run(
            endpoints._assign_current_webauthn_zone(
                user, "192.168.1.218", out, credential_id="second-device"
            )
        )
    assert out["cert_serial"] == out["device_uuid"] == "second-device"
    assert mgr.bind.await_args.kwargs["certificate_serial"] == "second-device"
    mgr.get_reserved_static_ip.assert_awaited_once_with("second-device")
    wa.get_user_credentials.assert_not_awaited()
    assert fake_db.set_nx.await_args.args[0] == "cert_pin:second-device"


def test_second_key_on_an_already_bound_device_keeps_the_devices_identity():
    from api.auth import endpoints

    mgr = AsyncMock()
    mgr.get_owned_binding.return_value = None
    mgr.bind.side_effect = confirmed_passkey_binding
    mgr.get_identifiers_for_ip.return_value = {"device_uuid": "first-key"}
    mgr.get_reserved_static_ip.return_value = "192.168.1.3"
    fake_db = AsyncMock()

    async def _get(key):
        if key == "cert_pin:first-key":
            return {"username": "admin", "two_fa_method": "passkey", "status": "active"}
        return None

    fake_db.get.side_effect = _get
    out: dict = {}
    with (
        patch("api.certificates.network.cert_ip_binding_manager", mgr),
        patch("api.core.database.db", fake_db),
        patch.object(endpoints, "webauthn_manager", AsyncMock()),
        patch(
            "api.auth.services.passkey_rebind.provisioning_for",
            AsyncMock(return_value=None),
        ) as provisioning,
    ):
        asyncio.run(
            endpoints._assign_current_webauthn_zone(
                _user(), "192.168.1.3", out, credential_id="second-key"
            )
        )
    assert mgr.bind.await_args.kwargs["certificate_serial"] == "first-key"
    assert provisioning.await_args.kwargs["enroll_if_missing"] is False
    assert fake_db.set_nx.await_args.args[0] == "cert_pin:second-key"


def test_a_binding_of_another_user_does_not_capture_the_new_key():
    from api.auth import endpoints

    mgr = AsyncMock()
    mgr.get_owned_binding.return_value = None
    mgr.bind.side_effect = confirmed_passkey_binding
    mgr.get_identifiers_for_ip.return_value = {"device_uuid": "someone-else"}
    mgr.get_reserved_static_ip.return_value = None
    fake_db = AsyncMock()
    fake_db.get.return_value = {
        "username": "other",
        "two_fa_method": "passkey",
        "status": "active",
    }
    with (
        patch("api.certificates.network.cert_ip_binding_manager", mgr),
        patch("api.core.database.db", fake_db),
        patch.object(endpoints, "webauthn_manager", AsyncMock()),
    ):
        asyncio.run(
            endpoints._assign_current_webauthn_zone(
                _user(), "192.168.1.9", {}, credential_id="my-key"
            )
        )
    assert mgr.bind.await_args.kwargs["certificate_serial"] == "my-key"


def test_ambiguous_legacy_session_does_not_move_another_devices_reservation():
    from api.auth.services import passkey_rebind

    wa = AsyncMock()
    wa.get_user_credentials.return_value = [
        SimpleNamespace(credential_id="first-device"),
        SimpleNamespace(credential_id="second-device"),
    ]
    with patch("api.auth.webauthn_manager", wa):
        assert (
            asyncio.run(passkey_rebind._session_rebind_target("admin", "192.168.1.218"))
            is None
        )


def test_requested_arguments_fit_the_verify_pin_attachment():
    from api.registration.certificate.verification_routes import (
        _attach_admin_provisioning,
        _run_admin_provisioning,
    )

    out = _run_assignment("192.168.1.7", "192.168.1.234")
    response = JSONResponse({"success": True})
    _attach_admin_provisioning(response, **out)

    assert response.background.func is _run_admin_provisioning
    assert response.background.kwargs["vlan_lookup_key"] == CRED
    assert response.background.kwargs["is_on_setup_ap"] is False


def test_session_rebind_provisions_the_credential_that_owns_the_reservation():
    from api.auth.services import passkey_rebind

    mgr = AsyncMock()
    mgr.get_reserved_static_ip.side_effect = lambda serial: (
        "192.168.1.2" if serial == CRED else None
    )
    wa = AsyncMock()
    wa.get_user_credentials.return_value = [
        SimpleNamespace(credential_id="other-cred"),
        SimpleNamespace(credential_id=CRED),
    ]
    run = AsyncMock()
    with (
        patch("api.certificates.network.cert_ip_binding_manager", mgr),
        patch("api.auth.webauthn_manager", wa),
        patch(
            "api.registration.certificate.verification_routes._run_admin_provisioning",
            run,
        ),
        patch.object(passkey_rebind, "SESSION_REBIND_DELAY_SECONDS", 0),
    ):
        asyncio.run(passkey_rebind._run_session_rebind("admin", "192.168.1.218", CRED))

    run.assert_awaited_once_with(
        device_uuid=CRED,
        cert_serial=CRED,
        username="admin",
        client_ip="192.168.1.218",
        is_on_setup_ap=False,
        vlan_lookup_key=CRED,
    )


def test_session_rebind_runs_once_per_address():
    from api.auth.services import passkey_rebind

    fake_db = AsyncMock()
    fake_db.set_nx.side_effect = [True, False]
    spawned = []

    def _fake_spawn(coro, **_kw):
        spawned.append(coro)
        coro.close()

    with (
        patch("api.core.database.db", fake_db),
        patch.object(passkey_rebind, "spawn_bg", _fake_spawn),
    ):
        asyncio.run(passkey_rebind.schedule_session_rebind("admin", "192.168.1.218"))
        asyncio.run(passkey_rebind.schedule_session_rebind("admin", "192.168.1.218"))

    assert len(spawned) == 1
    assert fake_db.set_nx.await_args.args[0] == "passkey_rebind:192.168.1.218"


def _hook(identifiers):
    from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware

    mw = AdminCertificateMiddleware.__new__(AdminCertificateMiddleware)
    mgr = AsyncMock()
    mgr.get_identifiers_for_ip.return_value = identifiers
    schedule = AsyncMock()
    with (
        patch("api.certificates.network.cert_ip_binding_manager", mgr),
        patch("api.auth.services.passkey_rebind.schedule_session_rebind", schedule),
    ):
        asyncio.run(mw._maybe_schedule_passkey_rebind("admin", "192.168.1.218"))
    return schedule


def test_middleware_schedules_rebind_for_an_unbound_address():
    _hook({"device_uuid": None, "certificate_serial": None}).assert_awaited_once_with(
        "admin", "192.168.1.218"
    )


def test_middleware_leaves_a_bound_address_alone():
    _hook({"device_uuid": CRED, "certificate_serial": CRED}).assert_not_awaited()


def test_existing_verified_live_grant_is_not_recreated():
    from api.auth import endpoints

    mgr = AsyncMock()
    mgr.get_owned_binding.return_value = None
    mgr.bind.side_effect = confirmed_passkey_binding
    mgr.get_identifiers_for_ip.return_value = {}
    mgr.get_reserved_static_ip.return_value = "192.168.1.7"
    db = AsyncMock()
    out = {}
    with (
        patch("api.certificates.network.cert_ip_binding_manager", mgr),
        patch("api.core.database.db", db),
        patch(
            "api.auth.services.passkey_binding.refresh_current_grant",
            AsyncMock(return_value=True),
        ) as refresh,
    ):
        asyncio.run(
            endpoints._assign_current_webauthn_zone(
                _user(), "192.168.1.7", provisioning_out=out, credential_id=CRED
            )
        )
    refresh.assert_awaited_once_with(mgr, CRED, "admin", "192.168.1.7", user_uuid="u-1")
    mgr.bind.assert_not_awaited()
    assert out == {}


def test_unavailable_live_grant_check_retains_checked_provisioning():
    with patch(
        "api.auth.services.passkey_binding.refresh_current_grant",
        AsyncMock(side_effect=RuntimeError("nft read unavailable")),
    ):
        assert _run_assignment("192.168.1.7", "192.168.1.7") == {}


def test_owner_read_failure_does_not_fall_back_to_binding_or_queued_provisioning():
    from api.auth import endpoints
    from api.core.exceptions import NetworkError

    manager = AsyncMock()
    manager.get_owned_binding.return_value = None
    manager.bind.side_effect = confirmed_passkey_binding
    manager.get_identifiers_for_ip.return_value = {}
    out = {}
    target = {"cert_serial": CRED, "username": "admin", "client_ip": "192.168.1.7"}
    with (
        patch("api.certificates.network.cert_ip_binding_manager", manager),
        patch("api.core.database.db", AsyncMock()),
        patch(
            "api.auth.services.passkey_rebind.provisioning_for",
            AsyncMock(return_value=target),
        ),
        patch(
            "api.auth.services.passkey_binding.refresh_current_grant",
            AsyncMock(side_effect=NetworkError("owner unavailable")),
        ),
    ):
        asyncio.run(
            endpoints._assign_current_webauthn_zone(
                _user(), "192.168.1.7", provisioning_out=out, credential_id=CRED
            )
        )
    manager.bind.assert_not_awaited()
    assert out == {}


def test_refresh_receives_only_stored_user_uuid():
    from api.auth import endpoints
    from api.auth.models import User

    for uuid_fields, expected in [
        ({}, None),
        ({"uuid": "stored-account"}, "stored-account"),
    ]:
        user = User(
            username="admin",
            full_name="Admin",
            email="admin@example.com",
            hashed_password="unused",
            roles=["admin"],
            **uuid_fields,
        )
        manager = AsyncMock()
        manager.get_owned_binding.return_value = None
        manager.bind.side_effect = confirmed_passkey_binding
        manager.get_identifiers_for_ip.return_value = {}
        refresh = AsyncMock(return_value=True)
        with (
            patch("api.certificates.network.cert_ip_binding_manager", manager),
            patch("api.core.database.db", AsyncMock()),
            patch("api.auth.services.passkey_binding.refresh_current_grant", refresh),
        ):
            asyncio.run(
                endpoints._assign_current_webauthn_zone(
                    user, "192.168.1.7", credential_id=CRED
                )
            )
        assert refresh.await_args.kwargs["user_uuid"] == expected
        manager.bind.assert_not_awaited()
