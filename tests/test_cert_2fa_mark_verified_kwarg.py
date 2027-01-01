#!/usr/bin/env python3

from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, create_autospec, patch

import pytest
from fastapi.responses import JSONResponse

from api.certificates.network.ip_binding import (
    CertificateIPBinding,
    CertificateIPBindingManager,
)

ROUTES = "api.registration.certificate.verification_routes"
BINDING_MANAGER = "api.certificates.network.ip_binding.cert_ip_binding_manager"
CALLER_LOOKUP_MANAGER = "api.certificates.network.cert_ip_binding_manager"
DEVICE_UUID = "device-uuid-0001"
SERIAL = "273868584903047308687103106815307727455824071780"
PARTIAL_TOKEN = "p" * 40
CLIENT_IP = "192.168.1.115"
NEW_IP = "192.168.1.221"
RESERVED_IP = "192.168.1.8"


def _autospec_manager() -> MagicMock:
    manager = create_autospec(CertificateIPBindingManager, instance=True)
    manager.mark_2fa_verified.return_value = True
    manager.bind.side_effect = lambda **kw: CertificateIPBinding(**kw)
    manager.get_binding.return_value = None

    async def owned_binding(identifier, **kwargs):
        return await manager.get_binding(identifier)

    manager.get_owned_binding = AsyncMock(side_effect=owned_binding)
    manager.get_identifiers_for_ip.return_value = {
        "device_uuid": None,
        "certificate_serial": None,
    }
    return manager


def _request() -> MagicMock:
    request = MagicMock()
    request.headers = {"user-agent": "pytest"}
    request.cookies = {}
    return request


def _partial_auth(two_fa_method: str = "pin") -> dict:
    return {
        "username": "admin",
        "roles": ["admin"],
        "certificate_serial": DEVICE_UUID,
        "device_fingerprint": None,
        "two_fa_method": two_fa_method,
    }


def _limiter() -> SimpleNamespace:
    return SimpleNamespace(
        check_auth_rate_limit=AsyncMock(return_value=(True, {})),
        record_auth_failure=AsyncMock(),
        record_auth_success=AsyncMock(),
    )


def _common_patches(
    manager: MagicMock, partial_auth: dict, client_ip: str = CLIENT_IP
) -> list:
    fake_db = SimpleNamespace(
        get_user_safe=AsyncMock(
            return_value={
                "uuid": "test-account",
                "username": "admin",
                "full_name": "Admin",
                "email": "admin@example.com",
                "hashed_password": "x",
                "roles": ["admin"],
                "is_active": True,
            }
        ),
        get=AsyncMock(return_value=partial_auth),
        delete=AsyncMock(return_value=True),
    )
    return [
        patch(f"{ROUTES}.get_client_ip", return_value=client_ip),
        patch(f"{ROUTES}.db", fake_db),
        patch("api.registration.certificate._helpers.token_utils.db", fake_db),
        patch(
            f"{ROUTES}.create_2fa_complete_response",
            AsyncMock(return_value=(JSONResponse({"success": True}), {"a": "t"})),
        ),
        patch(f"{ROUTES}.handle_vlan_transition", AsyncMock(return_value=None)),
        patch(
            f"{ROUTES}.build_admin_migration_descriptor",
            AsyncMock(return_value={"admin_migration_pending": True}),
        ),
        patch(f"{ROUTES}.set_auth_cookie", MagicMock()),
        patch(f"{ROUTES}._pin_rate_limiter", return_value=_limiter()),
        patch(
            f"{ROUTES}.audit_logger",
            SimpleNamespace(log_security_event=AsyncMock()),
        ),
        patch(BINDING_MANAGER, manager),
        patch(CALLER_LOOKUP_MANAGER, manager),
    ]


def _valid_pin_result() -> SimpleNamespace:
    return SimpleNamespace(
        is_valid=True,
        is_locked=False,
        is_revoked=False,
        error_message=None,
        remaining_seconds=None,
        username="admin",
    )


def _pin_validator_patch():
    return patch(
        f"{ROUTES}.pin_validator",
        SimpleNamespace(
            validate_certificate_pin=AsyncMock(return_value=_valid_pin_result())
        ),
    )


async def _run(patches: list, coro_factory):
    with ExitStack() as stack:
        for entered in patches:
            stack.enter_context(entered)
        return await coro_factory()


@pytest.mark.asyncio
async def test_cert_2fa_pin_flow_marks_binding_by_identifier():
    from api.registration.certificate.schemas import CertificatePinVerifyRequest
    from api.registration.certificate.verification_routes import verify_certificate_pin

    manager = _autospec_manager()
    patches = _common_patches(manager, _partial_auth())
    patches.append(_pin_validator_patch())
    body = CertificatePinVerifyRequest(
        device_uuid=DEVICE_UUID, cert_pin="1234", partial_token=PARTIAL_TOKEN
    )

    await _run(patches, lambda: verify_certificate_pin(_request(), body))

    manager.mark_2fa_verified.assert_awaited_once_with(
        identifier=DEVICE_UUID,
        method="pin",
        identifier_type="cert",
        expected_username="admin",
        expected_user_uuid="test-account",
    )


@pytest.mark.asyncio
async def test_legacy_cert_pin_flow_marks_binding_by_identifier():
    from api.registration.certificate.schemas import CertificatePinVerifyRequest
    from api.registration.certificate.verification_routes import verify_certificate_pin

    manager = _autospec_manager()
    patches = _common_patches(manager, _partial_auth())
    patches.append(_pin_validator_patch())
    body = CertificatePinVerifyRequest(device_uuid=DEVICE_UUID, cert_pin="1234")

    await _run(patches, lambda: verify_certificate_pin(_request(), body))

    manager.mark_2fa_verified.assert_awaited_once_with(
        identifier=DEVICE_UUID,
        method="pin",
        identifier_type="cert",
        expected_username="admin",
        expected_user_uuid="test-account",
    )


@pytest.mark.asyncio
async def test_cert_2fa_passkey_flow_marks_binding_by_identifier():
    from api.registration.certificate.schemas import CertificatePasskeyVerifyRequest
    from api.registration.certificate.verification_routes import (
        verify_certificate_passkey,
    )

    manager = _autospec_manager()
    manager.get_binding.return_value = CertificateIPBinding(
        certificate_serial=DEVICE_UUID,
        device_uuid=DEVICE_UUID,
        username="admin",
        user_uuid="test-account",
        ip_address=CLIENT_IP,
        zone="admin",
    )
    patches = _common_patches(manager, _partial_auth("passkey"))
    patches.extend(
        [
            patch(
                "api.auth.webauthn.webauthn_manager",
                SimpleNamespace(
                    verify_authentication_enhanced=AsyncMock(
                        return_value={
                            "success": True,
                            "user": SimpleNamespace(username="admin"),
                        }
                    )
                ),
            ),
            patch("api.auth.webauthn.utils.read_ceremony_cookie", return_value=None),
        ]
    )
    body = CertificatePasskeyVerifyRequest(
        device_uuid=DEVICE_UUID,
        partial_token=PARTIAL_TOKEN,
        credential={"id": "cred", "rawId": "cred", "response": {}},
    )

    await _run(patches, lambda: verify_certificate_passkey(_request(), body))

    manager.mark_2fa_verified.assert_awaited_once_with(
        identifier=DEVICE_UUID,
        method="passkey",
        identifier_type="cert",
        expected_username="admin",
        expected_user_uuid="test-account",
    )


@pytest.mark.asyncio
async def test_real_manager_accepts_the_shape_the_routes_send():
    binding = CertificateIPBinding(
        certificate_serial=DEVICE_UUID,
        device_uuid=DEVICE_UUID,
        ip_address=CLIENT_IP,
    )
    written: dict = {}

    async def _set(key, value, expire=None):
        written[key] = value
        return True

    manager = CertificateIPBindingManager()
    with (
        patch(
            "api.certificates.network.ip_binding._get_db",
            return_value=SimpleNamespace(set=_set, set_durable=_set),
        ),
        patch.object(manager, "get_binding", AsyncMock(return_value=binding)),
    ):
        result = await manager.mark_2fa_verified(identifier=DEVICE_UUID, method="pin")

    assert result is True
    assert binding.two_fa_verified is True
    assert binding.two_fa_method == "pin"
    assert written, "binding was never written back"


def _permanent_binding_at(ip: str) -> CertificateIPBinding:
    return CertificateIPBinding(
        certificate_serial=SERIAL,
        device_uuid=DEVICE_UUID,
        ip_address=ip,
        zone="admin",
        username="admin",
        two_fa_verified=True,
        two_fa_method="pin",
        expires_at=None,
    )


def _manager_with_primary(ip: str, reverse_hit: bool) -> MagicMock:
    manager = _autospec_manager()
    manager.get_binding.return_value = _permanent_binding_at(ip)
    manager.get_identifiers_for_ip.return_value = (
        {"device_uuid": DEVICE_UUID, "certificate_serial": SERIAL}
        if reverse_hit
        else {"device_uuid": None, "certificate_serial": None}
    )
    return manager


@pytest.mark.parametrize("partial_token", [None, PARTIAL_TOKEN])
@pytest.mark.asyncio
async def test_pin_from_new_ip_binds_caller_and_defers_provisioning(partial_token):
    from api.registration.certificate.schemas import CertificatePinVerifyRequest
    from api.registration.certificate.verification_routes import (
        _run_admin_provisioning,
        verify_certificate_pin,
    )

    manager = _manager_with_primary(RESERVED_IP, reverse_hit=False)
    partial = _partial_auth()
    partial["certificate_serial"] = DEVICE_UUID
    patches = _common_patches(manager, partial, client_ip=NEW_IP)
    patches.append(_pin_validator_patch())
    body = CertificatePinVerifyRequest(
        device_uuid=DEVICE_UUID, cert_pin="1234", partial_token=partial_token
    )

    response = await _run(patches, lambda: verify_certificate_pin(_request(), body))

    manager.bind.assert_awaited_once()
    kwargs = manager.bind.await_args.kwargs
    assert kwargs["ip_address"] == NEW_IP
    assert kwargs["certificate_serial"] == SERIAL, "bind() must use the real serial"
    assert kwargs["device_uuid"] == DEVICE_UUID
    assert kwargs["create_firewall_rule"] is False
    manager.mark_2fa_verified.assert_awaited_once_with(
        identifier=SERIAL,
        method="pin",
        identifier_type="cert",
        expected_username="admin",
        expected_user_uuid="test-account",
    )

    assert response.background is not None
    assert response.background.func is _run_admin_provisioning
    assert response.background.kwargs["client_ip"] == NEW_IP
    assert response.background.kwargs["cert_serial"] == SERIAL
    assert response.background.kwargs["vlan_lookup_key"] == SERIAL
    assert response.background.kwargs["is_on_setup_ap"] is False


@pytest.mark.asyncio
async def test_pin_from_new_ip_does_not_disassociate_inline():
    from api.registration.certificate.schemas import CertificatePinVerifyRequest
    from api.registration.certificate.verification_routes import verify_certificate_pin

    manager = _manager_with_primary(RESERVED_IP, reverse_hit=False)
    patches = _common_patches(manager, _partial_auth(), client_ip=NEW_IP)
    patches.append(_pin_validator_patch())
    inline = AsyncMock(return_value=None)
    patches.append(patch(f"{ROUTES}.handle_vlan_transition", inline))
    body = CertificatePinVerifyRequest(device_uuid=DEVICE_UUID, cert_pin="1234")

    await _run(patches, lambda: verify_certificate_pin(_request(), body))

    inline.assert_not_awaited()


@pytest.mark.asyncio
async def test_pin_from_bound_ip_does_not_rebind():
    from api.registration.certificate.schemas import CertificatePinVerifyRequest
    from api.registration.certificate.verification_routes import verify_certificate_pin

    manager = _manager_with_primary(RESERVED_IP, reverse_hit=True)
    patches = _common_patches(manager, _partial_auth(), client_ip=NEW_IP)
    patches.append(_pin_validator_patch())
    body = CertificatePinVerifyRequest(device_uuid=DEVICE_UUID, cert_pin="1234")

    response = await _run(patches, lambda: verify_certificate_pin(_request(), body))

    manager.bind.assert_not_awaited()
    manager.mark_2fa_verified.assert_awaited_once_with(
        identifier=SERIAL,
        method="pin",
        identifier_type="cert",
        expected_username="admin",
        expected_user_uuid="test-account",
    )
    assert response.background is None


@pytest.mark.asyncio
async def test_jwt_carries_the_binding_serial_not_the_device_uuid():
    from api.registration.certificate.schemas import CertificatePinVerifyRequest
    from api.registration.certificate.verification_routes import verify_certificate_pin

    manager = _manager_with_primary(RESERVED_IP, reverse_hit=False)
    patches = _common_patches(manager, _partial_auth(), client_ip=NEW_IP)
    patches.append(_pin_validator_patch())
    issue = AsyncMock(return_value=(JSONResponse({"success": True}), {"a": "t"}))
    patches.append(patch(f"{ROUTES}.create_2fa_complete_response", issue))
    body = CertificatePinVerifyRequest(device_uuid=DEVICE_UUID, cert_pin="1234")

    await _run(patches, lambda: verify_certificate_pin(_request(), body))

    assert issue.await_args.kwargs["cert_serial"] == SERIAL


@pytest.mark.asyncio
async def test_per_ip_throttle_answers_429_before_the_pin_is_checked():
    from api.registration.certificate.schemas import CertificatePinVerifyRequest
    from api.registration.certificate.verification_routes import verify_certificate_pin

    manager = _autospec_manager()
    patches = _common_patches(manager, _partial_auth(), client_ip=NEW_IP)
    limiter = _limiter()
    limiter.check_auth_rate_limit = AsyncMock(
        return_value=(False, {"reason": "rate_limit_exceeded", "retry_after": 42})
    )
    patches.append(patch(f"{ROUTES}._pin_rate_limiter", return_value=limiter))
    validate = AsyncMock(return_value=_valid_pin_result())
    patches.append(
        patch(
            f"{ROUTES}.pin_validator",
            SimpleNamespace(validate_certificate_pin=validate),
        )
    )
    body = CertificatePinVerifyRequest(device_uuid=DEVICE_UUID, cert_pin="1234")

    response = await _run(patches, lambda: verify_certificate_pin(_request(), body))

    assert response.status_code == 429
    assert response.headers["retry-after"] == "42"
    validate.assert_not_awaited()


@pytest.mark.asyncio
async def test_unbound_caller_is_flagged_to_pin_validator():
    from api.registration.certificate.schemas import CertificatePinVerifyRequest
    from api.registration.certificate.verification_routes import verify_certificate_pin

    for reverse_hit, expected in ((False, False), (True, True)):
        manager = _manager_with_primary(RESERVED_IP, reverse_hit=reverse_hit)
        patches = _common_patches(manager, _partial_auth(), client_ip=NEW_IP)
        validate = AsyncMock(return_value=_valid_pin_result())
        patches.append(
            patch(
                f"{ROUTES}.pin_validator",
                SimpleNamespace(validate_certificate_pin=validate),
            )
        )
        body = CertificatePinVerifyRequest(device_uuid=DEVICE_UUID, cert_pin="1234")

        await _run(patches, lambda: verify_certificate_pin(_request(), body))

        assert validate.await_args.kwargs["caller_bound"] is expected


@pytest.mark.asyncio
async def test_real_bind_on_permanent_primary_adds_reverse_key_for_new_ip():
    store: dict = {}
    deleted: list = []

    primary = _permanent_binding_at(RESERVED_IP)
    store[f"cert_ip_binding:device:{DEVICE_UUID}"] = primary.model_dump(mode="json")
    store[f"cert_device_uuid:{SERIAL}"] = {"device_uuid": DEVICE_UUID}

    async def _get(key, *args, **kwargs):
        return store.get(key)

    async def _set(key, value, expire=None, **kwargs):
        store[key] = value
        return True

    async def _delete(key, *args, **kwargs):
        deleted.append(key)
        store.pop(key, None)
        return True

    async def _confirm(key, expected):
        return store.get(key) == expected

    async def _read_durable(key):
        row = store.get(key)
        return (dict(row), dict(row)) if isinstance(row, dict) else None

    fake_db = SimpleNamespace(
        get=_get,
        set=_set,
        set_durable=_set,
        delete=_delete,
        confirm_durable_value=_confirm,
        read_durable_records=_read_durable,
    )
    manager = CertificateIPBindingManager()
    store[f"{manager.PREFIX_CERT_TO_IP}:{SERIAL}"] = {"device_uuid": DEVICE_UUID}
    store[f"{manager.PREFIX_UUID_TO_CERT}:{DEVICE_UUID}"] = {
        "certificate_serial": SERIAL
    }
    with patch("api.certificates.network.ip_binding._get_db", return_value=fake_db):
        result = await manager.bind(
            certificate_serial=SERIAL,
            device_uuid=DEVICE_UUID,
            ip_address=NEW_IP,
            zone="admin",
            username="admin",
            duration_hours=8,
            create_firewall_rule=False,
        )

    assert result.ip_address == NEW_IP
    reverse = store.get(f"ip_cert_binding:{NEW_IP}")
    assert reverse and reverse["device_uuid"] == DEVICE_UUID
    assert reverse["certificate_serial"] == SERIAL
    primary_after = store[f"cert_ip_binding:device:{DEVICE_UUID}"]
    assert primary_after["ip_address"] == RESERVED_IP, "permanent primary rewritten"
    assert primary_after["expires_at"] is None
    assert f"ip_cert_binding:{RESERVED_IP}" not in deleted
