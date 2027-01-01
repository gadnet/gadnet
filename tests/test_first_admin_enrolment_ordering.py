#!/usr/bin/env python3

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.auth.services.user_factory import UserCreationResult
from api.core.exceptions import WebAuthnError
from api.registration.certificate.webauthn_routes import _enrol_first_admin_credential

pytestmark = pytest.mark.asyncio

POLICY_REASON = (
    "Attestation format 'none' is not acceptable for first-admin enrolment "
    "while AAGUID pinning is enabled."
)


def _temp_user() -> SimpleNamespace:
    return SimpleNamespace(
        username="admin", uuid="11111111-2222-3333-4444-555555555555"
    )


def _enrol_kwargs(manager) -> dict:
    return {
        "webauthn_manager": manager,
        "temp_user": _temp_user(),
        "response": MagicMock(),
        "credential_name": "Admin Device (Direct Setup)",
        "authenticator_attachment": "platform",
        "device_type": "desktop",
        "admin_username": "admin",
        "client_ip": "192.168.1.76",
        "flow": "Direct",
    }


def _body(response) -> dict:
    return json.loads(bytes(response.body).decode())


async def test_policy_rejection_creates_no_user() -> None:
    manager = MagicMock()
    manager.verify_registration_no_persist = AsyncMock(
        side_effect=WebAuthnError(
            "Invalid attestation object",
            details={"reason": POLICY_REASON, "client_fault": True},
        )
    )
    manager.persist_credential = AsyncMock()

    with (
        patch(
            "api.registration.certificate.webauthn_routes.admin_user_factory"
        ) as factory,
        patch("api.registration.certificate.webauthn_routes.db") as mock_db,
    ):
        factory.create_admin_user = AsyncMock()
        mock_db.delete_user_with_indexes = AsyncMock()

        credential, user_result, error = await _enrol_first_admin_credential(
            **_enrol_kwargs(manager)
        )

        factory.create_admin_user.assert_not_awaited()
        mock_db.delete_user_with_indexes.assert_not_awaited()

    assert credential is None
    assert user_result is None
    assert error is not None


async def test_policy_rejection_is_400_not_500() -> None:
    manager = MagicMock()
    manager.verify_registration_no_persist = AsyncMock(
        side_effect=WebAuthnError(
            "Invalid attestation object",
            details={"reason": POLICY_REASON, "client_fault": True},
        )
    )

    with (
        patch(
            "api.registration.certificate.webauthn_routes.admin_user_factory"
        ) as factory,
        patch("api.registration.certificate.webauthn_routes.db"),
    ):
        factory.create_admin_user = AsyncMock()
        _, _, error = await _enrol_first_admin_credential(**_enrol_kwargs(manager))

    assert error.status_code == 400
    assert _body(error)["message"] == POLICY_REASON


async def test_server_fault_stays_500_and_stays_generic() -> None:
    manager = MagicMock()
    manager.verify_registration_no_persist = AsyncMock(
        side_effect=RuntimeError("redis connection reset")
    )

    with (
        patch(
            "api.registration.certificate.webauthn_routes.admin_user_factory"
        ) as factory,
        patch("api.registration.certificate.webauthn_routes.db"),
    ):
        factory.create_admin_user = AsyncMock()
        _, _, error = await _enrol_first_admin_credential(**_enrol_kwargs(manager))

        factory.create_admin_user.assert_not_awaited()

    assert error.status_code == 500
    assert "redis" not in _body(error)["message"].lower()


async def test_webauthn_error_without_reason_stays_500() -> None:
    manager = MagicMock()
    manager.verify_registration_no_persist = AsyncMock(
        side_effect=WebAuthnError("Registration verification failed")
    )

    with (
        patch(
            "api.registration.certificate.webauthn_routes.admin_user_factory"
        ) as factory,
        patch("api.registration.certificate.webauthn_routes.db"),
    ):
        factory.create_admin_user = AsyncMock()
        _, _, error = await _enrol_first_admin_credential(**_enrol_kwargs(manager))

    assert error.status_code == 500


async def test_success_path_creates_then_persists() -> None:
    calls: list[str] = []

    credential_obj = MagicMock()
    manager = MagicMock()

    async def _verify(*_args, **_kwargs):
        calls.append("verify")
        return credential_obj

    async def _persist(*_args, **_kwargs):
        calls.append("persist")

    manager.verify_registration_no_persist = _verify
    manager.persist_credential = _persist

    async def _create(**_kwargs):
        calls.append("create")
        return UserCreationResult(
            success=True,
            is_new_user=True,
            user_data={"uuid": "11111111-2222-3333-4444-555555555555"},
            error_message=None,
        )

    with (
        patch(
            "api.registration.certificate.webauthn_routes.admin_user_factory"
        ) as factory,
        patch("api.registration.certificate.webauthn_routes.db"),
    ):
        factory.create_admin_user = _create
        credential, user_result, error = await _enrol_first_admin_credential(
            **_enrol_kwargs(manager)
        )

    assert error is None
    assert credential is credential_obj
    assert user_result.success is True
    assert calls == ["verify", "create", "persist"]


async def test_persist_failure_rolls_back_the_user() -> None:
    manager = MagicMock()
    manager.verify_registration_no_persist = AsyncMock(return_value=MagicMock())
    manager.persist_credential = AsyncMock(side_effect=RuntimeError("write failed"))

    with (
        patch(
            "api.registration.certificate.webauthn_routes.admin_user_factory"
        ) as factory,
        patch("api.auth.services.user_factory.db") as mock_db,
    ):
        factory.create_admin_user = AsyncMock(
            return_value=UserCreationResult(
                success=True,
                is_new_user=True,
                user_data={"uuid": _temp_user().uuid},
                error_message=None,
            )
        )
        mock_db.delete_user_with_indexes = AsyncMock(return_value=True)
        mock_db.get = AsyncMock(return_value=None)

        _, _, error = await _enrol_first_admin_credential(**_enrol_kwargs(manager))

        mock_db.delete_user_with_indexes.assert_awaited_once_with(_temp_user().uuid)

    assert error.status_code == 500


async def test_falsy_credential_is_400_and_creates_no_user() -> None:
    manager = MagicMock()
    manager.verify_registration_no_persist = AsyncMock(return_value=None)

    with (
        patch(
            "api.registration.certificate.webauthn_routes.admin_user_factory"
        ) as factory,
        patch("api.registration.certificate.webauthn_routes.db"),
    ):
        factory.create_admin_user = AsyncMock()
        _, _, error = await _enrol_first_admin_credential(**_enrol_kwargs(manager))

        factory.create_admin_user.assert_not_awaited()

    assert error.status_code == 400
