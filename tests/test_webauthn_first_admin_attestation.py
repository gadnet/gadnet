#!/usr/bin/env python3

from __future__ import annotations

import base64
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.auth.models import User
from api.auth.webauthn.manager import WebAuthnManager, _aaguid_pinning_active
from api.core.exceptions import WebAuthnError

pytestmark = pytest.mark.asyncio

ZERO_AAGUID = "00000000-0000-0000-0000-000000000000"


def _admin_user() -> User:
    return User(
        username="admin",
        full_name="Test Admin",
        email="admin@gadnet.local",
        hashed_password="hashed",
        roles=["admin"],
        is_active=True,
    )


def _pinning_config(*, enforce: bool, whitelist: set[str]) -> SimpleNamespace:
    return SimpleNamespace(
        security=SimpleNamespace(
            WEBAUTHN_ENFORCE_AAGUID_VALIDATION=enforce,
            WEBAUTHN_AAGUID_WHITELIST_SET=whitelist,
        )
    )


def _encode_attestation(fmt: str) -> str:
    import cbor2

    payload = cbor2.dumps(
        {"fmt": fmt, "authData": b"\x00" * 37, "attStmt": {}},
    )
    return base64.urlsafe_b64encode(payload).decode().rstrip("=")


async def test_pinning_inactive_by_default() -> None:
    with patch(
        "api.auth.webauthn.manager.get_config",
        return_value=_pinning_config(enforce=False, whitelist=set()),
    ):
        assert _aaguid_pinning_active() is False


async def test_pinning_inactive_when_whitelist_empty() -> None:
    with patch(
        "api.auth.webauthn.manager.get_config",
        return_value=_pinning_config(enforce=True, whitelist=set()),
    ):
        assert _aaguid_pinning_active() is False


async def test_pinning_inactive_when_flag_off() -> None:
    with patch(
        "api.auth.webauthn.manager.get_config",
        return_value=_pinning_config(enforce=False, whitelist={"aaaa"}),
    ):
        assert _aaguid_pinning_active() is False


async def test_pinning_active_when_both_set() -> None:
    with patch(
        "api.auth.webauthn.manager.get_config",
        return_value=_pinning_config(enforce=True, whitelist={"aaaa"}),
    ):
        assert _aaguid_pinning_active() is True


async def _generate_options(
    *,
    pinning: bool,
    allow_platform: bool,
    stored_user: dict | None = None,
    saved: bool | None = True,
) -> dict:
    manager = WebAuthnManager()
    with (
        patch("api.auth.webauthn.manager.db") as mock_db,
        patch("api.auth.webauthn.manager._aaguid_pinning_active", return_value=pinning),
        patch.object(manager, "_check_rate_limit", AsyncMock(return_value=None)),
        patch.object(manager, "_get_user_credentials", AsyncMock(return_value=[])),
    ):
        mock_db.set = AsyncMock(return_value=saved)
        mock_db.get = AsyncMock(return_value=None)
        mock_db.get_user_safe = AsyncMock(return_value=stored_user)
        return await manager.generate_registration_options(
            _admin_user(), allow_platform=allow_platform
        )


async def test_first_admin_asks_for_none_when_pinning_off() -> None:
    options = await _generate_options(pinning=False, allow_platform=True)
    assert options["attestation"] == "none"


async def test_first_admin_asks_for_direct_when_pinning_on() -> None:
    options = await _generate_options(pinning=True, allow_platform=True)
    assert options["attestation"] == "direct"
    assert options["authenticatorSelection"]["residentKey"] == "required"
    assert "authenticatorAttachment" not in options["authenticatorSelection"]


async def test_first_admin_prefers_external_authenticator_by_default() -> None:
    options = await _generate_options(pinning=True, allow_platform=False)
    assert (
        options["authenticatorSelection"]["authenticatorAttachment"] == "cross-platform"
    )
    assert options["hints"] == ["hybrid", "security-key"]


async def test_admin_with_certificate_enrols_with_model_attestation() -> None:
    options = await _generate_options(
        pinning=True, allow_platform=False, stored_user={"auth_method": "certificate"}
    )
    assert options["attestation"] == "direct"
    assert options["authenticatorSelection"]["residentKey"] == "preferred"
    assert "authenticatorAttachment" not in options["authenticatorSelection"]


@pytest.mark.parametrize("saved", [False, None])
async def test_registration_options_require_confirmed_challenge_storage(saved) -> None:
    with pytest.raises(WebAuthnError, match="Failed to generate registration options"):
        await _generate_options(pinning=True, allow_platform=False, saved=saved)


async def test_pref_is_persisted_into_the_challenge() -> None:
    manager = WebAuthnManager()
    with (
        patch("api.auth.webauthn.manager.db") as mock_db,
        patch("api.auth.webauthn.manager._aaguid_pinning_active", return_value=False),
        patch.object(manager, "_check_rate_limit", AsyncMock(return_value=None)),
        patch.object(manager, "_get_user_credentials", AsyncMock(return_value=[])),
    ):
        mock_db.set = AsyncMock(return_value=True)
        mock_db.get = AsyncMock(return_value=None)
        mock_db.get_user_safe = AsyncMock(return_value=None)
        options = await manager.generate_registration_options(
            _admin_user(), allow_platform=True
        )

    mock_db.set.assert_awaited_once()
    write = mock_db.set.await_args
    assert write.args[0] == f"webauthn_challenge:admin:{options['challenge']}"
    assert write.args[1]["attestation_pref"] == options["attestation"] == "none"
    assert write.kwargs["expire"] * 1000 == options["timeout"]


async def test_gate_still_rejects_none_when_direct_was_requested() -> None:
    manager = WebAuthnManager()
    result = await manager._validate_attestation_object(
        _encode_attestation("none"),
        b"\x00" * 32,
        expected_attestation_pref="direct",
    )
    assert result.is_valid is False
    assert "none" in result.error


async def test_gate_names_only_formats_this_build_accepts() -> None:
    manager = WebAuthnManager()
    result = await manager._validate_attestation_object(
        _encode_attestation("none"),
        b"\x00" * 32,
        expected_attestation_pref="direct",
    )
    from api.core.config import get_config

    accepted = {
        fmt.lower()
        for fmt in get_config().security.WEBAUTHN_ACCEPTED_ATTESTATION_FORMATS
    }
    for advertised in ("apple", "android-key", "android-safetynet"):
        if advertised not in accepted:
            assert advertised not in result.error


async def test_gate_dormant_when_none_was_requested() -> None:
    manager = WebAuthnManager()
    result = await manager._validate_attestation_object(
        _encode_attestation("none"),
        b"\x00" * 32,
        expected_attestation_pref="none",
    )
    assert "not acceptable for first-admin" not in (
        result.error or ""
    ), "AP-P1-006 fired without AAGUID pinning in force"


async def test_anonymous_aaguid_is_not_treated_as_blacklisted() -> None:
    import cbor2

    from api.auth.webauthn import crypto

    auth_data = (
        crypto.hashlib.sha256(b"gadnet.local").digest()
        + bytes([0x40 | 0x01])
        + b"\x00" * 4
        + b"\x00" * 16
        + (0).to_bytes(2, "big")
    )
    attestation = (
        base64.urlsafe_b64encode(
            cbor2.dumps({"fmt": "none", "authData": auth_data, "attStmt": {}})
        )
        .decode()
        .rstrip("=")
    )

    with patch(
        "api.auth.webauthn.crypto.get_config",
        return_value=SimpleNamespace(
            security=SimpleNamespace(
                WEBAUTHN_AAGUID_BLACKLIST_SET={ZERO_AAGUID},
                WEBAUTHN_ENFORCE_AAGUID_VALIDATION=False,
                WEBAUTHN_AAGUID_WHITELIST_SET=set(),
            )
        ),
    ):
        outcome = ""
        try:
            await crypto.extract_public_key_from_attestation(
                attestation, "gadnet.local"
            )
        except Exception as exc:  # noqa: BLE001
            outcome = str(exc)

    assert "known security vulnerabilities" not in outcome


async def test_anonymous_aaguid_still_refused_when_pinning_enforced() -> None:
    import cbor2

    from api.auth.webauthn import crypto

    auth_data = (
        crypto.hashlib.sha256(b"gadnet.local").digest()
        + bytes([0x40 | 0x01])
        + b"\x00" * 4
        + b"\x00" * 16
        + (0).to_bytes(2, "big")
    )
    attestation = (
        base64.urlsafe_b64encode(
            cbor2.dumps({"fmt": "none", "authData": auth_data, "attStmt": {}})
        )
        .decode()
        .rstrip("=")
    )

    with patch(
        "api.auth.webauthn.crypto.get_config",
        return_value=SimpleNamespace(
            security=SimpleNamespace(
                WEBAUTHN_AAGUID_BLACKLIST_SET={ZERO_AAGUID},
                WEBAUTHN_ENFORCE_AAGUID_VALIDATION=True,
                WEBAUTHN_AAGUID_WHITELIST_SET={"1234abcd-0000-0000-0000-000000000000"},
            )
        ),
    ):
        with pytest.raises(Exception) as excinfo:
            await crypto.extract_public_key_from_attestation(
                attestation, "gadnet.local"
            )

    assert "not approved" in str(excinfo.value)
