from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.auth.webauthn.manager import WebAuthnManager


@pytest.fixture
def manager() -> WebAuthnManager:
    mgr = WebAuthnManager.__new__(WebAuthnManager)
    mgr._logger = MagicMock()
    return mgr


def _mock_config(*, accepted_formats: list[str]) -> SimpleNamespace:
    return SimpleNamespace(
        security=SimpleNamespace(
            WEBAUTHN_ACCEPTED_ATTESTATION_FORMATS=accepted_formats,
            WEBAUTHN_REQUIRE_USER_VERIFICATION=True,
        )
    )


@pytest.mark.asyncio
async def test_rejects_tpm_by_default(manager) -> None:
    att = {
        "fmt": "tpm",
        "attStmt": {"sig": b"x" * 64},
        "authData": b"\x00" * 32,
    }
    with patch(
        "api.auth.webauthn.manager.get_config",
        return_value=_mock_config(accepted_formats=["packed", "fido-u2f", "none"]),
    ):
        result = await manager._validate_attestation_signature(att, b"\x00" * 32)
    assert result.is_valid is False
    assert "tpm" in result.error.lower() or "unsupported" in result.error.lower()


@pytest.mark.asyncio
async def test_rejects_android_key_by_default(manager) -> None:
    att = {
        "fmt": "android-key",
        "attStmt": {"sig": b"x" * 64},
        "authData": b"\x00" * 32,
    }
    with patch(
        "api.auth.webauthn.manager.get_config",
        return_value=_mock_config(accepted_formats=["packed", "fido-u2f", "none"]),
    ):
        result = await manager._validate_attestation_signature(att, b"\x00" * 32)
    assert result.is_valid is False


@pytest.mark.asyncio
async def test_rejects_apple_by_default(manager) -> None:
    att = {
        "fmt": "apple",
        "attStmt": {"sig": b"x" * 64},
        "authData": b"\x00" * 32,
    }
    with patch(
        "api.auth.webauthn.manager.get_config",
        return_value=_mock_config(accepted_formats=["packed", "fido-u2f", "none"]),
    ):
        result = await manager._validate_attestation_signature(att, b"\x00" * 32)
    assert result.is_valid is False


@pytest.mark.asyncio
async def test_none_format_accepted(manager) -> None:
    att = {
        "fmt": "none",
        "attStmt": {},
        "authData": b"\x00" * 32,
    }
    with patch(
        "api.auth.webauthn.manager.get_config",
        return_value=_mock_config(accepted_formats=["packed", "fido-u2f", "none"]),
    ):
        result = await manager._validate_attestation_signature(att, b"\x00" * 32)
    assert result.is_valid is True


@pytest.mark.asyncio
async def test_allow_list_extension_runs_tpm_verifier(manager) -> None:
    att = {
        "fmt": "tpm",
        "attStmt": {"sig": b"x" * 64},
        "authData": b"\x00" * 32,
    }
    with patch(
        "api.auth.webauthn.manager.get_config",
        return_value=_mock_config(
            accepted_formats=["packed", "fido-u2f", "none", "tpm"]
        ),
    ):
        result = await manager._validate_attestation_signature(att, b"\x00" * 32)
    assert result.is_valid is False
    assert "tpm" in result.error.lower() or "ver" in result.error.lower()


@pytest.mark.asyncio
async def test_allow_listed_unimplemented_format_is_rejected(manager) -> None:
    att = {
        "fmt": "apple",
        "attStmt": {"sig": b"x" * 64},
        "authData": b"\x00" * 32,
    }
    with patch(
        "api.auth.webauthn.manager.get_config",
        return_value=_mock_config(
            accepted_formats=["packed", "fido-u2f", "none", "apple"]
        ),
    ):
        result = await manager._validate_attestation_signature(att, b"\x00" * 32)
    assert result.is_valid is False
    assert "verifier" in result.error.lower() or "apple" in result.error.lower()
