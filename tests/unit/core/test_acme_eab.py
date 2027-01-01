from __future__ import annotations

import base64
import hashlib
import hmac
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from api.certificates.acme_client import ACMEClient


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


@pytest.fixture
def acme_client(tmp_path: Path) -> ACMEClient:
    client = ACMEClient.__new__(ACMEClient)
    return client


@pytest.mark.asyncio
async def test_eab_returns_none_when_disabled(acme_client: ACMEClient) -> None:
    with patch(
        "api.certificates.acme_client._get_system_value",
        side_effect=lambda key, default="": "",
    ):
        result = await acme_client._build_external_account_binding(
            account_jwk={"kty": "EC", "crv": "P-256", "x": "AA", "y": "BB"},
            new_account_url="https://ca.example/acme/new-account",
        )
    assert result is None


@pytest.mark.asyncio
async def test_eab_builds_valid_hs256_jws(
    acme_client: ACMEClient, tmp_path: Path
) -> None:
    key_bytes = b"\x01" * 32
    key_file = tmp_path / "eab.hmac"
    key_file.write_bytes(_b64url(key_bytes).encode())

    def fake_get(key: str, default: str = "") -> str:
        return {
            "ACME_EAB_KID": "kid-alpha-001",
            "ACME_EAB_HMAC_KEY_PATH": str(key_file),
        }.get(key, default)

    account_jwk = {"kty": "EC", "crv": "P-256", "x": "AA", "y": "BB"}
    new_account_url = "https://ca.example/acme/new-account"

    with patch(
        "api.certificates.acme_client._get_system_value",
        side_effect=fake_get,
    ):
        result = await acme_client._build_external_account_binding(
            account_jwk=account_jwk,
            new_account_url=new_account_url,
        )

    assert result is not None
    assert set(result.keys()) == {"protected", "payload", "signature"}

    protected = json.loads(
        base64.urlsafe_b64decode(result["protected"] + "==").decode()
    )
    assert protected == {
        "alg": "HS256",
        "kid": "kid-alpha-001",
        "url": new_account_url,
    }
    payload = json.loads(base64.urlsafe_b64decode(result["payload"] + "==").decode())
    assert payload == account_jwk

    signing_input = f"{result['protected']}.{result['payload']}".encode()
    expected_sig = hmac.new(key_bytes, signing_input, hashlib.sha256).digest()
    assert base64.urlsafe_b64decode(result["signature"] + "==") == expected_sig


@pytest.mark.asyncio
async def test_eab_raises_when_key_file_missing(acme_client: ACMEClient) -> None:
    with patch(
        "api.certificates.acme_client._get_system_value",
        side_effect=lambda key, default="": {
            "ACME_EAB_KID": "kid",
            "ACME_EAB_HMAC_KEY_PATH": "/nonexistent/path",
        }.get(key, default),
    ):
        from api.core.exceptions import SecurityError

        with pytest.raises(SecurityError, match="does not exist"):
            await acme_client._build_external_account_binding(
                account_jwk={},
                new_account_url="https://ca.example/acme/new-account",
            )


@pytest.mark.asyncio
async def test_eab_raises_when_key_not_base64url(
    acme_client: ACMEClient, tmp_path: Path
) -> None:
    key_file = tmp_path / "eab.hmac"
    key_file.write_bytes(b"!!!not!base64!!!")

    with patch(
        "api.certificates.acme_client._get_system_value",
        side_effect=lambda key, default="": {
            "ACME_EAB_KID": "kid",
            "ACME_EAB_HMAC_KEY_PATH": str(key_file),
        }.get(key, default),
    ):
        from api.core.exceptions import SecurityError

        with pytest.raises(SecurityError, match="not valid base64url"):
            await acme_client._build_external_account_binding(
                account_jwk={},
                new_account_url="https://ca.example/acme/new-account",
            )
