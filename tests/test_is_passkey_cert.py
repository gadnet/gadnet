from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, patch

import pytest


def _run(coro):
    return asyncio.run(coro)


@pytest.fixture
def mock_db():
    fake_db = AsyncMock()
    with patch("api.certificates.network.ip_binding._get_db", return_value=fake_db):
        yield fake_db


def test_webauthn_prefix_short_circuits_without_redis(mock_db):
    from api.certificates.network.ip_binding import is_passkey_cert

    assert _run(is_passkey_cert("webauthn:abc-123")) is True
    mock_db.get.assert_not_called()


def test_x509_with_passkey_cert_pin_returns_true(mock_db):
    from api.certificates.network.ip_binding import is_passkey_cert

    mock_db.get.return_value = {"two_fa_method": "passkey", "pin_hash": None}
    assert _run(is_passkey_cert("q5rn9k0OKSZ-SiNYu9pnuLf9lhncLYGhtbqLmDY3V0o")) is True
    mock_db.get.assert_awaited_once_with(
        "cert_pin:q5rn9k0OKSZ-SiNYu9pnuLf9lhncLYGhtbqLmDY3V0o"
    )


def test_x509_with_pin_cert_pin_returns_false(mock_db):
    from api.certificates.network.ip_binding import is_passkey_cert

    mock_db.get.return_value = {"two_fa_method": "pin", "pin_hash": "argon2id$..."}
    assert _run(is_passkey_cert("realCertSerial")) is False


def test_x509_without_cert_pin_returns_false(mock_db):
    from api.certificates.network.ip_binding import is_passkey_cert

    mock_db.get.return_value = None
    assert _run(is_passkey_cert("orphanCertSerial")) is False


def test_none_input_returns_false(mock_db):
    from api.certificates.network.ip_binding import is_passkey_cert

    assert _run(is_passkey_cert(None)) is False
    assert _run(is_passkey_cert("")) is False
    mock_db.get.assert_not_called()


def test_db_failure_swallowed(mock_db):
    from api.certificates.network.ip_binding import is_passkey_cert

    mock_db.get.side_effect = RuntimeError("redis down")
    assert _run(is_passkey_cert("anyCertSerial")) is False
