import importlib
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.infrastructure.security import crypto_utils

module = importlib.import_module("api.auth.services.pin_validator")


@pytest.mark.parametrize("member", [False, True])
@pytest.mark.parametrize("entered_pin", ["1234", "9999"])
@pytest.mark.parametrize(
    "metadata",
    [
        {"locked_until": "invalid"},
        {"locked_until": "2030-01-01T00:00:00"},
        {"locked_until": ""},
        {"locked_until": False},
        {"locked_until": 0},
        {"locked_until": []},
        {"attempts": -1},
        {"attempts": True},
        {"attempts": "2"},
        {"attempts": None},
        {"attempts": 1.5},
    ],
)
async def test_malformed_lockout_denied_before_crypto(
    monkeypatch, member, entered_pin, metadata
):
    row = {
        "username": "boss",
        "pin_hash": "$argon2id$test-record",
        "attempts": 2,
        **metadata,
    }
    before = deepcopy(row)
    provider = SimpleNamespace(
        get=AsyncMock(return_value=row),
        read_durable_records=AsyncMock(
            side_effect=lambda key: (deepcopy(row), deepcopy(row))
        ),
        set=AsyncMock(),
    )
    monkeypatch.setattr(module, "db", provider)
    verify = AsyncMock(return_value=True)
    upgrade = AsyncMock()
    compare = MagicMock(return_value=True)
    monkeypatch.setattr(crypto_utils, "verify_password_async", verify)
    monkeypatch.setattr(crypto_utils, "hash_password_async", upgrade)
    monkeypatch.setattr(module.secrets, "compare_digest", compare)
    validator = module.PINValidator()
    if member:
        result = await validator.validate_member_certificate_pin(
            "S1", entered_pin, "ip"
        )
    else:
        result = await validator.validate_certificate_pin(
            "S1", entered_pin, "ip", "cert"
        )
    assert result.is_valid is False
    assert result.error_message == "PIN configuration error"
    verify.assert_not_awaited()
    upgrade.assert_not_awaited()
    compare.assert_not_called()
    provider.set.assert_not_awaited()
    assert row == before
