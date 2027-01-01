from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest

from api.network.captive_portal import setup_https_grant
from api.network.netfilter import nft

pytestmark = pytest.mark.asyncio

PHONE_IP = "192.168.1.195"


@pytest.fixture
def linux(tmp_path):
    import api.core.config as config_module

    real = config_module._get_system_value
    marker = tmp_path / ".setup-complete"

    def fake(key, default=None, *args, **kwargs):
        if key == "SETUP_COMPLETE_MARKER":
            return str(marker)
        return real(key, default, *args, **kwargs)

    with (
        patch.object(setup_https_grant, "IS_WINDOWS", False),
        patch.object(setup_https_grant, "_get_system_value", side_effect=fake),
    ):
        yield marker


async def _granted(client_ip: str) -> tuple[bool, str]:
    with nft.capture() as rec:
        ok = await setup_https_grant.grant_setup_https(client_ip)
    return ok, rec.text


async def test_grant_restarts_the_window_for_the_address(linux):
    ok, text = await _granted(PHONE_IP)
    assert ok is True
    gone = text.index(f"destroy element inet gadnet G_SETUP_PIN {{ {PHONE_IP} }}")
    assert gone < text.index(
        f"add element inet gadnet G_SETUP_PIN {{ {PHONE_IP} timeout "
    )


async def test_ipv4_mapped_address_is_unwrapped(linux):
    ok, text = await _granted(f"::ffff:{PHONE_IP}")
    assert ok is True
    assert f"G_SETUP_PIN {{ {PHONE_IP} timeout " in text


async def test_no_grant_once_setup_is_complete(linux):
    linux.touch()
    assert await _granted(PHONE_IP) == (False, "")


@pytest.mark.parametrize("client_ip", ["fe80::1", "not-an-ip", ""])
async def test_no_ipv4_no_grant(linux, client_ip):
    assert await _granted(client_ip) == (False, "")


@pytest.mark.parametrize("error", [nft.NftError("refused"), RuntimeError("doas")])
async def test_failures_never_raise(linux, error):
    async def refuse(op, args, stdin):
        raise error

    nft.set_runner(refuse)
    try:
        assert await setup_https_grant.grant_setup_https(PHONE_IP) is False
    finally:
        nft.set_runner(None)


async def test_an_accepted_pin_grants_the_device(tmp_path, monkeypatch):
    from api.network.captive_portal import pin_storage

    secret = "unit-test-secret"
    monkeypatch.setenv("ZT_PIN_HMAC_SECRET", secret)
    pin = "123456"
    pin_hash = hmac.new(secret.encode(), pin.encode(), hashlib.sha256).hexdigest()
    expires = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
    pin_file = tmp_path / "setup-pin.txt"
    pin_file.write_text(f"123 456\n{pin_hash}\n90\n{expires}\n")

    grant = AsyncMock(return_value=True)
    with (
        patch.object(pin_storage, "PIN_FILE_PATH", pin_file),
        patch.object(pin_storage, "PIN_ATTEMPTS_DIR", tmp_path / "attempts"),
        patch.object(pin_storage, "PIN_VALIDATION_SESSION_DIR", tmp_path / "sess"),
        patch.object(pin_storage, "VALIDATED_IPS_DIR", tmp_path / "ips"),
        patch.object(setup_https_grant, "grant_setup_https", grant),
    ):
        ok, _msg, _retry, _token = await pin_storage._validate_pin_from_file(
            pin, "setupId_0123456789abcd", PHONE_IP
        )
        bad, *_ = await pin_storage._validate_pin_from_file(
            "654321", "setupId_0123456789abcd", "192.168.1.196"
        )

    assert ok is True
    assert bad is False
    grant.assert_awaited_once_with(PHONE_IP)
