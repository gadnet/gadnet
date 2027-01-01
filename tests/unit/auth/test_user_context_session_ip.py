from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.auth.user_context import endpoints


def _request(ip: str):
    return SimpleNamespace(
        client=SimpleNamespace(host=ip), headers={}, cookies={}, state=SimpleNamespace()
    )


def test_session_ip_ignores_the_body_value():
    with patch.object(endpoints, "get_client_ip", return_value="10.0.0.31"):
        assert endpoints._session_ip(_request("10.0.0.31"), "0.0.0.0/0") == "10.0.0.31"
        assert endpoints._session_ip(_request("10.0.0.31"), "10.0.0.99") == "10.0.0.31"
        assert endpoints._session_ip(_request("10.0.0.31"), None) == "10.0.0.31"


@pytest.mark.asyncio
async def test_passkey_login_refuses_a_mac_pending_on_another_address():
    from api.auth.schemas import PasskeyVerifyRequest
    from api.core.exceptions import HTTPAuthorizationError

    body = PasskeyVerifyRequest(
        device_mac="aa:bb:cc:dd:ee:02", credential={}, ip_address="10.0.0.50"
    )
    verify = AsyncMock()
    with (
        patch.object(endpoints, "get_client_ip", return_value="10.0.0.31"),
        patch.object(
            endpoints.db,
            "get",
            AsyncMock(return_value={"ip_address": "10.0.0.50"}),
        ),
        patch(
            "api.auth.webauthn.manager.webauthn_manager.verify_authentication", verify
        ),
    ):
        with pytest.raises(HTTPAuthorizationError):
            await endpoints.user_context_passkey_verify(_request("10.0.0.31"), body)
    verify.assert_not_called()


@pytest.mark.asyncio
async def test_windows_agent_login_binds_the_callers_address():
    from api.auth.models import UserContextLoginRequest

    seen = {}

    async def _auth(req):
        seen["ip"] = req.ip_address
        return False, "no", None

    body = MagicMock(spec=UserContextLoginRequest)
    body.ip_address = "0.0.0.0/0"
    body.username = "bob"
    body.device_mac = "aa:bb:cc:dd:ee:01"
    with (
        patch.object(endpoints, "get_client_ip", return_value="10.0.0.31"),
        patch.object(
            endpoints.user_context_authenticator,
            "authenticate_user_context",
            side_effect=_auth,
        ),
    ):
        with pytest.raises(Exception):
            await endpoints.user_context_login(_request("10.0.0.31"), body)
    assert seen["ip"] == "10.0.0.31"
