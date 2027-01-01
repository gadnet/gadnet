from unittest.mock import AsyncMock, patch

import pytest
from starlette.requests import Request

from api.auth.models import User
from api.core.exceptions import HTTPAuthorizationError
from api.routes import provisioning as routes


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "ownership,allowed",
    [
        (None, False),
        ({}, False),
        ({"owner": "parent", "owner_uuid": "parent-id"}, False),
        ({"owner": "kid", "owner_uuid": "old-account"}, False),
        ({"owner": "kid", "owner_uuid": "kid-id"}, True),
        ({"owner": "old-name", "owner_uuid": "kid-id"}, True),
        ({"owner": "kid"}, True),
    ],
)
async def test_certificate_uses_authoritative_ownership(ownership, allowed):
    user = User(
        username="kid",
        full_name="Kid",
        uuid="kid-id",
        email="kid@gadnet.local",
        hashed_password="",
        roles=["user"],
    )
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/",
            "headers": [],
            "client": ("10.0.0.31", 1234),
        }
    )
    body = routes.CertificateRequest(device_mac="AA-BB-CC-DD-EE-FF", csr_pem="csr")
    issue = AsyncMock(
        return_value={
            "success": True,
            "token": "t",
            "common_name": "kid@aabbccddeeff",
            "certificate": "pem",
        }
    )
    with (
        patch.object(routes.db, "get", AsyncMock(return_value=ownership)) as get,
        patch.object(routes.provisioning_manager, "issue_device_certificate", issue),
        patch.object(routes, "_audit", AsyncMock()),
    ):
        if allowed:
            assert (await routes.request_certificate(request, body, user)).success
            issue.assert_awaited_once()
        else:
            with pytest.raises(HTTPAuthorizationError):
                await routes.request_certificate(request, body, user)
            issue.assert_not_awaited()
        get.assert_awaited_once_with("device_ownership:aa:bb:cc:dd:ee:ff")
