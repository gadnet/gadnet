import logging
from unittest.mock import AsyncMock, patch

import pytest
from starlette.requests import ClientDisconnect, Request

from api.infrastructure.middleware.security import SecurityMiddleware


def _disconnecting_json_request() -> Request:

    async def receive():
        raise ClientDisconnect()

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/admin/api/whatever",
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", b"10"),
        ],
    }
    return Request(scope, receive)


@pytest.mark.asyncio
async def test_client_disconnect_is_not_escalated_to_critical(caplog):
    mw = SecurityMiddleware()
    request = _disconnecting_json_request()

    with (
        patch(
            "api.infrastructure.middleware.body_size.check_body_size",
            AsyncMock(return_value=(True, "")),
        ),
        caplog.at_level(logging.DEBUG),
    ):
        result = await mw._validate_request_body(request, "192.168.1.76")

    assert result is None
    assert "Input validation system failure" not in caplog.text
    assert not any(r.levelno >= logging.ERROR for r in caplog.records)
    assert "disconnected before body could be read" in caplog.text
