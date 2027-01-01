import logging
import re
from unittest.mock import AsyncMock

import pytest
from starlette.requests import Request

from api.infrastructure.validation.validators.request_validator import (
    SecurityRequestValidator,
)


def request(content_type: str | None, csrf: bool = True) -> Request:
    headers = []
    if content_type is not None:
        headers.append((b"content-type", content_type.encode()))
    if csrf:
        headers.append((b"x-csrf-token", b"test-token"))
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/admin/api/geoblock/database/upload",
            "headers": headers,
        }
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "content_type",
    [
        "multipart/form-data; boundary=----GeoLite2",
        "application/ocsp-request",
        "application/x-pki-message",
        "application/x-www-form-urlencoded",
    ],
)
async def test_non_json_body_is_left_for_its_route_parser(content_type):
    validator = SecurityRequestValidator()
    upload = request(content_type)
    upload.body = AsyncMock(side_effect=AssertionError("body belongs to the handler"))
    result = await validator.validate_api_request(upload)
    assert result["valid"] is True, result
    upload.body.assert_not_awaited()


@pytest.mark.asyncio
async def test_multipart_still_requires_csrf():
    result = await SecurityRequestValidator().validate_api_request(
        request("multipart/form-data; boundary=GeoLite2", csrf=False)
    )
    assert result["valid"] is False
    assert "Missing CSRF token" in result["errors"]


@pytest.mark.asyncio
async def test_malformed_json_is_still_rejected():
    upload = request("application/json")
    upload.body = AsyncMock(return_value=b"PK\x03\x04\x80")
    result = await SecurityRequestValidator().validate_api_request(upload)
    assert result["valid"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("content_type", ["application/problem+json", None])
async def test_structured_and_unlabelled_json_use_the_strict_decoder(content_type):
    incoming = request(content_type)
    incoming.body = AsyncMock(return_value=b'{"status":1,"status":2}')
    result = await SecurityRequestValidator().validate_api_request(incoming)
    assert result["valid"] is False
    assert result["errors"] == ["Invalid JSON in request body"]


@pytest.mark.asyncio
async def test_high_risk_input_log_excludes_submitted_value(caplog):
    validator = SecurityRequestValidator()
    validator.compiled_patterns = [("fixture", re.compile("test input"))] * 4
    with caplog.at_level(logging.WARNING):
        result = await validator.validate_user_input_sanitization(
            "test input contains a private fixture value"
        )
    assert result["valid"] is False
    assert "High risk input detected" in caplog.text
    assert "private fixture value" not in caplog.text
