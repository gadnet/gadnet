from __future__ import annotations

import pytest

from api.infrastructure.validation.validators.request_validator import (
    RequestValidator,
    _flatten_for_scanning,
)

PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBkTCB+wIJAKZ0J3mF0vJ2MA0GCSqGSIb3DQEBCwUAMBQxEjAQBgNVBAMMCWxv\n"
    "Y2FsaG9zdDAeFw0yNjA5MjIwMDAwMDBaFw0yNzA5MjIwMDAwMDBaMBQxEjAQBgNV\n"
    "-----END CERTIFICATE-----\n"
)


def test_flatten_keeps_real_newlines_as_newlines():
    out = _flatten_for_scanning({"certificate": PEM})
    assert "\n" in out
    assert "\\n" not in out, "a real newline must not become a literal backslash-n"
    assert "certificate" in out


def test_flatten_walks_nested_structures():
    out = _flatten_for_scanning({"a": {"b": ["x", {"c": "y"}]}, "n": 7, "t": True})
    for token in ("a", "b", "x", "c", "y", "7", "True"):
        assert token in out


def test_flatten_survives_deep_nesting():
    data: object = "leaf"
    for _ in range(50):
        data = {"k": data}
    assert "leaf" in _flatten_for_scanning(data)


@pytest.mark.asyncio
async def test_a_pem_body_raises_no_threat():
    result = await RequestValidator().validate_user_input_sanitization(
        {"certificate": PEM, "device_name": "Mi-10T"}
    )
    header_injection = [t for t in result["threats"] if "\\n" in t or "\\r\\n" in t]
    assert header_injection == [], result["threats"]
    assert result["risk_score"] == 0, result["threats"]


@pytest.mark.asyncio
async def test_a_literal_backslash_n_is_still_a_threat():
    result = await RequestValidator().validate_user_input_sanitization(
        {"redirect": "http://x/\\r\\nSet-Cookie: admin=1"}
    )
    assert any("\\n" in t for t in result["threats"]), result["threats"]


@pytest.mark.asyncio
async def test_percent_encoded_crlf_is_still_a_threat():
    result = await RequestValidator().validate_user_input_sanitization(
        {"next": "/admin%0d%0aSet-Cookie:+admin=1"}
    )
    assert result["threats"], "percent-encoded CRLF must still be caught"


@pytest.mark.asyncio
async def test_classic_payloads_are_unaffected_by_the_change():
    for payload in (
        "<script>alert(1)</script>",
        "javascript:alert(1)",
        "../../etc/passwd",
        "file:///etc/shadow",
    ):
        result = await RequestValidator().validate_user_input_sanitization(
            {"field": payload}
        )
        assert result["threats"], payload
