from __future__ import annotations

import ssl

import pytest

from api.certificates.ssl_manager import STRICT_TLS13_CIPHERSUITES
from api.infrastructure.security.url_validator import (
    PinnedURL,
    make_pinned_aiohttp_connector,
)


@pytest.fixture
def pinned() -> PinnedURL:
    return PinnedURL(
        url="https://example.invalid:443/",
        hostname="example.invalid",
        port=443,
        resolved_ips=("203.0.113.10",),
    )


@pytest.mark.asyncio
async def test_connector_has_explicit_ssl_context(pinned: PinnedURL):
    conn = make_pinned_aiohttp_connector(pinned)
    try:
        assert conn._ssl is not None, (
            "PQC-A-ext T0-1: pinned aiohttp connector must ship an explicit "
            "SSLContext so the Phase A hybrid-KEM allowlist is enforced."
        )
        assert isinstance(conn._ssl, ssl.SSLContext)
    finally:
        await conn.close()


@pytest.mark.asyncio
async def test_connector_ssl_context_has_op_no_ticket(pinned: PinnedURL):
    conn = make_pinned_aiohttp_connector(pinned)
    try:
        assert conn._ssl.options & ssl.OP_NO_TICKET
    finally:
        await conn.close()


@pytest.mark.asyncio
async def test_connector_ssl_context_has_op_no_compression(pinned: PinnedURL):
    conn = make_pinned_aiohttp_connector(pinned)
    try:
        assert conn._ssl.options & ssl.OP_NO_COMPRESSION
    finally:
        await conn.close()


@pytest.mark.asyncio
async def test_connector_ssl_context_pins_tls13_ciphersuites(pinned: PinnedURL):
    conn = make_pinned_aiohttp_connector(pinned)
    try:
        ciphers = {c["name"] for c in conn._ssl.get_ciphers()}
        for declared in STRICT_TLS13_CIPHERSUITES.split(":"):
            assert (
                declared in ciphers
            ), f"Expected TLS 1.3 cipher {declared} on outbound connector, missing"
    finally:
        await conn.close()
