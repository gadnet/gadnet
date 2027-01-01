from __future__ import annotations

import ssl

import pytest

from api.certificates.ssl_manager import STRICT_TLS13_CIPHERSUITES
from api.infrastructure.security.url_validator import (
    make_hardened_aiohttp_connector,
)


@pytest.mark.asyncio
async def test_hardened_connector_has_explicit_ssl_context():
    conn = make_hardened_aiohttp_connector()
    try:
        assert conn._ssl is not None, (
            "PQC-A-ext T0-1 follow-up: hardened aiohttp connector must ship "
            "an explicit SSLContext."
        )
        assert isinstance(conn._ssl, ssl.SSLContext)
    finally:
        await conn.close()


@pytest.mark.asyncio
async def test_hardened_connector_op_no_ticket():
    conn = make_hardened_aiohttp_connector()
    try:
        assert conn._ssl.options & ssl.OP_NO_TICKET
    finally:
        await conn.close()


@pytest.mark.asyncio
async def test_hardened_connector_op_no_compression():
    conn = make_hardened_aiohttp_connector()
    try:
        assert conn._ssl.options & ssl.OP_NO_COMPRESSION
    finally:
        await conn.close()


@pytest.mark.asyncio
async def test_hardened_connector_pins_tls13_ciphersuites():
    conn = make_hardened_aiohttp_connector()
    try:
        ciphers = {c["name"] for c in conn._ssl.get_ciphers()}
        for declared in STRICT_TLS13_CIPHERSUITES.split(":"):
            assert declared in ciphers, (
                f"Expected TLS 1.3 cipher {declared} on hardened outbound "
                "connector, missing"
            )
    finally:
        await conn.close()


@pytest.mark.asyncio
async def test_hardened_connector_no_dns_pinning():
    conn = make_hardened_aiohttp_connector()
    try:
        resolver_cls_name = type(conn._resolver).__name__
        assert "Pinned" not in resolver_cls_name, (
            f"Hardened connector must not use a pinned resolver; got "
            f"{resolver_cls_name}. Use make_pinned_aiohttp_connector for "
            "pre-validated targets instead."
        )
    finally:
        await conn.close()


@pytest.mark.asyncio
async def test_hardened_connector_respects_limit_per_host_kwarg():
    conn = make_hardened_aiohttp_connector(limit_per_host=8)
    try:
        assert conn.limit_per_host == 8
    finally:
        await conn.close()
