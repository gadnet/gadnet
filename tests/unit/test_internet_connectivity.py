import asyncio
import socket
from ipaddress import IPv4Address, IPv6Address
from unittest.mock import AsyncMock, MagicMock

import aiohttp
import pytest

from api.monitoring import internet_connectivity as internet


@pytest.mark.parametrize(
    ("version", "status", "content_type", "body", "expected"),
    [
        (4, 200, "text/plain", b"8.8.8.8\n", IPv4Address("8.8.8.8")),
        (4, 200, "text/plain", b"192.168.1.1", None),
        (4, 200, "text/plain", b"224.0.0.1", None),
        (4, 200, "text/plain", b"240.0.0.1", None),
        (4, 200, "text/plain", b"2001:4860:4860::8888", None),
        (4, 200, "text/plain", b"<html>login required</html>", None),
        (4, 200, "text/plain", b"8.8.8.8" + b" " * 25, None),
        (4, 200, "text/html", b"8.8.8.8", None),
        (4, 302, "text/plain", b"8.8.8.8", None),
        (
            6,
            200,
            "text/plain",
            b"2606:4700:4700:0000:0000:0000:0000:1111\n",
            IPv6Address("2606:4700:4700::1111"),
        ),
        (6, 200, "text/plain", b"8.8.8.8", None),
        (6, 200, "text/plain", b"::ffff:8.8.8.8", None),
        (6, 200, "text/plain", b"2606:4700:4700::1111%eth0", None),
        (6, 200, "text/plain", b"fd00::1", None),
        (6, 200, "text/plain", b"fec0::1", None),
        (6, 200, "text/plain", b"ff02::1", None),
        (6, 200, "text/plain", b"2606:4700:4700::1111" + b" " * 50, None),
        (6, 302, "text/plain", b"2606:4700:4700::1111", None),
    ],
)
async def test_external_ip_accepts_only_a_small_public_response_in_requested_family(
    monkeypatch, version, status, content_type, body, expected
):
    probe, host, family, limit = (
        (internet.observe_external_ipv4, "api.ipify.org", socket.AF_INET, 32)
        if version == 4
        else (internet.observe_external_ipv6, "api6.ipify.org", socket.AF_INET6, 64)
    )
    response = MagicMock(status=status, content_type=content_type)
    response.content.readexactly = (
        AsyncMock(side_effect=asyncio.IncompleteReadError(body, limit))
        if len(body) < limit
        else AsyncMock(return_value=body[:limit])
    )
    session = MagicMock()
    session.get.return_value.__aenter__.return_value = response
    open_session = MagicMock()
    open_session.return_value.__aenter__.return_value = session
    connector = MagicMock()
    monkeypatch.setattr(internet.aiohttp, "TCPConnector", connector)
    monkeypatch.setattr(internet.aiohttp, "ClientSession", open_session)

    assert await probe() == expected
    session.get.assert_called_once_with(f"https://{host}/", allow_redirects=False)
    connector.assert_called_once_with(family=family)
    assert open_session.call_args.kwargs["trust_env"] is False
    assert open_session.call_args.kwargs["timeout"].total == 1.5


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("dns", "https", "expected"),
    [
        ([True, True], [True, True], "online"),
        ([True, True], [False, True], "online"),
        ([True, True], [False, False], "degraded"),
        ([False, False], [True, True], "degraded"),
        ([False, False], [False, False], "offline"),
    ],
)
async def test_connectivity_uses_dns_and_https_with_provider_redundancy(
    monkeypatch, dns, https, expected
):
    monkeypatch.setattr(
        internet, "_get_system_value", lambda key, default, typ: default
    )
    monkeypatch.setattr(internet, "_resolve", AsyncMock(side_effect=dns))
    monkeypatch.setattr(internet, "_https", AsyncMock(side_effect=https))
    result = await internet.check_internet_connectivity()
    assert result["status"] == expected
    assert result["https_targets_ok"] == sum(https)
    assert result["targets_checked"] == 2
    assert result["checked_at"] > 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "status,expected", [(204, True), (200, False), (302, False), (503, False)]
)
async def test_https_does_not_accept_captive_portals_or_error_pages(status, expected):
    session = MagicMock()
    session.get.return_value.__aenter__ = AsyncMock(
        return_value=MagicMock(status=status)
    )
    assert (
        await internet._https(session, "https://example.com/generate_204") is expected
    )
    session.get.assert_called_once_with(
        "https://example.com/generate_204", allow_redirects=False
    )


@pytest.mark.asyncio
async def test_tls_failure_is_not_a_success():
    session = MagicMock()
    session.get.return_value.__aenter__ = AsyncMock(
        side_effect=aiohttp.ClientSSLError(
            MagicMock(), OSError("untrusted certificate")
        )
    )
    assert await internet._https(session, "https://example.com/generate_204") is False


@pytest.mark.asyncio
async def test_insecure_probe_configuration_is_rejected(monkeypatch):
    monkeypatch.setattr(
        internet, "_get_system_value", lambda key, default, typ: "http://example.com"
    )
    result = await internet.check_internet_connectivity()
    assert result["status"] == "unknown"
    assert result["unavailable"] is True


@pytest.mark.asyncio
async def test_dns_resolution_failure_is_reported(monkeypatch):
    import asyncio

    loop = asyncio.get_running_loop()
    monkeypatch.setattr(
        loop, "getaddrinfo", AsyncMock(side_effect=OSError("DNS unavailable"))
    )
    assert await internet._resolve("example.com", 1) is False


@pytest.mark.asyncio
async def test_dns_evidence_retains_addresses(monkeypatch):
    import asyncio
    import socket

    monkeypatch.setattr(
        asyncio.get_running_loop(),
        "getaddrinfo",
        AsyncMock(
            return_value=[
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 443)),
            ]
        ),
    )
    detail = {}
    assert await internet._resolve("example.com", 1, detail)
    assert detail == {"addresses": ["192.0.2.10"], "dns_reason": "ok"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error,reason",
    [
        (TimeoutError(), "timeout"),
        (aiohttp.ClientSSLError(MagicMock(), OSError("tls")), "tls_error"),
        (aiohttp.ClientConnectionError("connect"), "connection_error"),
    ],
)
async def test_https_failure_records_actionable_reason(error, reason):
    session = MagicMock()
    session.get.return_value.__aenter__ = AsyncMock(side_effect=error)
    detail = {}
    assert await internet._https(session, "https://example.com", detail) is False
    assert detail["https_reason"] == reason


@pytest.mark.asyncio
async def test_redirect_keeps_http_evidence():
    session = MagicMock()
    session.get.return_value.__aenter__ = AsyncMock(return_value=MagicMock(status=302))
    detail = {}
    assert await internet._https(session, "https://example.com", detail) is False
    assert detail == {"http_status": 302, "https_reason": "unexpected_status"}
