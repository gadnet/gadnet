import hashlib
import hmac
import json
import socket
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from api.infrastructure.notifications import notification_system as ns
from api.infrastructure.security import url_validator as uv

URL = "https://hooks.example.test/private-token"


@pytest.fixture
def transport(monkeypatch):
    state = SimpleNamespace(status=204, requests=[], sessions=[], pinned=[])

    class Response:
        async def __aenter__(self):
            return SimpleNamespace(status=state.status)

        async def __aexit__(self, *args):
            return False

    class Session:
        def __init__(self, **kwargs):
            state.sessions.append(kwargs)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        def post(self, url, **kwargs):
            state.requests.append((url, kwargs))
            return Response()

    pinned = uv.PinnedURL(URL, "hooks.example.test", 443, ("8.8.8.8",))
    state.validator = Mock(return_value=pinned)
    monkeypatch.setattr(uv, "validate_and_pin", state.validator)
    monkeypatch.setattr(ns.aiohttp, "ClientSession", Session)
    monkeypatch.setattr(
        ns, "make_pinned_aiohttp_connector", lambda p: state.pinned.append(p) or p
    )
    monkeypatch.setattr(
        ns, "get_config", lambda: SimpleNamespace(notifications=SimpleNamespace())
    )
    state.url = pinned
    return state


def webhook():
    channel = ns.WebhookNotificationChannel.__new__(ns.WebhookNotificationChannel)
    channel.webhook_secret = "test-key"
    channel.timeout = 4
    return channel


@pytest.mark.parametrize(
    "status,expected",
    [
        (200, True),
        (204, True),
        (302, False),
        (307, False),
        (308, False),
        (400, False),
        (500, False),
    ],
)
async def test_webhook_pins_ip_rejects_redirects_and_signs_sent_bytes(
    transport, status, expected
):
    transport.status = status
    assert await webhook()._send_webhook(URL, {"z": 2, "a": "value"}) is expected
    assert transport.pinned == [transport.url]
    url, kwargs = transport.requests[0]
    assert url == URL
    assert kwargs["allow_redirects"] is False
    assert json.loads(kwargs["data"]) == {"a": "value", "z": 2}
    signature = hmac.new(b"test-key", kwargs["data"], hashlib.sha256).hexdigest()
    assert kwargs["headers"]["X-Signature"] == "sha256=" + signature
    assert transport.sessions[0]["timeout"].total == 4


@pytest.mark.parametrize(
    "url", ["http://hooks.example.test/x", "https://other.example.test/x"]
)
async def test_webhook_enforces_https_and_allowlist(transport, monkeypatch, url):
    monkeypatch.setattr(
        ns,
        "get_config",
        lambda: SimpleNamespace(
            notifications=SimpleNamespace(
                WEBHOOK_ALLOWED_DOMAINS=["hooks.example.test"]
            )
        ),
    )
    assert await webhook()._send_webhook(url, {}) is False
    transport.validator.assert_not_called()
    assert transport.requests == []


async def test_rejected_ip_is_never_sent(transport):
    transport.validator.return_value = None
    assert await webhook()._send_webhook(URL, {}) is False
    assert transport.requests == []


@pytest.mark.parametrize("status,expected", [(204, True), (307, False)])
async def test_slack_uses_same_pinned_transport(
    transport, monkeypatch, status, expected
):
    monkeypatch.setenv("ZT_EXTERNAL_INTEGRATIONS_CONSENTED", "true")
    transport.status = status
    channel = ns.SlackNotificationChannel()
    channel.webhook_url = URL
    monkeypatch.setattr(channel, "supports_severity", lambda severity: True)
    monkeypatch.setattr(
        channel, "_create_slack_payload", lambda event: {"text": "alert"}
    )
    event = SimpleNamespace(severity="critical", event_id="event")
    assert await channel.send_notification(event) is expected
    assert transport.pinned == [transport.url]
    assert transport.requests[0][1]["allow_redirects"] is False


async def test_slack_refused_without_external_consent(transport, monkeypatch):
    monkeypatch.delenv("ZT_EXTERNAL_INTEGRATIONS_CONSENTED", raising=False)
    channel = ns.SlackNotificationChannel()
    channel.webhook_url = URL
    monkeypatch.setattr(channel, "supports_severity", lambda severity: True)
    assert channel.is_enabled() is False
    event = SimpleNamespace(severity="critical", event_id="event")
    assert await channel.send_notification(event) is False
    assert transport.requests == []


async def test_transport_exception_does_not_log_secret_url(transport, monkeypatch):
    logger = Mock()
    monkeypatch.setattr(ns, "get_module_logger", lambda name: logger)
    monkeypatch.setattr(
        ns, "_post_pinned_webhook", AsyncMock(side_effect=RuntimeError(URL))
    )
    assert await webhook()._send_webhook(URL, {}) is False
    assert "private-token" not in str(logger.mock_calls)


@pytest.mark.parametrize("address", ["8.8.8.8", "2606:4700:4700::1111"])
async def test_connector_cannot_resolve_again_after_validation(monkeypatch, address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [(family, socket.SOCK_STREAM, 6, "", (address, 443))],
    )
    pinned = uv.validate_and_pin(URL)
    assert pinned is not None

    def rebound(*args, **kwargs):
        raise AssertionError("a second DNS lookup would use the attacker's address")

    monkeypatch.setattr(socket, "getaddrinfo", rebound)
    connector = uv.make_pinned_aiohttp_connector(pinned)
    try:
        resolved = await connector._resolver.resolve(pinned.hostname, 443)
        assert {entry["host"] for entry in resolved} == {address}
        with pytest.raises(OSError):
            await connector._resolver.resolve("unapproved.example.test", 443)
    finally:
        await connector.close()


@pytest.mark.parametrize(
    "url,masked",
    [
        (
            "https://alice:secret@hooks.example.test:9443/token?q=secret",
            "https://hooks.example.test:9443/***",
        ),
        (
            "https://alice:secret@[2606:4700::1111]/token",
            "https://[2606:4700::1111]/***",
        ),
    ],
)
def test_url_mask_excludes_userinfo_and_tokens(url, masked):
    assert ns._mask_webhook_url(url) == masked
