from __future__ import annotations

import base64
import os
import socket

import pytest
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import ValidationError

from api.infrastructure.notifications import push_worker as pw
from api.routes import webpush as routes

_KEYS = {"p256dh": "x", "auth": "y"}


def _resolve_to(monkeypatch, *addresses: str) -> None:
    def fake_getaddrinfo(host, port, *args, **kwargs):
        out = []
        for addr in addresses:
            family = socket.AF_INET6 if ":" in addr else socket.AF_INET
            sockaddr = (addr, port, 0, 0) if family == socket.AF_INET6 else (addr, port)
            out.append((family, socket.SOCK_STREAM, 6, "", sockaddr))
        return out

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://2130706433/x",
        "https://127.1/x",
        "https://0x7f.1/x",
        "https://8.8.8.8/x",
        "https://[::ffff:127.0.0.1]/x",
        "https://user:pw@fcm.googleapis.com/x",
        "https://router.gadnet.lan/x",
        "https://fcm.googleapis.com.evil.example/x",
        "https://evilfcm.googleapis.com.example/x",
        "https://app.localhost/x",
    ],
)
def test_subscription_refuses_non_push_hosts(endpoint):
    with pytest.raises(ValidationError):
        routes.PushSubscribeRequest(endpoint=endpoint, keys=_KEYS)


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://fcm.googleapis.com/fcm/send/abc",
        "https://updates.push.services.mozilla.com/wpush/v2/abc",
        "https://wns2-par02p.notify.windows.com/w/?token=abc",
        "https://web.push.apple.com/abc",
    ],
)
def test_subscription_accepts_the_browser_push_services(endpoint):
    assert routes.PushSubscribeRequest(endpoint=endpoint, keys=_KEYS).endpoint


def test_operator_list_replaces_the_built_in_one(monkeypatch):
    import api.core.config as cfg

    real = cfg._get_system_value

    def fake(key, default=None, *a, **k):
        if key == "PUSH_ENDPOINT_ALLOWED_HOSTS":
            return "push.example.net"
        return real(key, default, *a, **k)

    monkeypatch.setattr(cfg, "_get_system_value", fake)
    assert pw.push_endpoint_syntax_error("https://a.push.example.net/x") is None
    assert pw.push_endpoint_syntax_error("https://fcm.googleapis.com/x")


@pytest.mark.parametrize(
    "addresses",
    [
        ("10.0.0.5",),
        ("192.168.1.1",),
        ("127.0.0.1",),
        ("100.64.0.1",),
        ("169.254.169.254",),
        ("224.0.0.1",),
        ("::ffff:192.168.1.1",),
        ("fd00::1",),
        ("142.250.0.1", "10.0.0.1"),
    ],
)
def test_resolution_to_a_non_public_address_is_refused(monkeypatch, addresses):
    _resolve_to(monkeypatch, *addresses)
    assert pw.push_endpoint_resolution_error("https://fcm.googleapis.com/x")


def test_resolution_to_public_addresses_passes(monkeypatch):
    _resolve_to(monkeypatch, "142.250.0.1", "2a00:1450:4001::1")
    assert pw.push_endpoint_resolution_error("https://fcm.googleapis.com/x") is None


async def test_route_guard_refuses_a_rebound_name(monkeypatch):
    from api.core.exceptions import HTTPBadRequestError

    _resolve_to(monkeypatch, "192.168.1.1")
    with pytest.raises(HTTPBadRequestError):
        await routes._refuse_unroutable_endpoint("https://fcm.googleapis.com/x")


def test_rekey_still_finds_a_legacy_old_endpoint():
    req = routes.PushRekeyRequest(
        old_endpoint="https://legacy-push.example.org/x",
        old_auth="a",
        endpoint="https://fcm.googleapis.com/x",
        keys=_KEYS,
    )
    assert req.old_endpoint.startswith("https://legacy-push")


def _subscription(endpoint: str) -> dict:
    key = ec.generate_private_key(ec.SECP256R1())
    point = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )

    def b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).decode().rstrip("=")

    return {
        "endpoint": endpoint,
        "keys": {"p256dh": b64(point), "auth": b64(os.urandom(16))},
    }


def test_send_time_guard_refuses_through_real_pywebpush(monkeypatch):
    from pywebpush import webpush

    _resolve_to(monkeypatch, "192.168.1.1")
    session = pw._guarded_push_session()
    with pytest.raises(pw.PushEndpointRefusedError):
        webpush(
            subscription_info=_subscription("https://fcm.googleapis.com/fcm/send/a"),
            data="x",
            requests_session=session,
            timeout=1,
        )


class _RedirectingAdapter(requests.adapters.BaseAdapter):
    def __init__(self):
        super().__init__()
        self.calls: list[str] = []

    def send(self, request, **kwargs):
        self.calls.append(request.url)
        resp = requests.Response()
        resp.status_code = 307
        resp.headers["Location"] = "https://10.0.0.1/internal"
        resp.url = request.url
        resp.request = request
        resp._content = b""
        return resp

    def close(self):
        pass


def test_send_time_session_never_follows_a_redirect(monkeypatch):
    _resolve_to(monkeypatch, "142.250.0.1")
    session = pw._guarded_push_session()
    adapter = _RedirectingAdapter()
    session.mount("https://", adapter)
    resp = session.post("https://fcm.googleapis.com/fcm/send/a", data=b"x")
    assert resp.status_code == 307
    assert adapter.calls == ["https://fcm.googleapis.com/fcm/send/a"]
