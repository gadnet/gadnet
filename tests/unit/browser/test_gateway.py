from __future__ import annotations

import asyncio
import base64
import socket
from unittest.mock import AsyncMock, patch

import pytest

from api.browser import gateway as gw

def test_bearer_and_basic_headers_yield_the_token():
    assert gw._token_from_header("Bearer abc.def") == "abc.def"
    basic = base64.b64encode(b"sess-1:tok-9").decode()
    assert gw._token_from_header(f"Basic {basic}") == "tok-9"
    assert (
        gw._token_from_header("Basic " + base64.b64encode(b"nocolon").decode()) is None
    )
    assert gw._token_from_header("Basic !!!") is None
    assert gw._token_from_header("Digest x") is None
    assert gw._token_from_header("") is None
    assert gw._token_from_header("Bearer " + "x" * 2000) is None


def test_parse_head_connect_and_absolute_form():
    method, target, headers, ordered = gw.parse_head(
        b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n"
        b"Proxy-Authorization: Bearer t\r\n\r\n"
    )
    assert (method, target) == ("CONNECT", "example.org:443")
    assert headers["proxy-authorization"] == "Bearer t"
    assert ordered[0] == ("Host", "example.org:443")
    with pytest.raises(gw.RequestError) as exc:
        gw.parse_head(b"GARBAGE\r\n\r\n")
    assert exc.value.status == 400


def test_resolve_target_connect_checks_the_port():
    allowed = frozenset({80, 443})
    t = gw.resolve_target("CONNECT", "example.org:443", {}, [], allowed)
    assert (t.host, t.port, t.head) == ("example.org", 443, b"")
    t6 = gw.resolve_target("CONNECT", "[2001:db8::1]:443", {}, [], allowed)
    assert t6.host == "2001:db8::1"
    with pytest.raises(gw.RequestError) as exc:
        gw.resolve_target("CONNECT", "example.org:22", {}, [], allowed)
    assert (exc.value.status, exc.value.code) == (403, "port_not_allowed")
    with pytest.raises(gw.RequestError):
        gw.resolve_target("CONNECT", "example.org", {}, [], allowed)


def test_resolve_target_rewrites_plain_http_to_origin_form():
    ordered = [
        ("Host", "plain.example"),
        ("Proxy-Authorization", "Bearer secret"),
        ("Proxy-Connection", "keep-alive"),
        ("Connection", "keep-alive"),
        ("User-Agent", "GADNET"),
        ("Via", "1.0 existing-proxy"),
    ]
    t = gw.resolve_target(
        "GET", "http://plain.example/a?b=1", {}, ordered, frozenset({80, 443})
    )
    assert (t.host, t.port) == ("plain.example", 80)
    head = t.head.decode()
    assert head.startswith("GET /a?b=1 HTTP/1.1\r\n")
    assert "Proxy-Authorization" not in head
    assert "Proxy-Connection" not in head
    assert "keep-alive" not in head
    assert "Connection: close\r\n" in head
    assert "User-Agent: GADNET\r\n" in head
    assert "Via: 1.0 existing-proxy\r\nVia: 1.1 gadnet-gateway\r\n" in head
    assert "Host: plain.example\r\n" in head
    with pytest.raises(gw.RequestError):
        gw.resolve_target("GET", "/relative", {}, [], frozenset({80}))
    with pytest.raises(gw.RequestError):
        gw.resolve_target("GET", "http://plain.example:8080/", {}, [], frozenset({80}))


@pytest.mark.parametrize(
    "address,public",
    [
        ("93.184.216.34", True),
        ("2606:2800:220:1:248:1893:25c8:1946", True),
        ("192.168.1.10", False),
        ("10.0.0.1", False),
        ("172.16.5.5", False),
        ("127.0.0.1", False),
        ("169.254.1.1", False),
        ("100.64.0.1", False),
        ("224.0.0.1", False),
        ("0.0.0.0", False),
        ("::1", False),
        ("fe80::1", False),
        ("fd00::1", False),
        ("::ffff:192.168.0.1", False),
        ("not-an-ip", False),
    ],
)
def test_address_is_public(address, public):
    assert gw.address_is_public(address) is public


def test_gateway_advert_reads_system_conf():
    with patch.object(
        gw,
        "_get_system_value",
        side_effect=lambda k, d=None, t=str: {
            "GADNET_HOSTNAME": "gadnet.lan",
            "BROWSER_GATEWAY_ENABLED": True,
            "BROWSER_GATEWAY_PORT": 8446,
            "BROWSER_GATEWAY_ALLOWED_PORTS": "443,80,80",
        }.get(k, d),
    ), patch.object(gw, "_turn_advert", return_value={"enabled": True, "port": 3478}):
        advert = gw.gateway_advert()
    assert advert == {
        "enabled": True,
        "host": "gadnet.lan",
        "port": 8446,
        "allowed_ports": [80, 443],
        "turn": {"enabled": True, "port": 3478},
    }


async def _echo_server():
    async def handle(reader, writer):
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def _http_server(seen: list[bytes]):
    async def handle(reader, writer):
        head = await reader.readuntil(b"\r\n\r\n")
        seen.append(head)
        body = b"hello"
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n" + body
        )
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


class _Auth:
    async def from_certificate(self, ssl_object, ip=None):
        return None

    async def from_header(self, value, ip):
        if value == "Bearer good":
            return gw.Principal(username="kid", session_id="s1")
        return None

    async def note_alive(self, principal, ip):
        return None


class _Verdicts:
    def __init__(self):
        self.asked = []

    async def judge(self, host, principal, ip):
        self.asked.append((host, principal.username))
        if host == "blocked.example":
            return gw.Verdict(True, "role:child-list")
        return gw.Verdict(False)


@pytest.fixture
async def relay(monkeypatch):
    monkeypatch.setattr(gw, "address_is_public", lambda a: True)
    monkeypatch.setattr(gw, "allow_ip_literals", lambda: True)
    monkeypatch.setattr(gw, "_check_fraud", lambda *_args: None)
    gateway = gw.Gateway()
    gateway.auth = _Auth()
    gateway.verdicts = _Verdicts()
    server = await gateway.serve("127.0.0.1", 0, None)
    port = server.sockets[0].getsockname()[1]
    try:
        yield gateway, port
    finally:
        await gateway.close()


async def _talk(
    port: int, head: bytes
) -> tuple[bytes, asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(head)
    await writer.drain()
    response = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
    return response, reader, writer


async def test_connect_without_credentials_is_407(relay):
    _gateway, port = relay
    response, _r, w = await _talk(
        port, b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n"
    )
    assert response.startswith(b"HTTP/1.1 407 ")
    assert b"Proxy-Authenticate: Bearer realm" in response
    w.close()


async def test_connect_to_a_blocked_host_is_403_with_the_source(relay):
    gateway, port = relay
    response, _r, w = await _talk(
        port,
        b"CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\nProxy-Authorization: Bearer good\r\n\r\n",
    )
    assert response.startswith(b"HTTP/1.1 403 ")
    assert b"X-GADNET-Block: role:child-list" in response
    assert gateway.verdicts.asked == [("blocked.example", "kid")]
    w.close()


async def test_connect_to_a_disallowed_port_is_403(relay, monkeypatch):
    _gateway, port = relay
    monkeypatch.setattr(gw, "allowed_ports", lambda: frozenset({443}))
    response, _r, w = await _talk(
        port,
        b"CONNECT example.org:22 HTTP/1.1\r\nHost: example.org:22\r\nProxy-Authorization: Bearer good\r\n\r\n",
    )
    assert response.startswith(b"HTTP/1.1 403 ")
    assert b"X-GADNET-Error: port_not_allowed" in response
    w.close()


async def test_posture_refusal_prevents_a_new_tunnel(relay, monkeypatch):
    gateway, port = relay
    monkeypatch.setattr("api.browser.posture.allows", AsyncMock(return_value=False))
    response, _reader, writer = await _talk(
        port,
        b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\nProxy-Authorization: Bearer good\r\n\r\n",
    )
    assert response.startswith(b"HTTP/1.1 403")
    assert b"X-GADNET-Block: device_posture_required" in response
    assert gateway.stats.tunnels == 0
    writer.close()


async def test_posture_expiry_closes_an_already_open_tunnel(relay, monkeypatch):
    gateway, port = relay
    verdict = AsyncMock(return_value=True)
    monkeypatch.setattr("api.browser.posture.allows", verdict)
    echo, echo_port = await _echo_server()
    monkeypatch.setattr(gw, "allowed_ports", lambda: frozenset({echo_port}))
    writer = None
    try:
        response, reader, writer = await _talk(
            port,
            f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\nProxy-Authorization: Bearer good\r\n\r\n".encode(),
        )
        assert response.startswith(b"HTTP/1.1 200")
        writer.write(b"ping")
        await writer.drain()
        assert await asyncio.wait_for(reader.readexactly(4), 5) == b"ping"
        tunnel = next(iter(gateway._tunnels))
        verdict.return_value = False
        assert await gateway.supervise_once() == 1
        assert tunnel.closed_reason == "device_posture_required"
        assert await asyncio.wait_for(reader.read(1), 5) == b""
    finally:
        if writer is not None:
            writer.close()
        echo.close()


async def test_connect_relays_bytes_both_ways(relay, monkeypatch):
    gateway, port = relay
    echo, echo_port = await _echo_server()
    monkeypatch.setattr(gw, "allowed_ports", lambda: frozenset({echo_port}))
    try:
        response, reader, writer = await _talk(
            port,
            f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n"
            "Proxy-Authorization: Bearer good\r\n\r\n".encode(),
        )
        assert response == b"HTTP/1.1 200 Connection Established\r\n\r\n"
        writer.write(b"ping-through-the-tunnel")
        await writer.drain()
        assert (
            await asyncio.wait_for(reader.readexactly(23), timeout=5)
            == b"ping-through-the-tunnel"
        )
        writer.close()
        await asyncio.sleep(0.05)
        assert gateway.stats.tunnels == 1
    finally:
        echo.close()


async def test_plain_http_is_forwarded_in_origin_form_without_proxy_headers(
    relay, monkeypatch
):
    _gateway, port = relay
    seen: list[bytes] = []
    http, http_port = await _http_server(seen)
    monkeypatch.setattr(gw, "allowed_ports", lambda: frozenset({http_port}))
    try:
        response, reader, writer = await _talk(
            port,
            f"GET http://127.0.0.1:{http_port}/page HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{http_port}\r\n"
            "Proxy-Authorization: Bearer good\r\n"
            "Proxy-Connection: keep-alive\r\n\r\n".encode(),
        )
        assert response.startswith(b"HTTP/1.1 200 OK")
        body = await asyncio.wait_for(reader.read(5), timeout=5)
        assert body == b"hello"
        writer.close()
    finally:
        http.close()
    assert len(seen) == 1
    head = seen[0].decode()
    assert head.startswith("GET /page HTTP/1.1\r\n")
    assert "Proxy-Authorization" not in head
    assert "Connection: close" in head


async def test_a_private_destination_is_refused_even_when_resolvable(monkeypatch):
    monkeypatch.setattr(gw, "allow_ip_literals", lambda: True)
    gateway = gw.Gateway()
    gateway.auth = _Auth()
    gateway.verdicts = _Verdicts()
    server = await gateway.serve("127.0.0.1", 0, None)
    port = server.sockets[0].getsockname()[1]
    monkeypatch.setattr(gw, "allowed_ports", lambda: frozenset({443}))
    try:
        response, _r, w = await _talk(
            port,
            b"CONNECT 192.168.1.20:443 HTTP/1.1\r\nHost: 192.168.1.20:443\r\nProxy-Authorization: Bearer good\r\n\r\n",
        )
        assert response.startswith(b"HTTP/1.1 403 ")
        assert b"X-GADNET-Error: address_not_public" in response
        assert gateway.stats.refused_range == 1
        w.close()
    finally:
        await gateway.close()


async def test_oversized_head_is_refused(relay):
    _gateway, port = relay
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(
        b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\nX: "
        + b"a" * (gw.MAX_HEAD_BYTES + 100)
    )
    await writer.drain()
    response = await asyncio.wait_for(reader.read(200), timeout=5)
    assert response.startswith(b"HTTP/1.1 431 ")
    writer.close()


def test_resolve_target_refuses_a_chunked_request_body():
    headers = {"host": "example.org", "transfer-encoding": "chunked"}
    with pytest.raises(gw.RequestError) as err:
        gw.resolve_target(
            "POST",
            "http://example.org/form",
            headers,
            [("Host", "example.org"), ("Transfer-Encoding", "chunked")],
            frozenset({80}),
        )
    assert err.value.status == 411 and err.value.code == "chunked_body_refused"


def test_resolve_target_refuses_conflicting_content_lengths():
    ordered = [
        ("Host", "example.org"),
        ("Content-Length", "3"),
        ("Content-Length", "9"),
    ]
    with pytest.raises(gw.RequestError) as err:
        gw.resolve_target(
            "POST",
            "http://example.org/form",
            {k.lower(): v for k, v in ordered},
            ordered,
            frozenset({80}),
        )
    assert err.value.status == 400


def test_resolve_target_refuses_a_non_ascii_content_length():
    ordered = [("Host", "example.org"), ("Content-Length", "²")]
    with pytest.raises(gw.RequestError) as err:
        gw.resolve_target(
            "POST",
            "http://example.org/form",
            {k.lower(): v for k, v in ordered},
            ordered,
            frozenset({80}),
        )
    assert err.value.status == 400


async def test_plain_http_forwards_one_request_and_nothing_after_it(relay, monkeypatch):
    _gateway, port = relay
    heads: list[bytes] = []
    bodies: list[bytes] = []
    extra: list[bytes] = []

    async def handle(reader, writer):
        head = await reader.readuntil(b"\r\n\r\n")
        heads.append(head)
        bodies.append(await reader.readexactly(4))
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        )
        await writer.drain()
        try:
            extra.append(await asyncio.wait_for(reader.read(4096), timeout=0.3))
        except TimeoutError:
            extra.append(b"")
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    http_port = server.sockets[0].getsockname()[1]
    monkeypatch.setattr(gw, "allowed_ports", lambda: frozenset({http_port}))
    try:
        response, reader, writer = await _talk(
            port,
            (
                f"POST http://127.0.0.1:{http_port}/a HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{http_port}\r\n"
                "Proxy-Authorization: Bearer good\r\n"
                "Content-Length: 4\r\n\r\n"
                "body"
                "GET /smuggled HTTP/1.1\r\nHost: blocked.example\r\n\r\n"
            ).encode(),
        )
        assert response.startswith(b"HTTP/1.1 200 OK")
        assert await asyncio.wait_for(reader.read(2), timeout=5) == b"ok"
        writer.close()
        await asyncio.sleep(0.4)
    finally:
        server.close()
    assert len(heads) == 1 and bodies == [b"body"]
    assert extra == [b""]


async def test_plain_http_relays_an_answer_that_comes_before_the_body(
    relay, monkeypatch
):
    _gateway, port = relay
    bodies: list[bytes] = []

    async def handle(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        await writer.drain()
        bodies.append(await reader.readexactly(4))
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        )
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    http_port = server.sockets[0].getsockname()[1]
    monkeypatch.setattr(gw, "allowed_ports", lambda: frozenset({http_port}))
    try:
        response, reader, writer = await _talk(
            port,
            (
                f"POST http://127.0.0.1:{http_port}/a HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{http_port}\r\n"
                "Proxy-Authorization: Bearer good\r\n"
                "Expect: 100-continue\r\n"
                "Content-Length: 4\r\n\r\n"
            ).encode(),
        )
        assert response.startswith(b"HTTP/1.1 100 Continue")
        assert b"Via: 1.1 gadnet-gateway\r\n" in response
        writer.write(b"body")
        await writer.drain()
        rest = await asyncio.wait_for(reader.read(4096), timeout=5)
        assert b"200 OK" in rest
        assert b"Via: 1.1 gadnet-gateway\r\n" in rest
        writer.close()
    finally:
        server.close()
    assert bodies == [b"body"]


async def test_certificate_tunnels_refresh_liveness_throttled():
    from api.browser import store

    store._touched_until.clear()
    auth = gw.Authenticator()
    principal = gw.Principal(username="kid", session_id="s1", via="certificate")
    with patch("api.browser.store.touch_session") as touch:

        async def _touch(session_id, ip):
            return None

        touch.side_effect = _touch
        await auth.note_alive(principal, "192.168.1.30")
        await auth.note_alive(principal, "192.168.1.30")
        await auth.note_alive(
            gw.Principal(username="kid", session_id="s2", via="token"), "192.168.1.31"
        )
        await auth.note_alive(principal, "192.168.1.44")
        await auth.note_alive(principal, "192.168.1.44")
    assert [c.args for c in touch.call_args_list] == [
        ("s1", "192.168.1.30"),
        ("s1", "192.168.1.44"),
    ]


def test_loopback_socket_is_free_for_tests():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.close()


@pytest.fixture
async def strict_relay(monkeypatch):
    monkeypatch.setattr(gw, "address_is_public", lambda a: True)
    monkeypatch.setattr(gw, "allow_ip_literals", lambda: False)
    gateway = gw.Gateway()
    gateway.auth = _Auth()
    gateway.verdicts = _Verdicts()
    server = await gateway.serve("127.0.0.1", 0, None)
    try:
        yield gateway, server.sockets[0].getsockname()[1]
    finally:
        await gateway.close()


@pytest.mark.parametrize(
    "head",
    [
        b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\nProxy-Authorization: Bearer good\r\n\r\n",
        b"CONNECT [2606:2800:220:1:248:1893:25c8:1946]:443 HTTP/1.1\r\nHost: [2606:2800:220:1:248:1893:25c8:1946]:443\r\n"
        b"Proxy-Authorization: Bearer good\r\n\r\n",
        b"GET http://93.184.216.34/ HTTP/1.1\r\nHost: 93.184.216.34\r\nProxy-Authorization: Bearer good\r\n\r\n",
        b"CONNECT 1.2.3:443 HTTP/1.1\r\nHost: 1.2.3:443\r\nProxy-Authorization: Bearer good\r\n\r\n",
    ],
)
async def test_an_ip_literal_is_blocked_by_default(strict_relay, head):
    gateway, port = strict_relay
    response, _r, w = await _talk(port, head)
    assert response.startswith(b"HTTP/1.1 403 ")
    assert b"X-GADNET-Block: ip_literal" in response
    assert gateway.verdicts.asked == []
    w.close()


def test_the_ip_literal_switch_reads_system_conf():
    with patch.object(gw, "_get_system_value", side_effect=lambda k, d=None, t=str: d):
        assert gw.allow_ip_literals() is False
    with patch.object(gw, "_get_system_value", return_value=True):
        assert gw.allow_ip_literals() is True


def test_canonical_host_is_one_ascii_spelling():
    assert gw.canonical_host("Example.ORG.") == ("example.org", False)
    assert gw.canonical_host("xn--gla-7ka.com") == ("xn--gla-7ka.com", False)
    assert gw.canonical_host("2001:DB8::1") == ("2001:db8::1", True)
    assert gw.canonical_host("0x7f.1")[1] is True
    with pytest.raises(gw.RequestError) as err:
        gw.canonical_host("glaß.com")
    assert err.value.status == 400
    for bad in ("localhost", "intranet", "a..b", "bad host.com"):
        with pytest.raises(gw.RequestError) as err:
            gw.canonical_host(bad)
        assert (err.value.status, err.value.code) == (403, "invalid_host")


def test_a_non_ascii_target_is_refused_in_the_head():
    with pytest.raises(gw.RequestError) as err:
        gw.parse_head(
            "CONNECT glaß.com:443 HTTP/1.1\r\nHost: glaß.com:443\r\n\r\n".encode()
        )
    assert err.value.status == 400


async def test_the_resolver_gets_the_name_that_was_judged(relay, monkeypatch):
    gateway, port = relay
    echo, echo_port = await _echo_server()
    monkeypatch.setattr(gw, "allowed_ports", lambda: frozenset({echo_port}))
    asked: list[str] = []

    def fake_getaddrinfo(host, port_):
        asked.append(host)
        return ["127.0.0.1"]

    monkeypatch.setattr(gw, "_system_getaddrinfo", fake_getaddrinfo)
    try:
        response, _r, w = await _talk(
            port,
            f"CONNECT WWW.Example.ORG.:{echo_port} HTTP/1.1\r\nHost: WWW.Example.ORG.:{echo_port}\r\n"
            "Proxy-Authorization: Bearer good\r\n\r\n".encode(),
        )
        assert response.startswith(b"HTTP/1.1 200 ")
        w.close()
    finally:
        echo.close()
    assert gateway.verdicts.asked == [("www.example.org", "kid")]
    assert asked == ["www.example.org"]


def test_plain_http_host_comes_from_the_target_not_the_client():
    ordered = [("Host", "blocked.example"), ("Accept", "*/*")]
    t = gw.resolve_target(
        "GET",
        "http://Plain.Example:80/x",
        {k.lower(): v for k, v in ordered},
        ordered,
        frozenset({80}),
    )
    head = t.head.decode()
    assert head.count("Host:") == 1
    assert "Host: plain.example:80\r\n" in head
    assert "blocked.example" not in head
    t2 = gw.resolve_target("GET", "http://plain.example?q=1", {}, [], frozenset({80}))
    assert t2.head.decode().startswith("GET /?q=1 HTTP/1.1\r\nHost: plain.example\r\n")
    with pytest.raises(gw.RequestError) as err:
        gw.resolve_target("GET", "http://user@plain.example/", {}, [], frozenset({80}))
    assert err.value.status == 400
    with pytest.raises(gw.RequestError) as err:
        gw.resolve_target("GET", "http://plain.example:8o/", {}, [], frozenset({80}))
    assert err.value.status == 400


@pytest.mark.parametrize(
    "raw",
    [
        b"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nX: a\nHost: b.example\r\n\r\n",
        b"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nX: a\rb\r\n\r\n",
        b"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nX: a\x00b\r\n\r\n",
        b"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nX: a\r\n folded\r\n\r\n",
        b"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nhost: b.example\r\n\r\n",
        b"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nHost : a.example\r\n\r\n",
        b"GET http://a.example/ HTTP/1.1\n\r\n\r\n",
    ],
)
def test_ambiguous_header_framing_is_refused(raw):
    with pytest.raises(gw.RequestError) as err:
        gw.parse_head(raw)
    assert err.value.status == 400


@pytest.mark.parametrize(
    "host", [b"", b"Host: user@example.org\r\n", b"Host: [:::]\r\n"]
)
def test_http11_connect_requires_a_valid_host_field(host):
    with pytest.raises(gw.RequestError) as error:
        gw.parse_head(b"CONNECT example.org:443 HTTP/1.1\r\n" + host + b"\r\n")
    assert error.value.status == 400


async def test_one_address_cannot_take_every_slot(monkeypatch):
    monkeypatch.setattr(gw, "max_connections_per_ip", lambda: 1)
    monkeypatch.setattr(gw, "head_timeout_seconds", lambda: 5)
    gateway = gw.Gateway()
    gateway.auth = _Auth()
    gateway.verdicts = _Verdicts()
    server = await gateway.serve("127.0.0.1", 0, None)
    port = server.sockets[0].getsockname()[1]
    try:
        _r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        await asyncio.sleep(0.05)
        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        second = await asyncio.wait_for(r2.read(200), timeout=5)
        assert second.startswith(b"HTTP/1.1 503 ")
        assert gateway.stats.refused_busy == 1
        w2.close()
        w1.close()
        await asyncio.sleep(0.1)
        assert gateway._per_ip == {}
        response, _r3, w3 = await _talk(
            port, b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n"
        )
        assert response.startswith(b"HTTP/1.1 407 ")
        w3.close()
    finally:
        await gateway.close()


async def test_a_silent_client_is_dropped_at_the_head_timeout(monkeypatch):
    monkeypatch.setattr(gw, "head_timeout_seconds", lambda: 1)
    gateway = gw.Gateway()
    server = await gateway.serve("127.0.0.1", 0, None)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        response = await asyncio.wait_for(reader.read(200), timeout=4)
        assert response.startswith(b"HTTP/1.1 408 ")
        writer.close()
    finally:
        await gateway.close()


async def test_a_blocked_host_is_counted_for_the_ai_report(relay, monkeypatch):
    _gateway, port = relay
    seen: list = []
    monkeypatch.setattr(
        gw,
        "_record_ai_usage",
        lambda ip, host, *, blocked: seen.append((ip, host, blocked)),
    )
    response, _r, w = await _talk(
        port,
        b"CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\nProxy-Authorization: Bearer good\r\n\r\n",
    )
    assert response.startswith(b"HTTP/1.1 403 ")
    assert seen == [("127.0.0.1", "blocked.example", True)]
    w.close()


def test_record_ai_usage_feeds_the_gateway_recorder():
    from api.network.ai_access import usage

    with patch.object(usage.gateway_usage_recorder, "record") as record:
        gw._record_ai_usage("192.168.1.30", "chatgpt.com", blocked=True)
        gw._record_ai_usage(None, "chatgpt.com", blocked=True)
    record.assert_called_once_with("192.168.1.30", "chatgpt.com", blocked=True)


class _Turn:
    def __init__(self):
        self.streams = []

    async def serve_stream(self, reader, writer, *, address, session_id, idle_seconds):
        self.streams.append((address[0], session_id))
        writer.write(await reader.readexactly(4))
        await writer.drain()

    def drop_session(self, session_id):
        return 0


def _turn_on(monkeypatch):
    from api.browser import turn as turn_mod

    monkeypatch.setattr(turn_mod, "turn_enabled", lambda: True)
    monkeypatch.setattr(turn_mod, "turn_port", lambda: 3478)
    monkeypatch.setattr(turn_mod, "turn_host", lambda: "gadnet.lan")


async def test_connect_to_the_turn_port_is_handed_to_the_relay(relay, monkeypatch):
    gateway, port = relay
    _turn_on(monkeypatch)
    gateway.turn = _Turn()
    response, reader, w = await _talk(
        port,
        b"CONNECT gadnet.lan:3478 HTTP/1.1\r\nHost: gadnet.lan:3478\r\nProxy-Authorization: Bearer good\r\n\r\n",
    )
    assert response.startswith(b"HTTP/1.1 200 ")
    w.write(b"ping")
    await w.drain()
    assert await asyncio.wait_for(reader.readexactly(4), 5) == b"ping"
    assert gateway.turn.streams == [("127.0.0.1", "s1")]
    assert gateway.verdicts.asked == []
    w.close()


async def test_turn_hand_off_needs_the_household_identity(relay, monkeypatch):
    gateway, port = relay
    _turn_on(monkeypatch)
    gateway.turn = _Turn()
    response, _r, w = await _talk(
        port, b"CONNECT gadnet.lan:3478 HTTP/1.1\r\nHost: gadnet.lan:3478\r\n\r\n"
    )
    assert response.startswith(b"HTTP/1.1 407 ")
    assert gateway.turn.streams == []
    w.close()


async def test_without_a_relay_the_turn_port_is_an_ordinary_target(relay, monkeypatch):
    gateway, port = relay
    _turn_on(monkeypatch)
    monkeypatch.setattr(gw, "allowed_ports", lambda: frozenset({443}))
    response, _r, w = await _talk(
        port,
        b"CONNECT gadnet.lan:3478 HTTP/1.1\r\nHost: gadnet.lan:3478\r\nProxy-Authorization: Bearer good\r\n\r\n",
    )
    assert response.startswith(b"HTTP/1.1 403 ")
    assert b"X-GADNET-Error: port_not_allowed" in response
    w.close()


def _internet(gateway, mode, *, cidrs=(), domains=(), ports=()):
    from types import SimpleNamespace

    from api.network.internet_access.planner import ActiveRule, Plan

    gate = gateway.enable_internet_policy()

    async def _current(wait=2.0):
        return None

    gate.current = _current
    profile = SimpleNamespace(
        domains=list(domains), cidrs=list(cidrs), ports=list(ports)
    )
    plan = Plan(
        users={"kid": ActiveRule("r1", mode, ("p1",) if mode == "allowlist" else ())},
        profiles={"p1": profile},
    )
    gate.use(plan)
    return gate


async def test_block_all_refuses_every_tunnel_with_the_block_header(relay):
    gateway, port = relay
    _internet(gateway, "block_all")
    response, _r, w = await _talk(
        port,
        b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\nProxy-Authorization: Bearer good\r\n\r\n",
    )
    assert response.startswith(b"HTTP/1.1 403 ")
    assert b"X-GADNET-Block: internet_access" in response
    assert gateway.stats.refused.get("internet_access") == 1
    w.close()


async def test_block_all_refuses_the_turn_hand_off_too(relay, monkeypatch):
    gateway, port = relay
    _turn_on(monkeypatch)
    gateway.turn = _Turn()
    _internet(gateway, "block_all")
    response, _r, w = await _talk(
        port,
        b"CONNECT gadnet.lan:3478 HTTP/1.1\r\nHost: gadnet.lan:3478\r\nProxy-Authorization: Bearer good\r\n\r\n",
    )
    assert response.startswith(b"HTTP/1.1 403 ")
    assert gateway.turn.streams == []
    w.close()


async def test_allowlist_dials_only_addresses_inside_its_profiles(relay, monkeypatch):
    gateway, port = relay
    echo, echo_port = await _echo_server()
    monkeypatch.setattr(gw, "allowed_ports", lambda: frozenset({echo_port}))
    head = (
        f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n"
        "Proxy-Authorization: Bearer good\r\n\r\n"
    ).encode()
    try:
        _internet(gateway, "allowlist", cidrs=["10.9.9.0/24"])
        response, _r, w = await _talk(port, head)
        assert response.startswith(b"HTTP/1.1 403 ")
        assert b"X-GADNET-Block: internet_access" in response
        w.close()

        _internet(gateway, "allowlist", cidrs=["127.0.0.0/8"], ports=[echo_port])
        response, reader, w = await _talk(port, head)
        assert response.startswith(b"HTTP/1.1 200 ")
        w.write(b"ping")
        await w.drain()
        assert await asyncio.wait_for(reader.readexactly(4), 5) == b"ping"
        tunnel = next(iter(gateway._tunnels))
        assert (tunnel.port, tunnel.address) == (echo_port, "127.0.0.1")

        _internet(gateway, "allowlist", cidrs=["10.9.9.0/24"])
        assert await gateway.supervise_once() == 1
        assert gateway.stats.closed.get("internet_access") == 1
        w.close()
    finally:
        echo.close()


async def test_allowlist_passes_a_profile_domain_by_name(relay, monkeypatch):
    gateway, port = relay
    gate = _internet(gateway, "allowlist", domains=["school.example"])
    rule = gate.rule("kid", "127.0.0.1")
    assert gate.host_allowed(rule, "www.school.example", 443)
    assert not gate.host_allowed(rule, "games.example", 443)
    assert gate.destination_allowed(rule, "games.example", None, 443) is False
    assert gate.rule("dad", "127.0.0.1") is None


async def test_gate_reads_the_address_identity_from_the_verdicts(relay):
    from types import SimpleNamespace

    from api.network.internet_access.planner import ActiveRule, Plan

    gateway, _port = relay
    gate = gateway.enable_internet_policy()
    gateway.verdicts.client_now = lambda username, ip: SimpleNamespace(
        zone_ids={"iot"}, device_keys={"aa:bb:cc:dd:ee:01", "uuid-not-a-mac"}
    )
    gate.use(
        Plan(
            zones={"iot": ActiveRule("z", "allowlist", ())},
            devices={"aa:bb:cc:dd:ee:01": ActiveRule("d", "allow_all", ())},
        )
    )
    assert gate.rule("dad", "10.0.0.5").rule_id == "d"
    gate.use(Plan(), closed_zones=["iot"])
    assert gate.rule("dad", "10.0.0.5").mode == "block_all"
