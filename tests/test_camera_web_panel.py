import asyncio

import pytest

from api.network.cameras.web_panel import find_web_panel, panel_candidates


def test_candidates_only_use_current_ip_and_never_credentials_or_service_paths():
    assert panel_candidates(
        "192.168.1.20", "http://192.168.1.20:8080/onvif/device?token=secret"
    ) == ["http://192.168.1.20:8080/", "https://192.168.1.20/", "http://192.168.1.20/"]
    assert all(
        "evil" not in url and "secret" not in url
        for url in panel_candidates("192.168.1.20", "http://user:secret@evil.test/")
    )
    assert panel_candidates("::1", "http://[::1]:8080/onvif")[0] == "http://[::1]:8080/"


@pytest.mark.asyncio
@pytest.mark.parametrize("redirect", [False, True])
async def test_verified_panel_is_an_actual_html_response_without_authentication(
    redirect,
):
    requests = []

    async def respond(reader, writer):
        requests.append(await reader.readuntil(b"\r\n\r\n"))
        body = b"<html><form><input type=password></form></html>"
        if redirect and requests[-1].startswith(b"GET / HTTP/"):
            writer.write(
                b"HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        else:
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(respond, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        expected = f"http://127.0.0.1:{port}/" + ("login" if redirect else "")
        assert (
            await find_web_panel("127.0.0.1", f"http://127.0.0.1:{port}/onvif")
            == expected
        )
        assert all(b"Authorization:" not in request for request in requests)
        assert requests[0].startswith(b"GET / HTTP/")
    finally:
        server.close()
        await server.wait_closed()
