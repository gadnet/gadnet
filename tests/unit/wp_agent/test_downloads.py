from __future__ import annotations

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from api.wp_agent import downloads


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://api.wordpress.org/core/stable-check/1.0/", True),
        ("http://api.wordpress.org/core/stable-check/1.0/", False),
        ("https://user:pass@api.wordpress.org/data.json", False),
        ("https:///missing-host", False),
        ("", False),
    ],
)
def test_is_https(url: str, expected: bool) -> None:
    assert downloads.is_https(url) is expected


@pytest.mark.asyncio
async def test_download_ok_status_error_and_size_limit() -> None:
    async def ok_handler(_req):
        return web.Response(body=b'{"ok":true}', content_type="application/json")

    async def err_handler(_req):
        return web.Response(status=500, text="boom")

    async def big_handler(_req):
        return web.Response(body=b"a" * 1024, content_type="application/json")

    async def redir_handler(_req):
        raise web.HTTPFound("/ok")

    app = web.Application()
    app.router.add_get("/ok", ok_handler)
    app.router.add_get("/err", err_handler)
    app.router.add_get("/big", big_handler)
    app.router.add_get("/redir", redir_handler)

    async with TestServer(app) as server, downloads.open_session() as session:
        body = await downloads.download(session, str(server.make_url("/ok")), 64)
        assert body == b'{"ok":true}'

        with pytest.raises(downloads.BadAnswerError, match="http_500"):
            await downloads.download(session, str(server.make_url("/err")), 64)

        with pytest.raises(downloads.BadAnswerError, match="http_302"):
            await downloads.download(session, str(server.make_url("/redir")), 64)

        with pytest.raises(downloads.BadAnswerError, match="too_large"):
            await downloads.download(session, str(server.make_url("/big")), 128)
