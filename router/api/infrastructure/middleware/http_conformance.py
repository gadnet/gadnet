from __future__ import annotations

import asyncio
from typing import Any

Scope = dict[str, Any]
Message = dict[str, Any]


class HttpConformanceMiddleware:

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        host_lines = sum(1 for name, _ in scope.get("headers", []) if name == b"host")
        if host_lines > 1:
            await _bad_request(send)
            return

        async def challenged_send(message: Message) -> None:
            if message["type"] == "http.response.start" and message["status"] == 401:
                headers = list(message.get("headers", []))
                if not any(name.lower() == b"www-authenticate" for name, _ in headers):
                    scheme = (
                        b"DPoP"
                        if scope.get("path", "").startswith("/browser/remote/")
                        else b"Bearer"
                    )
                    message = {
                        **message,
                        "headers": [*headers, (b"www-authenticate", scheme)],
                    }
            await send(message)

        if scope.get("method") != "HEAD":
            await self.app(scope, receive, challenged_send)
            return

        await self._head_as_get(scope, receive, challenged_send)

    async def _head_as_get(self, scope: Scope, receive: Any, send: Any) -> None:
        get_scope = dict(scope)
        get_scope["method"] = "GET"
        done = asyncio.Event()

        async def head_receive() -> Message:
            if done.is_set():
                return {"type": "http.disconnect"}
            pending = asyncio.ensure_future(receive())
            stopper = asyncio.ensure_future(done.wait())
            try:
                await asyncio.wait(
                    {pending, stopper}, return_when=asyncio.FIRST_COMPLETED
                )
            except BaseException:
                pending.cancel()
                raise
            finally:
                stopper.cancel()
            if pending.done():
                return pending.result()
            pending.cancel()
            return {"type": "http.disconnect"}

        async def head_send(message: Message) -> None:
            if done.is_set():
                return
            if message["type"] == "http.response.start":
                await send(message)
                return
            if message["type"] == "http.response.body":
                done.set()
                await send(
                    {"type": "http.response.body", "body": b"", "more_body": False}
                )
                return
            await send(message)

        await self.app(get_scope, head_receive, head_send)


async def _bad_request(send: Any) -> None:
    body = b"Bad Request: more than one Host header field"
    await send(
        {
            "type": "http.response.start",
            "status": 400,
            "headers": [
                (b"content-type", b"text/plain; charset=utf-8"),
                (b"content-length", str(len(body)).encode()),
                (b"connection", b"close"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})
