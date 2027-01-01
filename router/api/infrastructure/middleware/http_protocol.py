import asyncio
from typing import cast

from httptools import HttpParserError
from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol

from .body_size import REQUEST_HEADER_LIMIT, request_header_rejection

HEADER_TIMEOUT_SECONDS = 10


class BoundedHTTPProtocol(HttpToolsProtocol):

    _header_timer: asyncio.TimerHandle | None = None
    _header_bytes: int = 0

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        super().connection_made(cast("asyncio.Transport", transport))
        if (
            self.limit_concurrency is not None
            and len(self.connections) > self.limit_concurrency
        ):
            transport.close()
            return
        self._start_header_timer()

    def connection_lost(self, exc: Exception | None) -> None:
        self._cancel_header_timer()
        super().connection_lost(exc)

    def on_message_begin(self) -> None:
        super().on_message_begin()
        self._header_bytes = 0
        self._start_header_timer()

    def on_url(self, url: bytes) -> None:
        self._count_header_bytes(len(url))
        super().on_url(url)

    def on_header(self, name: bytes, value: bytes) -> None:
        self._count_header_bytes(len(name) + len(value) + 4)
        super().on_header(name, value)

    def on_headers_complete(self) -> None:
        self._cancel_header_timer()
        if (
            request_header_rejection(
                self.headers, require_host=self.parser.get_http_version() == "1.1"
            )
            is not None
        ):
            raise HttpParserError("Invalid HTTP request headers")
        super().on_headers_complete()

    def _count_header_bytes(self, length: int) -> None:
        self._header_bytes += length
        if self._header_bytes > REQUEST_HEADER_LIMIT:
            raise HttpParserError("HTTP request headers too large")

    def _start_header_timer(self) -> None:
        if self._header_timer is None:
            self._header_timer = self.loop.call_later(
                HEADER_TIMEOUT_SECONDS, self.transport.close
            )

    def _cancel_header_timer(self) -> None:
        if self._header_timer is not None:
            self._header_timer.cancel()
            self._header_timer = None
