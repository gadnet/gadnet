#!/usr/bin/env python3

import asyncio
import json
import math
import re
from ipaddress import IPv6Address
from typing import Any

from fastapi import Request
from starlette.responses import JSONResponse

from ..http.client_ip import get_client_ip
from ..logging.logger_factory import get_module_logger

VOICE_AUDIO_PATH = "/admin/api/voice/transcribe"
VOICE_AUDIO_BODY_LIMIT = 1_280_000 + 4096
OCSP_BODY_LIMIT = 16 * 1024
REQUEST_HEADER_LIMIT = 32 * 1024
BODY_READ_IDLE_SECONDS = 30
BODY_READ_TOTAL_SECONDS = 120
UPLOAD_READ_TOTAL_SECONDS = 300
_SINGLETON_HEADERS = frozenset(
    {
        b"authorization",
        b"content-length",
        b"content-type",
        b"dpop",
        b"host",
        b"origin",
        b"sec-fetch-site",
        b"sec-websocket-key",
        b"sec-websocket-version",
        b"transfer-encoding",
        b"x-gadnet-grant",
        b"x-request-nonce",
        b"x-request-timestamp",
    }
)
_CSRF_HEADER_NAMES = frozenset({b"x-csrf-token", b"x-csrftoken", b"csrf-token"})
_HOST_AUTHORITY = re.compile(
    rb"(?:([a-zA-Z0-9._~-]+)|\[([a-fA-F0-9:.]+(?:%[a-zA-Z0-9._~-]+)?)\])"
    rb"(?::([0-9]{1,5}))?"
)
_HTTP_TOKEN = rb"[!#$%&'*+.^_`|~0-9A-Za-z-]++"
_HTTP_QUOTED_STRING = rb'"(?:[\t !#-\[\]-~\x80-\xff]|\\[\t -~\x80-\xff])*+"'
_CONTENT_TYPE = re.compile(
    rb"%s/%s(?:[ \t]*+;[ \t]*+(?:%s=(?:%s|%s))?)*+"
    % (_HTTP_TOKEN, _HTTP_TOKEN, _HTTP_TOKEN, _HTTP_TOKEN, _HTTP_QUOTED_STRING)
)


def is_json_content_type(content_type: str) -> bool:
    media = content_type.split(";", 1)[0].strip().lower()
    return media == "application/json" or (
        media.startswith("application/") and media.endswith("+json")
    )


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _check_json_complexity(value: Any) -> None:
    pending = [(iter((value,)), 0)]
    remaining = 100_000
    while pending:
        values, depth = pending[-1]
        for item in values:
            remaining -= 1
            if remaining < 0 or depth > 64:
                raise ValueError("JSON structure exceeds limits")
            if isinstance(item, dict):
                pending.append((iter(item.values()), depth + 1))
                break
            if isinstance(item, list):
                pending.append((iter(item), depth + 1))
                break
        else:
            pending.pop()


def decode_request_json(body: bytes) -> Any:

    def reject_constant(_value: str) -> None:
        raise ValueError("Invalid JSON number")

    def finite_float(value: str) -> float:
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("JSON number is outside the supported range")
        return number

    value = json.loads(
        body,
        object_pairs_hook=_unique_json_object,
        parse_constant=reject_constant,
        parse_float=finite_float,
    )
    _check_json_complexity(value)
    return value


class BodySizeExceededError(Exception):
    pass


def request_header_rejection(
    headers, *, require_host: bool = False
) -> JSONResponse | None:
    header_bytes = 0
    seen: set[bytes] = set()
    for name, value in headers:
        header_bytes += len(name) + len(value) + 4
        if header_bytes > REQUEST_HEADER_LIMIT:
            return JSONResponse({"error": "REQUEST_HEADERS_TOO_LARGE"}, status_code=431)
        name = name.lower()
        if name in _CSRF_HEADER_NAMES:
            name = b"x-csrf-token"
        if name not in _SINGLETON_HEADERS and name != b"x-csrf-token":
            continue
        if name in seen:
            error = (
                "INVALID_CONTENT_LENGTH"
                if name == b"content-length"
                else "DUPLICATE_REQUEST_HEADER"
            )
            return JSONResponse({"error": error}, status_code=400)
        seen.add(name)
        if name == b"host" and not _valid_host_authority(value):
            return JSONResponse({"error": "INVALID_HOST"}, status_code=400)
        if name == b"content-type" and not _CONTENT_TYPE.fullmatch(value.strip(b" \t")):
            return JSONResponse({"error": "INVALID_CONTENT_TYPE"}, status_code=400)
    if require_host and b"host" not in seen:
        return JSONResponse({"error": "HOST_REQUIRED"}, status_code=400)
    if b"content-length" in seen and b"transfer-encoding" in seen:
        return JSONResponse({"error": "AMBIGUOUS_REQUEST_FRAMING"}, status_code=400)
    return None


def _valid_host_authority(value: bytes) -> bool:
    match = _HOST_AUTHORITY.fullmatch(value)
    if match is None:
        return False
    _, ipv6, port = match.groups()
    if port is not None and not 0 < int(port) <= 65535:
        return False
    if ipv6 is not None:
        try:
            IPv6Address(ipv6.decode("ascii"))
        except ValueError:
            return False
    return True


class BodySizeLimitMiddleware:

    DEFAULT_MAX_BODY_SIZE = 10 * 1024 * 1024
    DEFAULT_MAX_JSON_SIZE = 1 * 1024 * 1024

    def __init__(
        self,
        app,
        max_body_size: int | None = None,
        max_json_size: int | None = None,
        exempt_paths: set | None = None,
        path_limits: dict[str, int] | None = None,
        exclusive_paths: set[str] | None = None,
        validate_json: bool = False,
        json_paths: set[str] | None = None,
    ):
        self.app = app
        self.exclusive_paths = exclusive_paths or set()
        self.validate_json = validate_json
        self.json_paths = json_paths or set()
        self._active_exclusive_paths: set[str] = set()
        self.path_limits = {
            VOICE_AUDIO_PATH: VOICE_AUDIO_BODY_LIMIT,
            **(path_limits or {}),
        }

        try:
            from api.core.config import get_config

            config = get_config()
            self.max_body_size = max_body_size or getattr(
                config.security, "MAX_REQUEST_BODY_SIZE", self.DEFAULT_MAX_BODY_SIZE
            )
            self.max_json_size = max_json_size or getattr(
                config.security, "MAX_JSON_BODY_SIZE", self.DEFAULT_MAX_JSON_SIZE
            )
        except Exception:
            self.max_body_size = max_body_size or self.DEFAULT_MAX_BODY_SIZE
            self.max_json_size = max_json_size or self.DEFAULT_MAX_JSON_SIZE

        self.exempt_paths = (
            exempt_paths
            if exempt_paths is not None
            else {
                "/health",
                "/metrics",
            }
        )

        get_module_logger(__name__).info(
            f"Body size limit middleware initialized "
            f"(max_body: {self.max_body_size / 1024 / 1024:.1f}MB, "
            f"max_json: {self.max_json_size / 1024 / 1024:.1f}MB)"
        )

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        rejection = request_header_rejection(scope.get("headers", ()))
        if rejection is not None:
            return await rejection(scope, receive, send)
        if self._is_exempt_path(scope.get("path", "")):
            return await self.app(scope, receive, send)
        path = scope.get("path", "")
        if path not in self.exclusive_paths or scope.get("method") != "POST":
            return await self._limit_body(scope, receive, send)
        if path in self._active_exclusive_paths:
            return await JSONResponse(
                {"error": "UPLOAD_IN_PROGRESS"},
                status_code=503,
                headers={"Retry-After": "5"},
            )(scope, receive, send)
        self._active_exclusive_paths.add(path)
        try:
            await self._limit_body(scope, receive, send)
        finally:
            self._active_exclusive_paths.discard(path)

    async def _limit_body(self, scope, receive, send):
        request = Request(scope)
        kind = (
            "JSON"
            if is_json_content_type(request.headers.get("content-type", ""))
            else "body"
        )
        limit = self.path_limits.get(
            scope.get("path", ""),
            self.max_json_size if kind == "JSON" else self.max_body_size,
        )
        state = scope.setdefault("state", {})
        state["body_size_limit"] = limit
        state["body_size_limit_type"] = kind
        lengths = request.headers.getlist("content-length")
        if lengths:
            if (
                len(lengths) != 1
                or not lengths[0].isascii()
                or not lengths[0].isdecimal()
                or len(lengths[0]) > 20
            ):
                response = JSONResponse(
                    status_code=400,
                    content={
                        "error": "INVALID_CONTENT_LENGTH",
                        "message": "Invalid Content-Length header",
                    },
                )
                return await response(scope, receive, send)
            if int(lengths[0]) > limit:
                await self._log_size_violation(request, int(lengths[0]), limit, kind)
                return await self._too_large(limit, int(lengths[0]), kind)(
                    scope, receive, send
                )

        if (
            kind != "JSON"
            and scope.get("method") == "POST"
            and scope.get("path", "").rstrip("/") in self.json_paths
        ):
            return await JSONResponse(
                {"error": "JSON_CONTENT_TYPE_REQUIRED"}, status_code=415
            )(scope, receive, send)

        received = 0
        json_chunks: list[bytes] | None = (
            [] if self.validate_json and kind == "JSON" else None
        )
        body_complete = False
        loop = asyncio.get_running_loop()
        deadline = loop.time() + (
            UPLOAD_READ_TOTAL_SECONDS
            if scope.get("path", "") in self.exclusive_paths
            else BODY_READ_TOTAL_SECONDS
        )
        refusal: JSONResponse | None = None
        started = False
        replaced = False

        async def limited_receive():
            nonlocal received, body_complete, refusal
            if refusal is not None:
                raise BodySizeExceededError("Request body rejected")
            if body_complete:
                return await receive()
            try:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise TimeoutError
                async with asyncio.timeout(min(BODY_READ_IDLE_SECONDS, remaining)):
                    message = await receive()
            except TimeoutError as exc:
                refusal = JSONResponse(
                    {"error": "REQUEST_BODY_TIMEOUT"}, status_code=408
                )
                raise BodySizeExceededError("Request body timed out") from exc
            if message["type"] == "http.request":
                body_complete = not message.get("more_body", False)
                chunk = message.get("body", b"")
                received += len(chunk)
                if received > limit:
                    refusal = self._too_large(limit, received, kind)
                    await self._log_size_violation(request, received, limit, kind)
                    raise BodySizeExceededError("Request body exceeds maximum size")
                if json_chunks is not None:
                    if chunk:
                        json_chunks.append(chunk)
                    if body_complete and json_chunks:
                        try:
                            decode_request_json(b"".join(json_chunks))
                        except (ValueError, RecursionError) as exc:
                            refusal = JSONResponse(
                                {"error": "INVALID_JSON"}, status_code=400
                            )
                            raise BodySizeExceededError("Invalid JSON body") from exc
                        finally:
                            json_chunks.clear()
            return message

        async def limited_send(message):
            nonlocal started, replaced
            if replaced:
                return
            if refusal is not None and not started:
                replaced = True
                await refusal(scope, receive, send)
                return
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, limited_send)
        except Exception:
            if refusal is None:
                raise
        if refusal is not None and not started and not replaced:
            await refusal(scope, receive, send)

    @staticmethod
    def _too_large(limit, received, kind):
        return JSONResponse(
            status_code=413,
            content={
                "error": "PAYLOAD_TOO_LARGE",
                "message": f"Request {kind} exceeds maximum allowed size",
                "max_allowed": limit,
                "received": received,
            },
        )

    def _is_exempt_path(self, path: str) -> bool:
        return path in self.exempt_paths

    async def _log_size_violation(
        self, request: Request, actual_size: int, max_size: int, limit_type: str
    ):
        try:
            from datetime import UTC, datetime

            from ..logging.audit_logger import audit_logger

            async with asyncio.timeout(0.25):
                await audit_logger.log_security_event(
                    event_type="body_size_violation",
                    ip_address=get_client_ip(request),
                    details={
                        "path": request.url.path,
                        "method": request.method,
                        "actual_size": actual_size,
                        "max_allowed": max_size,
                        "limit_type": limit_type,
                        "user_agent": request.headers.get("user-agent", "unknown"),
                        "timestamp": datetime.now(UTC).isoformat(),
                    },
                    severity="medium",
                )
        except TimeoutError:
            pass
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to log size violation: {e}")


def get_body_size_limit(request: Request) -> int:
    limit = getattr(request.state, "body_size_limit", None)
    if isinstance(limit, int):
        return limit
    if request.url.path == VOICE_AUDIO_PATH:
        return VOICE_AUDIO_BODY_LIMIT
    try:
        from api.core.config import get_config

        config = get_config()

        content_type = request.headers.get("content-type", "")
        if is_json_content_type(content_type):
            return getattr(
                config.security,
                "MAX_JSON_BODY_SIZE",
                BodySizeLimitMiddleware.DEFAULT_MAX_JSON_SIZE,
            )
        return getattr(
            config.security,
            "MAX_REQUEST_BODY_SIZE",
            BodySizeLimitMiddleware.DEFAULT_MAX_BODY_SIZE,
        )
    except Exception:
        return BodySizeLimitMiddleware.DEFAULT_MAX_BODY_SIZE


async def check_body_size(request: Request) -> tuple[bool, str]:
    content_length = request.headers.get("content-length")

    if not content_length:
        return True, ""

    try:
        body_size = int(content_length)
    except ValueError:
        return False, "Invalid Content-Length header"

    max_size = get_body_size_limit(request)

    if body_size > max_size:
        return False, f"Body size {body_size} exceeds limit {max_size}"

    return True, ""
