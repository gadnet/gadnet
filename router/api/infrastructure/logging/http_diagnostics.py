import traceback
from collections.abc import Mapping

from starlette.requests import Request

_METADATA_HEADERS = frozenset(
    {
        "accept",
        "content-length",
        "content-type",
        "host",
        "sec-fetch-mode",
        "sec-fetch-site",
        "user-agent",
    }
)
_CREDENTIAL_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "csrf-token",
        "dpop",
        "proxy-authorization",
        "session-id",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-csrftoken",
        "x-gadnet-grant",
    }
)
_MAX_HEADER_VALUE = 100


def request_diagnostic_route(request: Request) -> str | None:
    route = getattr(request.scope.get("route"), "path", None)
    return route if isinstance(route, str) else None


def error_diagnostic_frames(exception: Exception) -> list[tuple[str, int | None, str]]:
    return [
        (frame.filename, frame.lineno, frame.name)
        for frame in traceback.extract_tb(exception.__traceback__, limit=-20)
    ]


def request_diagnostic_headers(headers: Mapping[str, str]) -> dict[str, str]:
    diagnostics = {}
    for key, value in headers.items():
        name = key.lower()
        if name in _CREDENTIAL_HEADERS:
            diagnostics[name] = "[REDACTED]"
        elif name in _METADATA_HEADERS:
            bounded = value[:_MAX_HEADER_VALUE]
            safe = "".join(char if char.isprintable() else "_" for char in bounded)
            diagnostics[name] = safe + ("..." if len(bounded) < len(value) else "")
    return diagnostics
